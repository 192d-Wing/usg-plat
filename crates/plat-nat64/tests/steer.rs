//! Steering between cluster members (`cluster.steering.mode = "forward"`,
//! POAM-017 (b)): packets of a subscriber homed on another member reach it
//! in one hop, and a slice changing hands never gives a subscriber a second
//! home or block. Real engines; the test plays the network between them,
//! the replicator and the control plane.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use plat_audit::{AcquireReason, AuditSink, BlockReleaseReason, Event};
use plat_cluster::{SliceMap, rank};
use plat_common::config::SteeringMode;
use plat_common::{Clock, Config, Counter, Counters, DropReason};
use plat_nat64::{
    AdoptInput, AdoptMeta, AdoptSource, Adoption, ClusterSetup, Directory, ExportCursor, Home, Nat64, ReleaseStep,
    ReplHub, ReplProducer, ReplRecord, Shadow, SliceState, Step,
};
use plat_packet::{be16, be32, be128, checksum as ck, proto, put16, put32};
use plat_xlat::siit::write_v6_header;
use proptest::prelude::*;

const SERVER: u32 = 0xc633_6407; // 198.51.100.7
const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const SLICES: usize = 16;

fn steer_net(id: u16) -> u128 {
    0x2001_0db8_005e_0000_0000_0000_0000_0000 | (u128::from(id + 1) << 64)
}

fn steer_dst(id: u16, v4: u32) -> u128 {
    steer_net(id) | u128::from(v4)
}

/// The member whose steering prefix `pkt` is addressed to.
fn steered_to(pkt: &[u8]) -> Option<usize> {
    if pkt[0] >> 4 != 6 {
        return None;
    }
    let d = be128(pkt, 24);
    (d >> 80 == steer_net(0) >> 80).then(|| ((d >> 64) as u16 - 1).into())
}

struct Node {
    fx: Fx,
    hub: Arc<ReplHub>,
    sweeper: ReplProducer,
    dir: Arc<Directory>,
}

/// A subscriber's block as the audit records tell it.
type Block = (u32, u16);

struct Cluster {
    n: Vec<Node>,
    cfg: Config,
    owners: Vec<Option<u16>>,
    live: Vec<u16>,
    epoch: u64,
    /// Live port blocks by the records of every node: `block → (node, sub)`.
    held: BTreeMap<Block, (usize, u128)>,
    /// `nat_port_block_alloc` records per subscriber.
    allocs: BTreeMap<u128, usize>,
    mode: SteeringMode,
    /// Rule 4.3 (5), the replicator's part: a member has every home before
    /// it serves its first slice.
    homes_first: bool,
}

fn prefix_of(addr: u128) -> u128 {
    addr & !u128::from(u64::MAX)
}

impl Cluster {
    fn new(members: u16, live: &[u16], modes: &[SteeringMode], extra: &[(&str, &str)]) -> Self {
        let mut e = vec![("192.0.2.0/30", "192.0.2.0/28"), ("table_shards = 1024", "table_shards = 4")];
        e.extend_from_slice(extra);
        let cfg = config(&e);
        let n =
            (0..members).map(|id| Self::empty_node(&cfg, id, members, modes[usize::from(id) % modes.len()])).collect();
        let mut c = Self {
            n,
            cfg,
            owners: vec![None; SLICES],
            live: Vec::new(),
            epoch: 0,
            held: BTreeMap::new(),
            allocs: BTreeMap::new(),
            mode: modes[0],
            homes_first: true,
        };
        c.set_view(live, |_| {});
        c
    }

    fn forward(members: u16, live: &[u16]) -> Self {
        Self::new(members, live, &[SteeringMode::Forward], &[])
    }

    fn ranked(&self, live: &[u16]) -> Vec<Option<u16>> {
        let w = vec![1; self.n.len()];
        (0..SLICES as u16).map(|s| rank(s, live, &w).map(|r| r.0)).collect()
    }

    /// Moves the cluster to the view with `live` members: releases, then
    /// adoptions, one work unit at a time, `each` after every unit. A
    /// member missing from the new view has crashed: its slices are taken
    /// over from a complete replica.
    fn set_view(&mut self, live: &[u16], each: impl FnMut(&mut Self)) {
        let owners = self.ranked(live);
        self.set_owners(live, owners, each);
    }

    fn set_owners(&mut self, live: &[u16], owners: Vec<Option<u16>>, mut each: impl FnMut(&mut Self)) {
        self.pump();
        self.collect();
        self.epoch += 1;
        let old = std::mem::replace(&mut self.owners, owners.clone());
        let was_live = std::mem::replace(&mut self.live, live.to_vec());
        if self.homes_first {
            // Under the old owner table: a home is announced by its owner.
            let new = std::mem::replace(&mut self.owners, old.clone());
            for &m in &was_live {
                self.announce(usize::from(m));
            }
            self.owners = new;
        }
        let crashed: Vec<u16> = was_live.into_iter().filter(|m| !live.contains(m)).collect();
        let moves: Vec<(u16, Option<u16>, u16)> = (0..SLICES as u16)
            .filter_map(|s| {
                let (from, to) = (old[usize::from(s)], owners[usize::from(s)]);
                to.filter(|_| from != to).map(|to| (s, from, to))
            })
            .collect();
        // As in platd: the old owners fence before the view is installed.
        let mut releases = Vec::new();
        let mut inputs: BTreeMap<u16, AdoptInput> = BTreeMap::new();
        for &(s, from, _) in &moves {
            let Some(f) = from else { continue };
            if !crashed.contains(&f) {
                let st = self.n[usize::from(f)].fx.nat.state();
                releases.push((f, st.release_begin(s, Some(BlockReleaseReason::Handover)).unwrap()));
            }
            inputs.insert(s, self.replica(usize::from(f), s));
        }
        for &m in live {
            self.n[usize::from(m)].fx.nat.state().set_slice_owners(&owners);
        }
        each(self);
        for (f, mut r) in releases {
            // A step rescans a subscriber shard from its start, so the
            // budget grows until it reaches the next block: one per step.
            let mut items = 1;
            for i in 0.. {
                assert!(i < 100_000, "release made no progress");
                let before = r.stats();
                let step = self.n[usize::from(f)].fx.nat.state().release_step_items(&mut r, items);
                items = if r.stats() == before { items + 1 } else { 1 };
                each(self);
                if matches!(step, ReleaseStep::Done(_)) {
                    break;
                }
            }
        }
        // A crashed member's blocks go with it.
        self.collect();
        self.held.retain(|_, (n, _)| !crashed.contains(&(*n as u16)));
        for (s, from, to) in moves {
            let mut a = self.adopt_begin(
                s,
                from,
                to,
                inputs.remove(&s).unwrap_or(AdoptInput { in_sync: true, ..AdoptInput::default() }),
            );
            for i in 0.. {
                assert!(i < 100_000, "adoption made no progress");
                let step = self.n[usize::from(to)].fx.nat.state().adopt_step_items(&mut a, 1 + i % 96).unwrap();
                if matches!(step, Step::Done(_)) {
                    break;
                }
                each(self);
            }
            // `Ctl::finish`.
            self.n[usize::from(to)].dir.rehome_slice(s, to, to);
            each(self);
            self.announce(usize::from(to));
            each(self);
        }
        for m in crashed {
            self.restart(usize::from(m));
        }
        // `ViewAdopted`: every member announces its homes again.
        for m in self.live.clone() {
            self.announce(usize::from(m));
        }
        self.pump();
    }

    fn adopt_begin(&self, s: u16, from: Option<u16>, to: u16, input: AdoptInput) -> Adoption {
        let meta = AdoptMeta { epoch: self.epoch, prev_owner: from, reason: AcquireReason::Failback };
        self.n[usize::from(to)].fx.nat.state().adopt_begin(s, AdoptSource::Input(input), meta).unwrap()
    }

    /// What a backup in sync knows of slice `s` of node `f`.
    fn replica(&self, f: usize, s: u16) -> AdoptInput {
        let c = &self.cfg.nat64;
        let map = SliceMap::new(&c.pool, 32).unwrap();
        let sh = Shadow::new(map, c.port_min, c.port_max, c.port_block_size, 120_000, 1 << 20);
        sh.snapshot_begin(s).unwrap();
        let mut cur = Some(ExportCursor::default());
        while let Some(x) = cur {
            let (recs, next) = self.n[f].fx.nat.state().export_slice(s, x, 256);
            sh.snapshot_records(s, &recs).unwrap();
            cur = next;
        }
        sh.snapshot_end_hinted(s, true).unwrap();
        sh.take(s, 0)
    }

    /// A crashed member comes back empty.
    fn restart(&mut self, m: usize) {
        self.n[m] = Self::empty_node(&self.cfg, m as u16, self.n.len() as u16, self.mode);
    }

    fn empty_node(cfg: &Config, id: u16, members: u16, mode: SteeringMode) -> Node {
        let dir = Arc::new(Directory::new(4, 1000));
        let slices = SliceMap::new(&cfg.nat64.pool, 32).unwrap();
        assert_eq!(slices.len(), SLICES);
        let setup = ClusterSetup {
            slices,
            self_id: id,
            steering: mode,
            steer_prefixes: (0..members)
                .map(|m| (m, format!("2001:db8:5e:{:x}::/96", m + 1).parse().unwrap()))
                .collect(),
            directory: dir.clone(),
            tcp_adopt_secs: 300,
            session_hints: true,
            udp_hints: None,
            quarantine_secs: 600,
            reserve_ahead: 2,
        };
        let clock = Clock::new();
        let (sink, rx) = AuditSink::bounded(1 << 14);
        let nat = Nat64::new_cluster(cfg, setup, sink, clock.clone()).unwrap();
        let (hub, mut prods) = ReplHub::new(2, 1 << 12, SLICES);
        let sweeper = prods.pop().unwrap();
        let ctx = nat.new_worker(Arc::new(Counters::default()), id).with_repl(prods.pop().unwrap());
        Node { fx: Fx { nat, clock, rx, ctx }, hub, sweeper, dir }
    }

    /// `Replicator::announce_homes`: every home of `m` to the others.
    fn announce(&mut self, m: usize) {
        self.pump();
        let (mut homes, mut shard) = (Vec::new(), Some(0));
        while let Some(s) = shard {
            shard = self.n[m].fx.nat.state().local_homes(s, 64, &mut homes);
        }
        for (sub, slice) in homes {
            self.sub_home(m, sub, slice);
        }
    }

    /// `Replicator::on_data`: accepted only from the slice's owner.
    fn sub_home(&self, from: usize, sub: u128, slice: u16) {
        if self.owners[usize::from(slice)] == Some(from as u16) {
            for &j in self.live.iter().filter(|&&j| usize::from(j) != from) {
                self.n[usize::from(j)].dir.insert(sub, Home { node: from as u16, slice });
            }
        }
    }

    /// Delivers the directory records of every ring.
    fn pump(&mut self) {
        for i in 0..self.n.len() {
            let mut v = Vec::new();
            while self.n[i].hub.drain(1024, &mut v) > 0 {}
            for r in v {
                match r {
                    ReplRecord::SubHome { sub, slice } => self.sub_home(i, sub, slice),
                    ReplRecord::SubGone { sub } => {
                        for (_, x) in self.n.iter().enumerate().filter(|(j, _)| *j != i) {
                            x.dir.remove(sub, i as u16);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Follows the attribution records; fails on a block held twice.
    fn collect(&mut self) {
        for i in 0..self.n.len() {
            for e in events(&self.n[i].fx) {
                match e {
                    Event::PortBlockAlloc { sub, v4, port_lo, .. } => {
                        *self.allocs.entry(sub).or_default() += 1;
                        let old = self.held.insert((v4, port_lo), (i, sub));
                        assert_eq!(old, None, "block {v4:#x}:{port_lo} allocated while held");
                    }
                    Event::PortBlockAdopt { adopt, .. } => {
                        let old = self.held.insert((adopt.v4, adopt.port_lo), (i, adopt.sub));
                        assert_eq!(old, None, "block adopted while held");
                    }
                    Event::PortBlockRelease { v4, port_lo, sub, .. } => {
                        assert_eq!(self.held.remove(&(v4, port_lo)), Some((i, sub)));
                    }
                    _ => {}
                }
            }
        }
    }

    /// Blocks `sub` holds now, over every node.
    fn blocks(&mut self, addr: u128) -> Vec<(usize, Block)> {
        self.collect();
        self.held.iter().filter(|(_, (_, s))| *s == prefix_of(addr)).map(|(b, (n, _))| (*n, *b)).collect()
    }

    /// The network: `pkt` enters at `edge`; a packet sent to a member's
    /// steering prefix is delivered there, once. Returns the node that
    /// translated and its output.
    fn send(&mut self, edge: usize, pkt: &[u8]) -> Result<(usize, Vec<Vec<u8>>), DropReason> {
        let out = run_all(&mut self.n[edge].fx, pkt)?;
        let Some(to) = out.first().and_then(|p| steered_to(p)) else { return Ok((edge, out)) };
        assert_eq!(out.len(), 1);
        assert_ne!(to, edge, "sent to itself");
        assert_eq!((&out[0][..24], &out[0][40..]), (&pkt[..24], &pkt[40..]), "only the destination changes");
        let got = run_all(&mut self.n[to].fx, &out[0])?;
        assert!(got.iter().all(|p| steered_to(p).is_none()), "a second hop");
        Ok((to, got))
    }

    fn udp(&mut self, edge: usize, s: u128, port: u16) -> Result<(usize, (u32, u16)), DropReason> {
        self.send(edge, &udp6(s, port, SERVER, 53, b"q")).map(|(n, o)| (n, tuple4(&o[0])))
    }

    /// `n` subscribers first seen at `edge`: `(address, mapping, node)`.
    fn subscribers(&mut self, edge: usize, n: u16) -> Vec<(u128, (u32, u16), usize)> {
        let v = (1..=n)
            .map(|i| {
                let (at, m) = self.udp(edge, sub(i, 1), 1000).unwrap();
                (sub(i, 1), m, at)
            })
            .collect();
        self.pump();
        v
    }

    fn drops(&self, n: usize, d: DropReason) -> u64 {
        self.n[n].fx.ctx.counters.drops(d)
    }

    fn count(&self, n: usize, c: Counter) -> u64 {
        self.n[n].fx.ctx.counters.get(c)
    }

    fn advance(&self, d: Duration) {
        self.n.iter().for_each(|n| {
            n.fx.clock.advance(d);
        });
    }
}

fn tuple4(p: &[u8]) -> (u32, u16) {
    assert_eq!(p[0] >> 4, 4);
    (be32(p, 12), be16(p, 20))
}

/// Two members: every subscriber is first seen on A while B is away, then B
/// joins. Returns the cluster and one subscriber whose block went to B.
fn moved(mode: SteeringMode) -> (Cluster, u128, (u32, u16)) {
    let mut c = Cluster::new(2, &[0], &[mode], &[]);
    let subs = c.subscribers(0, 24);
    c.set_view(&[0, 1], |_| {});
    let (s, m, _) = *subs.iter().find(|x| c.owners[(x.1.0 & 0xf) as usize] == Some(1)).unwrap();
    (c, s, m)
}

fn frag6(full: &[u8], id: u32, cut: usize) -> Vec<Vec<u8>> {
    let (src, dst) = (be128(full, 8), be128(full, 24));
    let l4 = &full[40..];
    [(0, cut), (cut, l4.len() - cut)]
        .iter()
        .map(|&(off, len)| {
            let mut p = vec![0u8; 48 + len];
            write_v6_header(&mut p, 0, (8 + len) as u16, proto::FRAGMENT, 64, src, dst);
            p[40] = full[6];
            put16(&mut p, 42, ((off / 8) as u16) << 3 | u16::from(off + len < l4.len()));
            put32(&mut p, 44, id);
            p[48..].copy_from_slice(&l4[off..off + len]);
            p
        })
        .collect()
}

/// ICMPv6 error `ty` from `router` about `quoted`, to `dst`.
fn err6(router: u128, dst: u128, ty: u8, rest: u32, quoted: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 48 + quoted.len()];
    write_v6_header(&mut p, 0, (8 + quoted.len()) as u16, proto::ICMPV6, 64, router, dst);
    p[40] = ty;
    put32(&mut p, 44, rest);
    p[48..].copy_from_slice(quoted);
    let c = ck::finish(ck::pseudo_v6(router, dst, proto::ICMPV6, p.len() as u32 - 40) + ck::sum(&p[40..]));
    put16(&mut p, 42, c);
    p
}

/// IPv4 output without its Identification and header checksum (random).
fn stable(p: &[u8]) -> Vec<u8> {
    let mut p = p.to_vec();
    if p[0] >> 4 == 4 {
        p[4..6].fill(0);
        p[10..12].fill(0);
    }
    p
}

/// Every kind of traffic of a subscriber homed on B gives the same output
/// whether it reaches B directly or through A, and A keeps nothing.
#[test]
fn every_traffic_kind_reaches_the_owner() {
    let (mut c, s, m) = moved(SteeringMode::Forward);
    c.collect();
    let (allocs, before) = (c.allocs.clone(), c.n[0].fx.nat.state().subscriber_count());
    // The mapping made during the outage, and a new flow of the same block.
    assert_eq!(c.udp(1, s, 1000), Ok((1, m)));
    assert_eq!(c.udp(0, s, 1000), Ok((1, m)));
    let (at, m2) = c.udp(0, s, 1001).unwrap();
    assert_eq!((at, m2.0), (1, m.0), "same address (RFC 4787 REQ-2)");
    // TCP: SYN, then a segment mid-flow.
    let (at, o) = c.send(0, &tcp6(s, 2000, SERVER, 443, SYN)).unwrap();
    assert_eq!(at, 1);
    let t = tuple4(&o[0]);
    assert!(run(&mut c.n[1].fx, &tcp4(SERVER, 443, t.0, t.1, SYN | ACK)).is_ok());
    let mut pkts = vec![
        tcp6(s, 2000, SERVER, 443, ACK),
        udp6(s, 1001, SERVER, 53, &[7; 333]),
        echo6(s, 77, SERVER),
        // Hop limit 1 at the owner: the error names the client's address.
        {
            let mut p = udp6(s, 1001, SERVER, 53, b"ttl");
            p[7] = 1;
            p
        },
    ];
    // Path MTU: a router's error, whichever node it reaches.
    let back = run(&mut c.n[1].fx, &udp4(SERVER, 53, m.0, m.1, &[9; 1200])).unwrap();
    pkts.push(err6(0x2001_0db8_00ff << 80 | 1, synth(SERVER), 2, 1280, &back));
    pkts.push(err6(s, synth(SERVER), 1, 0, &back[..200]));
    for (i, p) in pkts.iter().enumerate() {
        let (_, direct) = c.send(1, p).unwrap();
        if i == 3 {
            // A answers itself: the packet ends there anyway.
            let mut q = p.clone();
            q[24..40].copy_from_slice(&steer_dst(1, SERVER).to_be_bytes());
            assert_eq!(run(&mut c.n[1].fx, &q).unwrap(), direct[0]);
            assert_eq!(be128(&direct[0], 8), synth(SERVER));
            continue;
        }
        let (at, via) = c.send(0, p).unwrap();
        assert_eq!(at, 1, "packet {i}");
        assert_eq!(stable(&via[0]), stable(&direct[0]), "packet {i}");
    }
    // Fragments, both orders, UDP and (reassembled at the owner) echo.
    let udp = udp6(s, 1001, SERVER, 53, &[5; 400]);
    let mut echo = echo6(s, 78, SERVER);
    echo.resize(48 + 400, 3);
    put16(&mut echo, 4, 408);
    l4_sum6(&mut echo, s, synth(SERVER), proto::ICMPV6, 2);
    for (k, full) in [&udp, &echo].into_iter().enumerate() {
        for rev in [false, true] {
            let mut bytes = 0;
            let mut f = frag6(full, 100 + k as u32 * 2 + u32::from(rev), 104);
            if rev {
                f.reverse();
            }
            for p in &f {
                let (at, out) = c.send(0, p).unwrap();
                assert_eq!(at, 1);
                bytes += out.iter().map(|o| o.len() - 20).sum::<usize>();
            }
            assert_eq!(bytes, full.len() - 40, "kind {k} reversed {rev}");
        }
    }
    // The sending node: no state, no attribution record.
    c.collect();
    assert_eq!(c.allocs, allocs, "no block for any of it");
    assert_eq!(c.n[0].fx.nat.state().subscriber_count(), before);
    assert_eq!(c.n[0].fx.ctx.fragment_entries(), 0);
    let sent = c.count(0, Counter::ClusterSteerForwarded);
    assert_eq!(c.count(1, Counter::ClusterSteerReceived), sent + 1);
    assert_eq!(c.drops(0, DropReason::Missteered), 0);
}

/// What the owner checks for direct traffic it checks for steered traffic,
/// and A forwards nothing it would not have translated.
#[test]
fn boundary_checks_run_on_both_nodes() {
    let (mut c, s, _) = moved(SteeringMode::Forward);
    let steered = |mut p: Vec<u8>| {
        let v4 = be128(&p, 24) as u32;
        p[24..40].copy_from_slice(&steer_dst(1, v4).to_be_bytes());
        p
    };
    let stranger = 0x2001_0db8_0900 << 80 | 1;
    let loopback = udp6(s, 1, 0x7f00_0001, 53, b"x");
    for (p, want) in
        [(udp6(stranger, 1, SERVER, 53, b"x"), DropReason::SrcNotAllowed), (loopback, DropReason::DstForbidden)]
    {
        assert_eq!(run_all(&mut c.n[0].fx, &p).unwrap_err(), want);
        assert_eq!(run_all(&mut c.n[1].fx, &steered(p)).unwrap_err(), want);
    }
    for p in frag6(&udp6(stranger, 1, SERVER, 53, &[0; 300]), 5, 104) {
        assert_eq!(run_all(&mut c.n[0].fx, &p).unwrap_err(), DropReason::SrcNotAllowed);
        assert_eq!(run_all(&mut c.n[1].fx, &steered(p)).unwrap_err(), DropReason::SrcNotAllowed);
    }
    // Another member's steering prefix is not ours.
    let mut p = udp6(s, 1, SERVER, 53, b"x");
    p[24..40].copy_from_slice(&steer_dst(0, SERVER).to_be_bytes());
    assert_eq!(run_all(&mut c.n[1].fx, &p).unwrap_err(), DropReason::DstNotTranslatable);
    assert_eq!(c.count(0, Counter::ClusterSteerForwarded), 0);
}

/// Rolling change: a member still in mode `drop` accepts steered packets,
/// and forwards none of its own.
#[test]
fn a_drop_mode_member_accepts_but_does_not_forward() {
    let mut c = Cluster::new(2, &[0], &[SteeringMode::Forward, SteeringMode::Drop], &[]);
    let subs = c.subscribers(0, 24);
    c.set_view(&[0, 1], |_| {});
    for (s, m, _) in subs {
        let owner = usize::from(c.owners[(m.0 & 0xf) as usize].unwrap());
        assert_eq!(c.udp(0, s, 1000), Ok((owner, m)));
        let want = if owner == 1 { Ok((1, m)) } else { Err(DropReason::Missteered) };
        assert_eq!(c.udp(1, s, 1000), want);
        let tcp = c.send(1, &tcp6(s, 9, SERVER, 443, ACK));
        assert_eq!(tcp.unwrap_err(), DropReason::TcpNoState);
    }
    assert_eq!(c.count(1, Counter::ClusterSteerForwarded), 0);
}

/// Traffic of every kind from every live member while slices move, one work
/// unit at a time. `check` sees each subscriber's blocks after each unit.
fn storm(
    c: &mut Cluster,
    subs: &[(u128, (u32, u16), usize)],
    live: &[u16],
    mut check: impl FnMut(u128, &[(usize, Block)]),
) {
    let mut t = 0usize;
    c.set_view(live, |c| {
        t += 1;
        // Three subscribers per unit, in turn; ports from a small set, so
        // no subscriber can need a second block.
        for k in 0..3 {
            let (s, ..) = subs[(t * 3 + k) % subs.len()];
            for edge in c.live.clone() {
                let e = usize::from(edge);
                let port = 1000 + (t % 7) as u16;
                let _ = c.udp(e, s, port);
                let _ = c.send(e, &tcp6(s, port, SERVER, 443, if t.is_multiple_of(2) { SYN } else { ACK }));
                let _ = c.send(e, &echo6(s, port, SERVER));
                for f in frag6(&udp6(s, port + 100, SERVER, 53, &[1; 200]), t as u32, 104) {
                    let _ = c.send(e, &f);
                }
            }
        }
        if t.is_multiple_of(5) {
            c.n.iter().for_each(|n| {
                n.fx.nat.state().sweep_with(Some(&n.sweeper));
            });
        }
        c.pump();
        // SEC-001: the maintained flag never goes stale during a move.
        for n in &c.n {
            let (kept, scanned) = n.fx.nat.state().own_slices_active_check();
            assert_eq!(kept, scanned, "unit {t}");
        }
        for (s, ..) in subs {
            let b = c.blocks(*s);
            check(*s, &b);
        }
    });
}

/// Rules 1-3 (POAM-017 (b)): no subscriber gets a second block or a second
/// home at any point of a join, a leave or a second join.
#[test]
fn no_second_home_while_slices_move() {
    let mut c = Cluster::forward(3, &[0]);
    let subs = c.subscribers(0, 24);
    for live in [&[0, 1][..], &[0, 1, 2], &[1, 2], &[0, 1, 2], &[0]] {
        storm(&mut c, &subs, live, |s, b| assert!(b.len() <= 1, "{s:#x} holds {b:x?} (view {live:?})"));
        for (s, m, _) in &subs {
            let want = usize::from(c.owners[(m.0 & 0xf) as usize].unwrap());
            assert_eq!(c.blocks(*s).iter().map(|b| (b.0, b.1.0)).collect::<Vec<_>>(), [(want, m.0)]);
            for &e in live {
                let (at, got) = c.udp(usize::from(e), *s, 1003).unwrap();
                assert_eq!((at, got.0), (want, m.0), "one owner, one address, from edge {e}");
            }
        }
    }
    assert!(c.allocs.values().all(|n| *n == 1), "one allocation per subscriber, ever: {:?}", c.allocs);
}

/// What the engine cannot do alone: a member that serves its first slice
/// before it knows the homes of the others takes their subscribers for new
/// ones, even those whose slice does not move. The replicator must deliver
/// the homes before `SnapshotEnd` (rule 4.3 (5)).
#[test]
fn a_joining_member_needs_the_homes_first() {
    let mut c = Cluster::forward(2, &[0]);
    c.homes_first = false;
    let subs = c.subscribers(0, 24);
    let mut second = 0;
    storm(&mut c, &subs, &[0, 1], |_, b| second += usize::from(b.len() > 1));
    assert!(second > 0);
}

/// The same traffic in mode `drop` does produce second blocks, so the test
/// above exercises the windows the rules close (and `drop` is unchanged).
#[test]
fn the_windows_are_real_in_drop_mode() {
    let mut c = Cluster::new(3, &[0], &[SteeringMode::Drop], &[]);
    let subs = c.subscribers(0, 24);
    let mut second = 0;
    storm(&mut c, &subs, &[0, 1], |_, b| second += usize::from(b.len() > 1));
    assert!(second > 0);
}

/// An adoption given up half way leaves its subscribers' homes known.
#[test]
fn abandoned_adoption_creates_no_second_home() {
    let mut c = Cluster::forward(3, &[0]);
    let subs = c.subscribers(0, 24);
    // Node 0 gave slice s to node 1, which gives up at every stage.
    let (s, m, _) = subs[0];
    let slice = (m.0 & 0xf) as u16;
    let input = c.replica(0, slice);
    let mut owners = c.owners.clone();
    owners[usize::from(slice)] = Some(1);
    c.owners = owners.clone();
    c.live = vec![0, 1];
    c.n[0].fx.nat.state().release_slice(slice, Some(BlockReleaseReason::Handover));
    for x in &c.n {
        x.fx.nat.state().set_slice_owners(&owners);
    }
    // Node 1 learnt the home from node 0 before.
    assert!(c.n[1].dir.insert(prefix_of(s), Home { node: 0, slice }));
    let mut total = 0;
    for stop in 0.. {
        let mut a = c.adopt_begin(slice, Some(0), 1, input.clone());
        let mut done = false;
        for _ in 0..stop * 40 {
            match c.n[1].fx.nat.state().adopt_step_items(&mut a, 1).unwrap() {
                Step::Done(_) => done = true,
                Step::More => {}
            }
        }
        if done {
            break;
        }
        while !c.n[1].fx.nat.state().adopt_abandon_items(&mut a, 1 + total % 96) {
            for e in [0, 1] {
                assert_eq!(c.udp(e, s, 1005).unwrap_err(), DropReason::ClusterFenced);
            }
            total += 1;
        }
        for e in [0, 1] {
            assert_eq!(c.udp(e, s, 1005).unwrap_err(), DropReason::ClusterFenced);
        }
    }
    assert!(total > 10, "{total}");
    c.collect();
    assert_eq!(c.allocs[&prefix_of(s)], 1);
    assert_eq!(c.udp(0, s, 1005).map(|x| (x.0, x.1.0)), Ok((1, m.0)));
}

/// The sweeper leaves an idle block of a fenced slice to the release: were
/// the subscriber removed first, it would come back as a new one.
#[test]
fn sweeper_does_not_forget_a_subscriber_of_a_fenced_slice() {
    for (mode, blocks) in [(SteeringMode::Forward, 0), (SteeringMode::Drop, 1)] {
        let mut c = Cluster::new(2, &[0], &[mode], &[]);
        let (s, m, _) = c.subscribers(0, 1)[0];
        let slice = (m.0 & 0xf) as u16;
        c.n[0].fx.nat.state().fence_slice(slice);
        for _ in 0..4 {
            c.advance(Duration::from_secs(301));
            c.n[0].fx.nat.state().sweep();
        }
        let _ = c.udp(0, s, 1001);
        let elsewhere = c.blocks(s).iter().filter(|b| b.1.0 != m.0).count();
        assert_eq!(elsewhere, blocks, "{mode:?}");
        if mode == SteeringMode::Forward {
            assert_eq!(c.drops(0, DropReason::ClusterFenced), 1);
            // Regained: the block is still there and serves.
            c.n[0].fx.nat.state().set_slice_state(slice, SliceState::Active);
            assert_eq!(c.udp(0, s, 1001).unwrap().1.0, m.0);
        }
    }
}

/// Rules 3 and 4, and a steered packet for a subscriber the owner may still
/// be adopting.
#[test]
fn home_slice_state_decides() {
    let mut c = Cluster::forward(2, &[0]);
    let a = 0;
    let s = sub(9, 1);
    let st = |c: &Cluster, x| c.n[a].fx.nat.state().set_slice_state(3, x);
    // The owner is unknown: nothing is created on a guess.
    let mut owners = c.owners.clone();
    owners[3] = None;
    c.n[a].fx.nat.state().set_slice_owners(&owners);
    c.n[a].dir.insert(prefix_of(s), Home { node: 1, slice: 3 });
    assert_eq!(c.udp(a, s, 1).unwrap_err(), DropReason::ClusterFenced);
    assert_eq!(c.send(a, &tcp6(s, 1, SERVER, 443, ACK)).unwrap_err(), DropReason::ClusterFenced);
    // Ours, not Active yet.
    owners[3] = Some(0);
    c.n[a].fx.nat.state().set_slice_owners(&owners);
    st(&c, SliceState::Fenced);
    assert_eq!(c.udp(a, s, 1).unwrap_err(), DropReason::ClusterFenced);
    // Unknown subscribers: served when they come from the access side,
    // refused when a peer sent them.
    let t = sub(10, 1);
    let mut p = udp6(t, 1, SERVER, 53, b"q");
    p[24..40].copy_from_slice(&steer_dst(0, SERVER).to_be_bytes());
    assert_eq!(run(&mut c.n[a].fx, &p).unwrap_err(), DropReason::ClusterFenced);
    assert!(c.udp(a, sub(11, 1), 1).is_ok());
    // Active, and the subscriber is not in it: a stale entry.
    st(&c, SliceState::Active);
    assert!(run(&mut c.n[a].fx, &p).is_ok());
    assert!(c.udp(a, s, 1).is_ok());
}

/// Two entries that name each other: refused for 10 s, then healed by the
/// node that knows the subscriber is not there, without a second home.
#[test]
fn stale_homes_heal_after_ten_seconds() {
    let mut c = Cluster::forward(2, &[0, 1]);
    let slice_of = |c: &Cluster, m| c.owners.iter().position(|o| *o == Some(m)).unwrap() as u16;
    let s = sub(5, 1);
    let homes = [Home { node: 1, slice: slice_of(&c, 1) }, Home { node: 0, slice: slice_of(&c, 0) }];
    c.n[0].dir.insert(prefix_of(s), homes[0]);
    c.n[1].dir.insert(prefix_of(s), homes[1]);
    // The view is old, the loop is new.
    c.advance(Duration::from_secs(60));
    for i in 0..10 {
        let r =
            if i % 2 == 0 { c.udp(0, s, 1).map(|_| ()) } else { c.send(0, &tcp6(s, 2, SERVER, 443, ACK)).map(|_| ()) };
        assert_eq!(r.unwrap_err(), DropReason::SteerLoop, "after {i} s");
        c.pump();
        assert_eq!(c.n[0].dir.home_of(prefix_of(s)), Some(homes[0]));
        c.advance(Duration::from_secs(1));
    }
    assert_eq!(c.udp(0, s, 1).unwrap_err(), DropReason::SteerLoop, "the packet that reports it");
    c.pump();
    assert_eq!(c.n[0].dir.home_of(prefix_of(s)), None);
    assert_eq!(c.n[1].dir.home_of(prefix_of(s)), Some(homes[1]), "not touched on a guess");
    assert_eq!(c.udp(0, s, 1).unwrap().0, 0);
    c.pump();
    // The other direction now works too.
    assert_eq!(c.udp(1, s, 1).unwrap().0, 0);
    assert_eq!(c.blocks(s).len(), 1);
    assert_eq!(c.drops(1, DropReason::SteerLoop), 11);
    assert_eq!((c.count(0, Counter::ClusterSteerHealed), c.count(1, Counter::ClusterSteerHealed)), (0, 1));
}

/// No report while the view is younger than 10 s, or for a subscriber that
/// is here (a TCP segment of a flow that no longer exists).
#[test]
fn a_loop_is_not_reported_under_a_new_view_or_for_a_local_subscriber() {
    let gone = |c: &Cluster| {
        let mut v = Vec::new();
        while c.n[1].hub.drain(64, &mut v) > 0 {}
        v.iter().filter(|r| matches!(r, ReplRecord::SubGone { .. })).count()
    };
    for (new_view, local) in [(false, false), (true, false), (false, true)] {
        let mut c = Cluster::forward(2, &[0, 1]);
        let slice = |m| c.owners.iter().position(|o| *o == Some(m)).unwrap() as u16;
        let (h0, h1) = (Home { node: 1, slice: slice(1) }, Home { node: 0, slice: slice(0) });
        let s = sub(5, 1);
        if local {
            assert_eq!(c.udp(1, s, 1).unwrap().0, 1);
        }
        c.n[0].dir.insert(prefix_of(s), h0);
        c.n[1].dir.insert(prefix_of(s), h1);
        c.advance(Duration::from_secs(60));
        let _ = gone(&c);
        for _ in 0..15 {
            if new_view {
                c.n[1].fx.nat.state().set_slice_owners(&c.owners);
            }
            assert_eq!(c.send(0, &tcp6(s, 9, SERVER, 443, ACK)).unwrap_err(), DropReason::SteerLoop);
            c.advance(Duration::from_secs(1));
        }
        assert_eq!(gone(&c), usize::from(!new_view && !local), "new view {new_view}, local {local}");
    }
}

/// Modes `drop` and `count` neither resolve homes through the view nor
/// record moved subscribers.
#[test]
fn other_modes_leave_the_directory_alone() {
    for mode in [SteeringMode::Drop, SteeringMode::Count] {
        let (mut c, s, m) = moved(mode);
        assert_eq!(c.udp(1, s, 1000), Ok((1, m)));
        let r = c.udp(0, s, 1000);
        assert_eq!(r.is_ok(), mode == SteeringMode::Count);
        assert_eq!(c.count(0, Counter::ClusterSteerForwarded), 0);
        assert_eq!(c.count(0, Counter::ClusterSteerMissteered), 1);
        // A release alone writes no entry.
        let slice = (m.0 & 0xf) as u16;
        c.n[0].dir.remove(prefix_of(s), 1);
        c.n[1].fx.nat.state().release_slice(slice, None);
        assert_eq!(c.n[1].dir.home_of(prefix_of(s)), None);
    }
}

/// The share of subscribers, first seen while B was away, that B's return
/// cuts off at a random node: about half with `drop`, none with `forward`.
#[test]
fn failback_loss_with_and_without_forwarding() {
    for mode in [SteeringMode::Drop, SteeringMode::Forward] {
        let mut c = Cluster::new(2, &[0], &[mode], &[]);
        let subs = c.subscribers(0, 200);
        c.set_view(&[0, 1], |_| {});
        let lost = subs.iter().enumerate().filter(|(i, (s, ..))| c.udp(i % 2, *s, 1000).is_err()).count();
        match mode {
            SteeringMode::Forward => assert_eq!(lost, 0),
            _ => assert!((60..=140).contains(&lost), "{lost} of 200"),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    /// Random view sequences over 2-5 members (joins, crashes, restarts
    /// with an empty directory) and random edges: once the members agree on
    /// the view, every subscriber reaches its one owner in at most one hop
    /// (`Cluster::send` fails on a second) and keeps its address.
    #[test]
    fn one_hop_once_views_agree(
        members in 2u16..=5,
        views in prop::collection::vec(1u8..32, 1..6),
        edges in prop::collection::vec(any::<prop::sample::Index>(), 40),
    ) {
        let all: Vec<u16> = (0..members).collect();
        let mut c = Cluster::forward(members, &all);
        let mut subs: Vec<(u128, u32)> = Vec::new();
        for (v, bits) in views.into_iter().enumerate() {
            let live: Vec<u16> = all.iter().copied().filter(|m| bits & (1 << m) != 0).collect();
            // At least one member stays, as a view change needs a survivor.
            if !live.iter().any(|m| c.live.contains(m)) {
                continue;
            }
            for k in 0..8u16 {
                let e = usize::from(*edges[usize::from(k)].get(&c.live));
                let s = sub(1 + v as u16 * 8 + k, 1);
                subs.push((s, c.udp(e, s, 1000).unwrap().1.0));
            }
            c.set_view(&live, |_| {});
            for (i, (s, addr)) in subs.iter().enumerate() {
                let e = usize::from(*edges[i % edges.len()].get(&live));
                let owner = usize::from(c.owners[(addr & 0xf) as usize].unwrap());
                let (at, got) = c.udp(e, *s, 1000).unwrap();
                prop_assert_eq!((at, got.0), (owner, *addr));
                prop_assert_eq!(c.blocks(*s).len(), 1);
            }
        }
        prop_assert!(c.allocs.values().all(|n| *n == 1));
    }
}

/// Hostile input, limits, audit and concurrency of the same paths (QA).
#[path = "steer/qa.rs"]
mod qa;
