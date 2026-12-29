//! `cluster.steering.mode = "forward"` (POAM-017 (b)) over the real control
//! plane, replicator and peer channel. The test is the network: it gives a
//! packet to any member and carries a steered packet to the member whose
//! steering prefix it is addressed to.

use std::collections::BTreeMap;

use plat_common::config::SteeringMode;
use plat_common::{Counter, DropReason};
use plat_packet::be128;

use super::*;

mod qa;

const STEER_NET: u128 = 0x2001_0db8_005e_0000_0000_0000_0000_0000;

fn steer(mut c: Config, mode: SteeringMode) -> Config {
    c.translation.cluster_interfaces = vec!["eth1".into()];
    for m in &mut c.cluster.members {
        m.steer_prefix = Some(format!("2001:db8:5e:{}::/96", m.id + 1).parse().unwrap());
    }
    c.cluster.steering.mode = Some(mode);
    c.validate().unwrap();
    c
}

fn sub_addr(i: usize) -> u128 {
    0x2001_0db8_0100_0000_0000_0000_0000_0000 | ((i as u128) << 64) | 1
}

/// Members of one cluster by id (`None`: down), and every event log any of
/// them wrote, also before a restart.
struct Bed {
    /// Kept alive: certificates and state directories.
    _pki: Pki,
    _dirs: Vec<ShortDir>,
    w: Option<ClusterHandle>,
    cfgs: Vec<Config>,
    n: Vec<Option<Node>>,
    logs: Vec<Events>,
}

type Mapping = (u32, u16);

impl Bed {
    /// Two members get a witness.
    fn new(modes: &[SteeringMode], tune: impl Fn(&mut Config)) -> Self {
        let pki = Pki::new();
        let l = Layout::new(modes.len(), modes.len() == 2);
        let dirs: Vec<ShortDir> = (0..=modes.len()).map(|i| ShortDir::new(&format!("s{i}"))).collect();
        let w = l
            .witness
            .map(|_| super::super::witness::start(&witness_file(&l, &pki, &dirs[2].0), collector(4096).0).unwrap());
        let cfgs = modes
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let mut c = steer(member_cfg(&l, i as u16, l.ports[i], &pki, &dirs[i].0, "", None), *m);
                tune(&mut c);
                c
            })
            .collect();
        Self { _pki: pki, _dirs: dirs, w, cfgs, n: modes.iter().map(|_| None).collect(), logs: Vec::new() }
    }

    fn start(&mut self, i: usize) {
        let n = Node::start(self.cfgs[i].clone());
        self.logs.push(n.events.clone());
        self.n[i] = Some(n);
    }

    fn kill(&mut self, i: usize) {
        if let Some(mut n) = self.n[i].take() {
            n.kill();
        }
    }

    fn node(&self, i: usize) -> &Node {
        self.n[i].as_ref().unwrap()
    }

    fn repl(&self, i: usize) -> Arc<Mutex<crate::cluster::replicator::Replicator>> {
        self.node(i).h().shared.repl.clone().unwrap()
    }

    fn up(&self) -> Vec<usize> {
        (0..self.n.len()).filter(|i| self.n[*i].is_some()).collect()
    }

    /// Every running member serves, all 16 slices are served.
    fn settled(&self) -> bool {
        let v = live(&self.n);
        v.iter().all(|n| n.active() > 0) && total_active(&v) == 16
    }

    fn wait_settled(&self, what: &str) {
        wait(what, Duration::from_secs(20), || self.settled());
        wait_protected(&live(&self.n));
    }

    /// `pkt` arrives at member `at`; at most one hop to another member.
    /// The member that translated it and the mapping.
    fn via(&mut self, at: usize, pkt: &[u8]) -> Option<(usize, Mapping)> {
        let mut out = run(self.n[at].as_mut()?, pkt)?;
        let mut by = at;
        if out[0] >> 4 == 6 {
            let d = be128(&out, 24);
            assert_eq!(d >> 80, STEER_NET >> 80, "an IPv6 result is a steered packet");
            by = usize::from((d >> 64) as u16) - 1;
            assert_ne!(by, at);
            out = run(self.n[by].as_mut()?, &out)?;
            assert_eq!(out[0] >> 4, 4, "at most one hop");
        }
        Some((by, (be32(&out, 12), be16(&out, 20))))
    }

    fn udp(&mut self, at: usize, sub: usize, sport: u16) -> Option<(usize, Mapping)> {
        self.via(at, &udp6(sub_addr(sub), sport, b"x"))
    }

    /// New subscribers `subs`, each through one of the members up.
    fn load(&mut self, subs: std::ops::Range<usize>) -> BTreeMap<usize, Mapping> {
        let up = self.up();
        subs.map(|i| {
            let at = up[i % up.len()];
            let t = Instant::now();
            loop {
                if let Some((_, m)) = self.udp(at, i, 40_000) {
                    break (i, m);
                }
                assert!(t.elapsed() < Duration::from_secs(10), "no block for subscriber {i}");
                std::thread::sleep(Duration::from_millis(1));
            }
        })
        .collect()
    }

    /// Every member up holds each subscriber or knows its home.
    fn wait_known(&self, subs: &BTreeMap<usize, Mapping>) {
        wait("homes known everywhere", Duration::from_secs(5), || {
            live(&self.n).iter().all(|n| {
                let st = n.nat.state();
                subs.keys().all(|&i| {
                    st.has_subscriber(sub_addr(i)) || st.directory().unwrap().home_of(sub_addr(i) - 1).is_some()
                })
            })
        });
    }

    /// Through every member: the old flow keeps its mapping, a new flow
    /// gets the same IPv4 address.
    fn check_reachable(&mut self, subs: &BTreeMap<usize, Mapping>, sport: u16) {
        self.wait_known(subs);
        for (&i, &m) in subs {
            for at in self.up() {
                assert_eq!(self.udp(at, i, 40_000).map(|x| x.1), Some(m), "subscriber {i} via member {at}");
                let new = self.udp(at, i, sport + at as u16);
                assert_eq!(new.map(|x| x.1.0), Some(m.0), "new flow of subscriber {i} via member {at}");
            }
        }
    }

    /// Each subscriber was given exactly one block, ever, by any member.
    fn check_one_block(&self, subs: &BTreeMap<usize, Mapping>) {
        let count = || {
            let mut c: BTreeMap<u128, usize> = BTreeMap::new();
            for l in &self.logs {
                for e in l.lock().iter() {
                    if let Event::PortBlockAlloc { sub, .. } = e {
                        *c.entry(*sub).or_default() += 1;
                    }
                }
            }
            c
        };
        wait("allocation records", Duration::from_secs(5), || count().len() >= subs.len());
        let c = count();
        for &i in subs.keys() {
            assert_eq!(c.get(&(sub_addr(i) - 1)), Some(&1), "blocks of subscriber {i}");
        }
    }

    /// Traffic of `subs` through every member until the cluster has
    /// settled, plus one new subscriber per round (added to `subs`).
    fn traffic_until_settled(&mut self, subs: &mut BTreeMap<usize, Mapping>) {
        let t = Instant::now();
        let mut next = 5_000;
        // A new subscriber's home needs some ms to reach the other members.
        let mut fresh: Vec<(usize, Instant)> = Vec::new();
        while !self.settled() {
            assert!(t.elapsed() < Duration::from_secs(25), "not settled");
            let ids: Vec<usize> = subs.keys().copied().collect();
            fresh.retain(|f| f.1.elapsed() < Duration::from_millis(200));
            for i in ids {
                if fresh.iter().any(|f| f.0 == i) {
                    continue;
                }
                for at in self.up() {
                    if let Some((_, m)) = self.udp(at, i, 40_000) {
                        assert_eq!(m, subs[&i], "subscriber {i} via member {at} during the move");
                    }
                }
            }
            let up = self.up();
            if let Some((_, m)) = self.udp(up[next % up.len()], next, 40_000) {
                subs.insert(next, m);
                fresh.push((next, Instant::now()));
            }
            next += 1;
            std::thread::sleep(Duration::from_millis(5));
        }
        wait_protected(&live(&self.n));
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        self.n.clear();
        if let Some(w) = self.w.take() {
            w.shutdown();
        }
    }
}

/// The IP packet a node sends for `pkt`.
fn run(n: &mut Node, pkt: &[u8]) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; HEADROOM + 2048];
    buf[HEADROOM..HEADROOM + pkt.len()].copy_from_slice(pkt);
    match n.nat.process(&mut buf, HEADROOM, pkt.len(), &mut n.ctx) {
        Verdict::Forward { start, len } => Some(buf[start..start + len].to_vec()),
        _ => None,
    }
}

const FWD: SteeringMode = SteeringMode::Forward;

fn dir_len(n: &Node) -> u64 {
    n.nat.state().directory().unwrap().len()
}

/// CP-10, SC-24, AU-10 (POAM-017 (b)): subscribers first seen while one
/// member was down keep service, address and their one block when it comes
/// back, whichever member their packets reach, also during the handover.
/// Once with each member as the one that returns.
#[test]
fn forward_failback_keeps_every_subscriber() {
    let _serial = crate::test_pki::cluster_test();
    for back in [0, 1] {
        let mut b = Bed::new(&[FWD, FWD], |_| {});
        b.start(0);
        b.start(1);
        b.wait_settled("16 slices");
        b.kill(back);
        wait("takeover", Duration::from_secs(8), || b.settled());
        let mut subs = b.load(0..60);
        b.start(back);
        b.traffic_until_settled(&mut subs);
        // Both kinds of subscriber exist: moved and kept.
        let owners: Vec<usize> = (0..60).map(|i| b.udp(0, i, 40_000).unwrap().0).collect();
        assert!(owners.contains(&0) && owners.contains(&1));
        b.check_reachable(&subs, 41_000);
        b.check_one_block(&subs);
        let fwd: u64 = live(&b.n).iter().map(|n| n.ctx.counters.get(Counter::ClusterSteerForwarded)).sum();
        let got: u64 = live(&b.n).iter().map(|n| n.ctx.counters.get(Counter::ClusterSteerReceived)).sum();
        assert!(fwd > 0 && got > 0, "forwarded {fwd}, received {got}");
    }
}

/// Growth: a member that was never part of the cluster joins one that
/// served all slices alone. Once for each member as the new one.
#[test]
fn forward_growth_keeps_every_subscriber() {
    let _serial = crate::test_pki::cluster_test();
    for new in [0, 1] {
        let mut b = Bed::new(&[FWD, FWD], |c| c.cluster.ha.as_mut().unwrap().takeover_quarantine_secs = 1);
        b.start(1 - new);
        wait("one member serves all", Duration::from_secs(15), || b.node(1 - new).active() == 16);
        // The absent member's blocks were held back in case it had used them.
        let n = b.node(1 - new);
        n.clock.advance(Duration::from_secs(5));
        n.nat.state().sweep();
        assert_eq!(n.nat.state().pool.held_blocks(), 0);
        let mut subs = b.load(0..60);
        b.start(new);
        b.traffic_until_settled(&mut subs);
        let on_new = (0..60).filter(|&i| b.udp(1 - new, i, 40_000).unwrap().0 == new).count();
        assert!(on_new > 0, "subscribers moved to the new member");
        b.check_reachable(&subs, 41_000);
        b.check_one_block(&subs);
    }
}

/// Three members, one crashes: its slices are split over the survivors
/// while its subscribers' packets reach either of them. Then it returns.
#[test]
fn forward_three_members_crash_and_return() {
    let _serial = crate::test_pki::cluster_test();
    let mut b = Bed::new(&[FWD; 3], |_| {});
    (0..3).for_each(|i| b.start(i));
    b.wait_settled("16 slices");
    let mut subs = b.load(0..90);
    b.check_reachable(&subs, 41_000);
    wait_protected(&live(&b.n));
    b.kill(1);
    b.traffic_until_settled(&mut subs);
    b.check_reachable(&subs, 42_000);
    b.start(1);
    b.traffic_until_settled(&mut subs);
    b.check_reachable(&subs, 43_000);
    b.check_one_block(&subs);
}

/// Rule 5 of the plan (4.3): a backup is in sync only once it was sent
/// every home of the primary, here more than one chunk of them; also when
/// the link breaks meanwhile. Waiting neither costs the leader its lease
/// nor blocks the snapshots.
#[test]
fn snapshot_end_waits_for_all_homes() {
    let _serial = crate::test_pki::cluster_test();
    let mut b = Bed::new(&[FWD, FWD], |_| {});
    b.start(0);
    b.start(1);
    b.wait_settled("16 slices");
    b.kill(1);
    wait("takeover", Duration::from_secs(8), || b.node(0).active() == 16);
    let subs = b.load(0..2_500);
    let a = b.repl(0);
    a.lock().hold_homes = true;
    b.start(1);
    let r = b.repl(1);
    let theirs: Vec<SliceId> = (0..16).filter(|&s| plat_cluster::rank(s, &[0, 1], &[1, 1]).unwrap().0 == 1).collect();
    // Every snapshot is sent in full; none is ended.
    wait("snapshots without their end", Duration::from_secs(10), || a.lock().waiting_for_homes() == 16);
    let epoch = b.node(0).h().shared.view().unwrap().epoch;
    std::thread::sleep(Duration::from_millis(800));
    let unsynced = |r: &Arc<Mutex<crate::cluster::replicator::Replicator>>| {
        let g = r.lock();
        (0..16).all(|s| !g.shadow.in_sync(s))
    };
    assert!(unsynced(&r), "in sync without the homes");
    // The link breaks: snapshots and homes start over.
    let gen_ = b.node(0).h().shared.net.link_gen(1);
    assert!(b.node(1).h().shared.net.send(0, &Msg::HelloAck(None)));
    wait("a new link", Duration::from_secs(10), || {
        let g = b.node(0).h().shared.net.link_gen(1);
        g.is_some() && g != gen_
    });
    wait("snapshots again", Duration::from_secs(10), || a.lock().waiting_for_homes() == 16);
    assert!(unsynced(&r), "in sync without the homes");
    assert_eq!(b.node(0).h().shared.view().unwrap().epoch, epoch, "no view change: heartbeats went on");
    assert_eq!(b.node(1).active(), 0);
    a.lock().hold_homes = false;
    // From the first slice in sync on, the directory is complete.
    let t = Instant::now();
    loop {
        let any = !unsynced(&r);
        let known = dir_len(b.node(1));
        if any {
            assert_eq!(known, subs.len() as u64, "in sync with {known} homes");
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "never in sync");
        std::hint::spin_loop();
    }
    b.wait_settled("failback");
    assert_eq!(b.node(1).active(), theirs.len());
    // A new link alone, without a view change, makes the primary announce
    // everything again: the peer may have lost homes with the old one.
    b.node(1).nat.state().directory().unwrap().clear_member(0);
    assert!(b.node(1).h().shared.net.send(0, &Msg::HelloAck(None)));
    b.wait_known(&subs);
}

/// A standby member can back up no slice of some live member: that member
/// sends it no snapshot. It still does not return to service before it has
/// that member's homes.
#[test]
fn standby_waits_for_a_member_it_does_not_back_up() {
    let _serial = crate::test_pki::cluster_test();
    // A pool layout in which member `t`, as standby, backs up only slices of
    // `q`, while `p` serves too.
    let (len, t, p) = (25..=27u8)
        .flat_map(|len| (0..3u16).map(move |t| (len, t)))
        .find_map(|(len, t)| {
            let rest: Vec<u16> = (0..3).filter(|m| *m != t).collect();
            let v: Vec<(u16, Option<u16>)> = (0..1u16 << (len - 24))
                .map(|s| plat_cluster::slices::rank_with_standby(s, &rest, &[t], &[1, 1, 1]).unwrap())
                .collect();
            let gains = v.iter().any(|o| o.1 == Some(t));
            let p = rest.iter().copied().find(|p| v.iter().any(|o| o.0 == *p) && !v.contains(&(*p, Some(t))))?;
            (gains && v.iter().any(|o| o.0 != p)).then_some((len, usize::from(t), usize::from(p)))
        })
        .expect("such a layout exists");
    let slices = 1usize << (len - 24);
    let mut b = Bed::new(&[FWD; 3], |c| c.cluster.slice_prefix_len = len);
    (0..3).for_each(|i| b.start(i));
    let all = |b: &Bed| total_active(&live(&b.n)) == slices;
    wait("every slice served", Duration::from_secs(15), || all(&b));
    b.kill(t);
    wait("takeover", Duration::from_secs(8), || all(&b) && b.node(p).active() > 0);
    // Subscribers homed on `p`.
    let mut homes = 0;
    for i in 0..40 {
        homes += u64::from(b.udp(p, i, 40_000).is_some_and(|x| x.0 == p));
    }
    assert!(homes > 0);
    b.repl(p).lock().hold_homes = true;
    b.start(t);
    let r = b.repl(t);
    wait("backup copies in sync", Duration::from_secs(8), || {
        let g = r.lock();
        g.backup_in_sync() == Some(true) && g.slice_counts()[2] > 0
    });
    std::thread::sleep(Duration::from_millis(1_800));
    assert!(b.node(p).h().shared.view().unwrap().is_standby(t as u16), "promoted without the homes of {p}");
    b.repl(p).lock().hold_homes = false;
    let took = wait("failback", Duration::from_secs(8), || b.node(t).active() > 0 && all(&b));
    assert!(dir_len(b.node(t)) >= homes);
    assert_eq!(r.lock().stats.homes_unconfirmed.load(std::sync::atomic::Ordering::Relaxed), 0, "{took:?}");
}

/// A follower that restarts faster than the cluster notices is still live in
/// the view and never standby: it serves again only with its peer's homes.
#[test]
fn fast_restart_waits_for_the_homes() {
    let _serial = crate::test_pki::cluster_test();
    let mut b = Bed::new(&[FWD, FWD], |_| {});
    b.start(0);
    b.start(1);
    b.wait_settled("16 slices");
    let leader = usize::from(b.node(0).h().shared.view().unwrap().leader);
    let f = 1 - leader;
    let mut homes = 0;
    for i in 0..1_500 {
        homes += u64::from(b.udp(leader, i, 40_000).is_some_and(|x| x.0 == leader));
    }
    assert!(homes > 0);
    b.repl(leader).lock().hold_homes = true;
    b.kill(f);
    b.start(f);
    wait("linked", Duration::from_secs(5), || b.node(leader).h().shared.net.is_up(f as u16));
    std::thread::sleep(Duration::from_millis(2_500));
    assert!(b.node(leader).h().shared.view().unwrap().is_live(f as u16));
    assert_eq!(b.node(f).active(), 0, "serves without the homes of its peer");
    b.repl(leader).lock().hold_homes = false;
    wait("serves again", Duration::from_secs(15), || b.node(f).active() > 0);
    assert!(dir_len(b.node(f)) >= homes, "{} of {homes} homes", dir_len(b.node(f)));
}

/// Manual failover: members have view epochs of their own, and still
/// confirm their homes to each other. The operator's takeover and restore
/// re-target the subscribers.
#[test]
fn forward_with_manual_failover() {
    let _serial = crate::test_pki::cluster_test();
    let mut b = Bed::new(&[FWD, FWD], |c| c.cluster.ha.as_mut().unwrap().auto_failover = Some(false));
    b.start(0);
    b.start(1);
    b.wait_settled("primaries served");
    let subs = b.load(0..40);
    b.check_reachable(&subs, 41_000);
    wait_protected(&live(&b.n));
    b.kill(1);
    wait("link down", Duration::from_secs(5), || !b.node(0).h().shared.net.is_up(1));
    assert!(b.node(0).h().command(Command::Takeover(1, false)).starts_with("ok"));
    wait("takeover", Duration::from_secs(5), || b.node(0).active() == 16);
    b.check_reachable(&subs, 42_000);
    // Restore first, then restart: member 1 starts in its own epoch, which
    // is now behind.
    assert!(b.node(0).h().command(Command::Restore(1)).starts_with("ok"));
    wait("restore", Duration::from_secs(5), || b.node(0).active() < 16);
    let e0 = b.node(0).h().shared.view().unwrap().epoch;
    b.start(1);
    wait("view of member 1", Duration::from_secs(5), || b.node(1).h().shared.view().is_some());
    assert_ne!(b.node(1).h().shared.view().unwrap().epoch, e0);
    for i in 0..2 {
        assert_eq!(b.repl(i).lock().stats.homes_unconfirmed.load(std::sync::atomic::Ordering::Relaxed), 0);
    }
    wait("confirmed across epochs", Duration::from_secs(4), || b.repl(1).lock().homes_known(true));
    assert!(dir_len(b.node(1)) > 0);
}

/// Rolling upgrade: one member on `forward`, the other on `drop` and
/// without the home ordering and confirmation (protocol 2 either way). The
/// failback still happens, the member on `drop` accepts steered packets and
/// itself still refuses a mis-steered subscriber.
#[test]
fn forward_member_works_with_an_older_drop_member() {
    let _serial = crate::test_pki::cluster_test();
    for legacy in [true, false] {
        let mut b = Bed::new(&[FWD, SteeringMode::Drop], |_| {});
        b.start(1);
        b.repl(1).lock().legacy = legacy;
        b.start(0);
        b.repl(0).lock().homes_limit = Duration::from_secs(2);
        b.wait_settled("16 slices");
        b.kill(0);
        wait("takeover", Duration::from_secs(8), || b.node(1).active() == 16);
        let subs = b.load(0..40);
        b.start(0);
        b.repl(0).lock().homes_limit = Duration::from_secs(2);
        b.wait_settled("failback to the member on forward");
        let given_up = b.repl(0).lock().stats.homes_unconfirmed.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(given_up > 0, legacy);
        // In `drop` a member that gave a slice away takes its subscribers for
        // new ones until the new owner announces them.
        wait("member 1 knows who moved", Duration::from_secs(5), || {
            let st = b.node(1).nat.state();
            let d = st.directory().unwrap();
            (0..40).all(|i| st.has_subscriber(sub_addr(i)) || d.home_of(sub_addr(i) - 1).is_some())
        });
        let kept: Vec<usize> = subs.keys().copied().filter(|&i| b.udp(1, i, 40_000).is_some()).collect();
        assert!(!kept.is_empty() && kept.len() < subs.len());
        let known = || {
            let d = b.node(0).nat.state().directory().unwrap();
            kept.iter().all(|&i| d.home_of(sub_addr(i) - 1).is_some_and(|h| h.node == 1))
        };
        // The older member's homes arrive without a confirmation.
        if legacy {
            wait("homes known", Duration::from_secs(5), known);
        }
        assert!(known(), "serves without the homes of member 1");
        for (&i, &m) in &subs {
            // Member 0 reaches everyone, itself or in one hop.
            let by = usize::from(kept.contains(&i));
            assert_eq!(b.udp(0, i, 40_000), Some((by, m)), "subscriber {i}, legacy {legacy}");
        }
        let refused = b.node(1).ctx.counters.drops(DropReason::Missteered);
        let moved = (0..40).find(|i| !kept.contains(i)).unwrap();
        wait("member 1 knows the moved home", Duration::from_secs(5), || {
            b.node(1).nat.state().directory().unwrap().home_of(sub_addr(moved) - 1).is_some_and(|h| h.node == 0)
        });
        assert_eq!(b.udp(1, moved, 41_000), None);
        assert_eq!(b.node(1).ctx.counters.drops(DropReason::Missteered), refused + 1);
        b.check_one_block(&subs);
    }
}

/// AU-10: a `SubGone` drained after its subscriber came back is not sent.
#[test]
fn late_sub_gone_does_not_delete_a_true_home() {
    let _serial = crate::test_pki::cluster_test();
    let mut b = Bed::new(&[FWD, FWD], |_| {});
    b.start(0);
    b.start(1);
    b.wait_settled("16 slices");
    let i = (0..64).find(|&i| b.udp(0, i, 40_000).is_some_and(|x| x.0 == 0)).unwrap();
    let sub = sub_addr(i) - 1;
    let dir = b.node(1).nat.state().directory().unwrap().clone();
    wait("home known", Duration::from_secs(5), || dir.home_of(sub).is_some());
    let gone = plat_nat64::ReplRecord::SubGone { sub };
    let other = plat_nat64::ReplRecord::SubGone { sub: sub_addr(999) - 1 };
    dir.insert(sub_addr(999) - 1, plat_nat64::Home { node: 0, slice: dir.home_of(sub).unwrap().slice });
    {
        let repl = b.node(0).ctx.repl.as_ref().unwrap();
        assert!(repl.push(gone) && repl.push(other));
    }
    // Same ring: once the second is applied the first was handled.
    wait("the true SubGone", Duration::from_secs(5), || dir.home_of(sub_addr(999) - 1).is_none());
    assert!(dir.home_of(sub).is_some(), "the subscriber is still on member 0");
}

/// CM-6: members may differ in steering settings during a rolling change:
/// neither the prefixes nor the mode enter the digest peers compare.
#[test]
fn steering_settings_leave_the_config_digest_unchanged() {
    let pki = Pki::new();
    let (l, d) = (Layout::new(2, true), ShortDir::new("d"));
    let plain = member_cfg(&l, 0, l.ports[0], &pki, &d.0, "", None);
    let digest = |c: &Config| plat_cluster::config_digest(&crate::cluster::digest_input(c));
    for mode in [SteeringMode::Count, SteeringMode::Drop, FWD] {
        assert_eq!(digest(&steer(plain.clone(), mode)), digest(&plain), "{mode:?}");
    }
    let mut other = plain.clone();
    other.cluster.slice_prefix_len = 27;
    assert_ne!(digest(&other), digest(&plain));
}

/// SI-4: `/metrics` of a running member has the steering mode, the steering
/// counters and the loop drops.
#[test]
fn steering_metrics_are_exported() {
    let _serial = crate::test_pki::cluster_test();
    for (mode, v) in [(SteeringMode::Count, 0), (SteeringMode::Drop, 1), (FWD, 2)] {
        let mut b = Bed::new(&[mode, mode], |_| {});
        b.start(0);
        let n = b.node(0);
        n.ctx.counters.add(Counter::ClusterSteerForwarded, 3);
        n.ctx.counters.inc(Counter::ClusterSteerReceived);
        n.ctx.counters.add(Counter::ClusterSteerHealed, 2);
        n.ctx.counters.record_drop(DropReason::SteerLoop);
        let sh = n.h().shared.clone();
        let o = crate::metrics::render(&crate::metrics::Sources {
            nat: n.nat.clone(),
            workers: vec![n.ctx.counters.clone()],
            audit: n.nat.state().audit().clone(),
            fips: true,
            extra: vec![Box::new(move |o: &mut String| sh.render_metrics(o))],
            cluster: None,
        });
        for l in [
            format!("# TYPE plat_cluster_steering_mode gauge\nplat_cluster_steering_mode {v}\n"),
            "# TYPE plat_cluster_homes_unconfirmed_total counter\nplat_cluster_homes_unconfirmed_total 0\n".into(),
            "# TYPE plat_cluster_dual_home_total counter\nplat_cluster_dual_home_total 0\n".into(),
            "# TYPE plat_cluster_steer_forwarded_total counter\nplat_cluster_steer_forwarded_total 3\n".into(),
            "# TYPE plat_cluster_steer_received_total counter\nplat_cluster_steer_received_total 1\n".into(),
            "# TYPE plat_cluster_steer_healed_total counter\nplat_cluster_steer_healed_total 2\n".into(),
            "plat_drops_total{reason=\"steer_loop\"} 1\n".into(),
        ] {
            assert!(o.contains(&l), "{l} in {o}");
        }
    }
}
