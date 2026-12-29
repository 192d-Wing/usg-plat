//! Steady-state per-packet cost through the full engine (existing session),
//! single thread and contended multi-thread; flow setup with HA off and on;
//! the session mirror hook off (every group above) versus on with a no-op
//! mirror (`nat64_mirror`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{Fx, config, fixture, fixture_q, l4_sum4, l4_sum6, run, run_all, sub, synth, tcp4, tcp6, udp4, udp6};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use plat_audit::{AcquireReason, AuditSink};
use plat_cluster::SliceId;
use plat_cluster::SliceMap;
use plat_common::config::SteeringMode;
use plat_common::{Clock, Counters};
use plat_nat64::mirror::{Mirror, MirrorEntry, MirrorFail, MirrorKeys};
use plat_nat64::{AdoptInput, AdoptMeta, ClusterSetup, Directory, Home, Nat64, ReplHub, SliceState, WorkerCtx};
use plat_xlat::HEADROOM;
use plat_xlat::siit::write_v4_header;
use std::hint::black_box;

fn bench(c: &mut Criterion) {
    let mut fx = fixture(&[]);
    let pkt = udp6(sub(1, 1), 5000, 0xc633_6407, 53, &[0u8; 512]);
    run(&mut fx, &pkt).unwrap();
    let mut g = c.benchmark_group("nat64");
    g.throughput(Throughput::Elements(1));
    let mut buf = vec![0u8; HEADROOM + 2048];
    g.bench_function("v6_to_v4_udp_existing_session", |b| {
        b.iter(|| {
            buf[HEADROOM..HEADROOM + pkt.len()].copy_from_slice(&pkt);
            black_box(fx.nat.process(&mut buf, HEADROOM, pkt.len(), &mut fx.ctx));
        })
    });

    // PERF-007: the reverse direction on the same session (HA off), so the
    // inbound path's ownership/hairpin checks are gated too.
    let out = run(&mut fx, &pkt).unwrap();
    let (ia, ip) = (plat_packet::be32(&out, 12), plat_packet::be16(&out, 20));
    let reply = udp4(0xc633_6407, 53, ia, ip, &[0u8; 512]);
    assert!(run(&mut fx, &reply).is_ok(), "reply translates");
    g.bench_function("v4_to_v6_udp_existing_session", |b| {
        b.iter(|| {
            buf[HEADROOM..HEADROOM + reply.len()].copy_from_slice(&reply);
            black_box(fx.nat.process(&mut buf, HEADROOM, reply.len(), &mut fx.ctx));
        })
    });

    // PERF-104 / RFC 7915 §4: a DF=0 IPv4 UDP packet of 1428 B on an
    // existing session translates to more than `lowest_ipv6_mtu` (1280), so
    // the engine writes two IPv6 fragments into the worker's fragment buffer
    // (`Verdict::ForwardFragments`). No allocation; the extra cost is the
    // second header and copy (and, in platd, a second TUN write).
    let mut frag = fixture(&[]);
    let out = run(&mut frag, &udp6(sub(1, 2), 5000, 0xc633_6407, 53, b"q")).unwrap();
    let (fa, fp) = (plat_packet::be32(&out, 12), plat_packet::be16(&out, 20));
    let mut df0 = vec![0u8; 1428];
    write_v4_header(&mut df0, 0, 1428, 0x1234, false, false, 0, 64, plat_packet::proto::UDP, 0xc633_6407, fa);
    plat_packet::put16(&mut df0, 20, 53);
    plat_packet::put16(&mut df0, 22, fp);
    plat_packet::put16(&mut df0, 24, 1408);
    l4_sum4(&mut df0, plat_packet::proto::UDP, 6);
    assert_eq!(run_all(&mut frag, &df0).unwrap().len(), 2, "two IPv6 fragments");
    g.bench_function("v4_to_v6_df0_fragmented_1428B", |b| {
        b.iter(|| {
            buf[HEADROOM..HEADROOM + df0.len()].copy_from_slice(&df0);
            black_box(frag.nat.process(&mut buf, HEADROOM, df0.len(), &mut frag.ctx));
        })
    });

    // POAM-001: fragmented datagrams through the per-worker fragment
    // table. Each iteration is one two-fragment datagram (first fragment:
    // normal path plus a table insert; last fragment: one probe and a
    // header rewrite, no shard lock), rotating over 1024 Identifications.
    let pair4: Vec<[Vec<u8>; 2]> = (0..1024u16)
        .map(|id| {
            let full = udp4(0xc633_6407, 53, fa, fp, &[0u8; 504]);
            let mut a = full[..20 + 256].to_vec();
            write_v4_header(&mut a, 0, 276, id, false, true, 0, 64, plat_packet::proto::UDP, 0xc633_6407, fa);
            let mut b = vec![0u8; 20 + 256];
            write_v4_header(&mut b, 0, 276, id, false, false, 32, 64, plat_packet::proto::UDP, 0xc633_6407, fa);
            b[20..].copy_from_slice(&full[20 + 256..]);
            [a, b]
        })
        .collect();
    let pair6: Vec<[Vec<u8>; 2]> = (0..1024u32)
        .map(|id| {
            let full = udp6(sub(1, 2), 5000, 0xc633_6407, 53, &[0u8; 504]);
            let mk = |off: usize, more: bool| {
                let mut p = vec![0u8; 48 + 256];
                plat_xlat::siit::write_v6_header(
                    &mut p,
                    0,
                    264,
                    plat_packet::proto::FRAGMENT,
                    64,
                    sub(1, 2),
                    synth(0xc633_6407),
                );
                p[40] = plat_packet::proto::UDP;
                plat_packet::put16(&mut p, 42, ((off / 8) as u16) << 3 | u16::from(more));
                plat_packet::put32(&mut p, 44, id);
                p[48..].copy_from_slice(&full[40 + off..40 + off + 256]);
                p
            };
            [mk(0, true), mk(256, false)]
        })
        .collect();
    for (name, pairs) in [("frag_pair_v4_2x276B", &pair4), ("frag_pair_v6_2x304B", &pair6)] {
        let mut k = 0usize;
        g.bench_function(name, |b| {
            b.iter(|| {
                for f in &pairs[k & 1023] {
                    buf[HEADROOM..HEADROOM + f.len()].copy_from_slice(f);
                    black_box(frag.nat.process(&mut buf, HEADROOM, f.len(), &mut frag.ctx));
                }
                k = k.wrapping_add(1);
            })
        });
    }
    // PERF-002: the full-set path of `FragTable::get_or_insert` (every way
    // occupied, no expired way), which the fragment pairs above never reach.
    // A small table is filled with one pass-through entry per source (load
    // 1 everywhere). `evict`: each insert comes from a fresh source (load
    // 0), so it scans the set and evicts the oldest eligible entry (steady
    // state). `refuse`: quote-alias inserts scan the set, find only
    // bucketed entries and are refused.
    {
        use plat_common::config::FragmentsConfig;
        use plat_nat64::frag::{FragKey, FragTable, Fwd, Kind};
        let fc = FragmentsConfig {
            max_entries: 64,
            max_buffered_fragments: 0,
            reassembly_slots: 0,
            ..FragmentsConfig::default()
        };
        let cnt = Counters::default();
        let mut t = FragTable::new(&fc);
        let key = |src: u128, kind| FragKey { src, dst: 2, id: 1, proto: 17, kind };
        let mut src = 1u128;
        while t.len() < 64 {
            if let Ok(i) = t.get_or_insert(&key(src, Kind::V4In), 0, &cnt) {
                t.set_pass(i, Fwd::To6 { dst: 9, idx: 0 });
            }
            src += 1;
        }
        g.bench_function("frag_full_set_insert_evict", |b| {
            b.iter(|| {
                src += 1;
                if let Ok(i) = t.get_or_insert(&key(src, Kind::V4In), 0, &cnt) {
                    t.set_pass(i, Fwd::To6 { dst: 9, idx: 0 });
                }
            })
        });
        let mut id = 0u32;
        g.bench_function("frag_full_set_insert_refuse", |b| {
            b.iter(|| {
                id = id.wrapping_add(1);
                let k = FragKey { src: 5, dst: 6, id, proto: 17, kind: Kind::Sent4 };
                black_box(t.get_or_insert(&k, 0, &cnt).is_err())
            })
        });
    }
    // Fragmented ICMPv6 echo: reassembly (copy into a slot) then the normal
    // path on the whole datagram.
    let echo: Vec<[Vec<u8>; 2]> = (0..1024u32)
        .map(|id| {
            let s = sub(1, 3);
            let mut e = vec![0u8; 40 + 8 + 200];
            plat_xlat::siit::write_v6_header(&mut e, 0, 208, plat_packet::proto::ICMPV6, 64, s, synth(0xc633_6407));
            e[40] = 128;
            plat_packet::put16(&mut e, 44, 9);
            l4_sum6(&mut e, s, synth(0xc633_6407), plat_packet::proto::ICMPV6, 2);
            let mk = |off: usize, len: usize, more: bool| {
                let mut p = vec![0u8; 48 + len];
                plat_xlat::siit::write_v6_header(
                    &mut p,
                    0,
                    (8 + len) as u16,
                    plat_packet::proto::FRAGMENT,
                    64,
                    s,
                    synth(0xc633_6407),
                );
                p[40] = plat_packet::proto::ICMPV6;
                plat_packet::put16(&mut p, 42, ((off / 8) as u16) << 3 | u16::from(more));
                plat_packet::put32(&mut p, 44, id);
                p[48..].copy_from_slice(&e[40 + off..40 + off + len]);
                p
            };
            [mk(0, 104, true), mk(104, 104, false)]
        })
        .collect();
    let mut k = 0usize;
    g.bench_function("reassemble_icmp_echo_2frag", |b| {
        b.iter(|| {
            for f in &echo[k & 1023] {
                buf[HEADROOM..HEADROOM + f.len()].copy_from_slice(f);
                black_box(frag.nat.process(&mut buf, HEADROOM, f.len(), &mut frag.ctx));
            }
            k = k.wrapping_add(1);
        })
    });
    // RFC 7915 §5.1 / POAM-002: a 1048-byte IPv6 packet with ipv4_mtu 576
    // becomes two IPv4 fragments.
    let mut m576 = fixture(&[("ipv4_mtu = 1500", "ipv4_mtu = 576")]);
    let p576 = udp6(sub(1, 4), 5000, 0xc633_6407, 53, &[0u8; 1000]);
    assert_eq!(run_all(&mut m576, &p576).unwrap().len(), 2);
    g.bench_function("v6_to_v4_fragments_576", |b| {
        b.iter(|| {
            buf[HEADROOM..HEADROOM + p576.len()].copy_from_slice(&p576);
            black_box(m576.nat.process(&mut buf, HEADROOM, p576.len(), &mut m576.ctx));
        })
    });

    // SEC-004 / PERF-001: unsolicited inbound packets (dropped by
    // address-dependent filtering) against a BIB holding 4000 sessions.
    // Must not grow with the number of sessions in the BIB.
    let mut big = fixture(&[]);
    let mut last = Vec::new();
    for i in 0..4000u32 {
        last = run(&mut big, &udp6(sub(1, 1), 5353, 0x0800_0000 + i, 53, b"q")).unwrap();
    }
    let (a, p) = (plat_packet::be32(&last, 12), plat_packet::be16(&last, 20));
    let unsolicited: Vec<_> = (0..256u32).map(|i| udp4(0x0b00_0000 + i, 1000, a, p, b"x")).collect();
    let mut i = 0usize;
    g.bench_function("inbound_unsolicited_large_bib", |b| {
        b.iter(|| {
            let u = &unsolicited[i & 255];
            i = i.wrapping_add(1);
            buf[HEADROOM..HEADROOM + u.len()].copy_from_slice(u);
            black_box(big.nat.process(&mut buf, HEADROOM, u.len(), &mut big.ctx));
        })
    });

    // POAM-008: an unsolicited SYN flood to one bound port under APDF. With
    // simultaneous open on, the BIB's slots fill and the rest is refused
    // (`held_syn_limit`); off, every SYN is `filtered`. The difference is
    // the cost of the cold hold path (slot scan + cap check).
    for (name, on) in [("inbound_syn_flood_held_apdf", "true"), ("inbound_syn_flood_filtered_apdf", "false")] {
        let mut sf = fixture(&[
            ("filtering = \"address_dependent\"", "filtering = \"address_port_dependent\""),
            (
                "tcp_simultaneous_open = true",
                if on == "true" { "tcp_simultaneous_open = true" } else { "tcp_simultaneous_open = false" },
            ),
        ]);
        let out = run(&mut sf, &tcp6(sub(1, 1), 40000, 0xc633_6407, 443, 0x02)).unwrap();
        let (a, p) = (plat_packet::be32(&out, 12), plat_packet::be16(&out, 20));
        let syns: Vec<_> = (0..256u32).map(|i| tcp4(0x0b00_0000 + i, 1000, a, p, 0x02)).collect();
        let mut i = 0usize;
        g.bench_function(name, |b| {
            b.iter(|| {
                let u = &syns[i & 255];
                i = i.wrapping_add(1);
                buf[HEADROOM..HEADROOM + u.len()].copy_from_slice(u);
                black_box(sf.nat.process(&mut buf, HEADROOM, u.len(), &mut sf.ctx));
            })
        });
    }

    // PERF-001: the real hold path. Each SYN goes to a fresh bound BIB
    // (APDF), so every iteration takes a slot and allocates that BIB's
    // slot array. Engines and bindings are built untimed in chunks.
    g.bench_function("inbound_syn_held_fresh_bib_apdf", |b| {
        b.iter_custom(|iters| {
            let mut buf = vec![0u8; HEADROOM + 2048];
            let mut total = Duration::ZERO;
            let mut left = iters as usize;
            while left > 0 {
                let n = left.min(FLOW_CHUNK);
                let mut fx =
                    fixture(&[("filtering = \"address_dependent\"", "filtering = \"address_port_dependent\"")]);
                let syns: Vec<_> = (0..n)
                    .map(|i| {
                        let p6 = tcp6(sub((i / 100) as u16 + 1, 1), 1000 + (i % 100) as u16, 0xc633_6407, 443, 0x02);
                        let out = run(&mut fx, &p6).unwrap();
                        let (a, p) = (plat_packet::be32(&out, 12), plat_packet::be16(&out, 20));
                        tcp4(0x0b00_0001, 1000, a, p, 0x02)
                    })
                    .collect();
                let start = Instant::now();
                for p in &syns {
                    buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
                    black_box(fx.nat.process(&mut buf, HEADROOM, p.len(), &mut fx.ctx));
                }
                total += start.elapsed();
                assert_eq!(fx.nat.state().held_syn_count(), n as u64, "every SYN held");
                drop(fx);
                left -= n;
            }
            total
        })
    });

    // PERF-101: one worker forwarding an existing session while 3 other
    // workers flood new-subscriber packets into a full subscriber table.
    // The flood path must be read-only on shared lines, so this should stay
    // close to `v6_to_v4_udp_existing_session`.
    let flood = fixture(&[("max_subscribers = 1000000", "max_subscribers = 1")]);
    let (fnat, _frx) = (Arc::new(flood.nat), flood.rx);
    let victim = udp6(sub(1, 1), 5000, 0xc633_6407, 53, &[0u8; 512]);
    {
        let mut ctx = WorkerCtx::new(Arc::new(Counters::default()), 0);
        let mut b = vec![0u8; HEADROOM + 2048];
        b[HEADROOM..HEADROOM + victim.len()].copy_from_slice(&victim);
        assert!(matches!(fnat.process(&mut b, HEADROOM, victim.len(), &mut ctx), plat_nat64::Verdict::Forward { .. }));
    }
    g.bench_function("v6_to_v4_existing_session_under_new_sub_flood_3t", |b| {
        b.iter_custom(|iters| {
            let stop = AtomicBool::new(false);
            let started = AtomicUsize::new(0);
            std::thread::scope(|s| {
                for t in 0..3u16 {
                    let (fnat, stop, started) = (&fnat, &stop, &started);
                    s.spawn(move || {
                        let mut ctx = WorkerCtx::new(Arc::new(Counters::default()), t + 1);
                        let pkts: Vec<_> =
                            (0..64u16).map(|i| udp6(sub(1000 + t * 64 + i, 1), 5000, 0xc633_6407, 53, b"x")).collect();
                        let mut buf = vec![0u8; HEADROOM + 2048];
                        started.fetch_add(1, Ordering::Relaxed);
                        while !stop.load(Ordering::Relaxed) {
                            for p in &pkts {
                                buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
                                black_box(fnat.process(&mut buf, HEADROOM, p.len(), &mut ctx));
                            }
                        }
                    });
                }
                while started.load(Ordering::Relaxed) < 3 {
                    std::hint::spin_loop();
                }
                let mut ctx = WorkerCtx::new(Arc::new(Counters::default()), 0);
                let mut buf = vec![0u8; HEADROOM + 2048];
                let start = Instant::now();
                for _ in 0..iters {
                    buf[HEADROOM..HEADROOM + victim.len()].copy_from_slice(&victim);
                    black_box(fnat.process(&mut buf, HEADROOM, victim.len(), &mut ctx));
                }
                let e = start.elapsed();
                stop.store(true, Ordering::Relaxed);
                e
            })
        })
    });

    // Multi-core scaling: N threads, distinct flows, existing sessions.
    // Keep the audit receiver alive: with it dropped, every new mapping is
    // (correctly) refused under refuse_new_bindings and the bench would
    // measure the refusal path instead of forwarding.
    let shared = fixture(&[("max_sessions_per_subscriber = 4000", "max_sessions_per_subscriber = 100000")]);
    let (nat, _rx) = (Arc::new(shared.nat), shared.rx);
    for threads in [1usize, 2, 4, 8] {
        g.bench_function(format!("v6_to_v4_parallel_{threads}t_x100k"), |b| {
            b.iter_custom(|iters| {
                let start = Instant::now();
                std::thread::scope(|s| {
                    for t in 0..threads {
                        let nat = nat.clone();
                        s.spawn(move || {
                            let mut ctx = WorkerCtx::new(Arc::new(Counters::default()), t as u16);
                            let pkts: Vec<_> = (0..64u16)
                                .map(|i| udp6(sub(t as u16 * 64 + i, 1), 5000, 0xc633_6407, 53, &[0u8; 512]))
                                .collect();
                            let mut buf = vec![0u8; HEADROOM + 2048];
                            for _ in 0..iters {
                                for _ in 0..(100_000 / threads / 64) {
                                    for p in &pkts {
                                        buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
                                        black_box(nat.process(&mut buf, HEADROOM, p.len(), &mut ctx));
                                    }
                                }
                            }
                        });
                    }
                });
                start.elapsed()
            })
        });
    }
    // Control: one private engine per thread (no shared state at all).
    for threads in [1usize, 4, 8] {
        let fxs: Vec<_> = (0..threads).map(|_| fixture(&[])).collect();
        let nats: Vec<_> = fxs.iter().map(|f| &f.nat).collect();
        g.bench_function(format!("v6_to_v4_independent_{threads}t_x100k"), |b| {
            b.iter_custom(|iters| {
                let start = Instant::now();
                std::thread::scope(|s| {
                    for (t, nat) in nats.iter().copied().enumerate() {
                        s.spawn(move || {
                            let mut ctx = WorkerCtx::new(Arc::new(Counters::default()), t as u16);
                            let pkts: Vec<_> =
                                (0..64u16).map(|i| udp6(sub(i, 1), 5000, 0xc633_6407, 53, &[0u8; 512])).collect();
                            let mut buf = vec![0u8; HEADROOM + 2048];
                            for _ in 0..iters {
                                for _ in 0..(100_000 / threads / 64) {
                                    for p in &pkts {
                                        buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
                                        black_box(nat.process(&mut buf, HEADROOM, p.len(), &mut ctx));
                                    }
                                }
                            }
                        });
                    }
                });
                start.elapsed()
            })
        });
    }
    g.finish();
}

/// Flows per freshly built engine in the flow-setup benches: 40
/// subscribers × 100 source ports, each packet a new BIB and session (and,
/// once per subscriber, a new subscriber and port block).
const FLOW_CHUNK: usize = 4000;

fn flow_pkts() -> Vec<Vec<u8>> {
    (0..FLOW_CHUNK)
        .map(|i| udp6(sub((i / 100) as u16 + 1, 1), 1000 + (i % 100) as u16, 0xc633_6407, 53, b"q"))
        .collect()
}

/// Times only the packets; engines are built and dropped untimed.
fn timed_flows<K>(iters: u64, pkts: &[Vec<u8>], mut mk: impl FnMut() -> (Fx, K)) -> Duration {
    let mut buf = vec![0u8; HEADROOM + 2048];
    let mut total = Duration::ZERO;
    let mut left = iters as usize;
    while left > 0 {
        let n = left.min(pkts.len());
        let (mut fx, keep) = mk();
        let start = Instant::now();
        for p in &pkts[..n] {
            buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
            black_box(fx.nat.process(&mut buf, HEADROOM, p.len(), &mut fx.ctx));
        }
        total += start.elapsed();
        drop((fx, keep));
        left -= n;
    }
    total
}

/// Cluster engine over the fixture pool (four /32 slices, all Active, no
/// backup reservation), with a replication ring on the worker.
fn ha_fixture() -> (Fx, Arc<ReplHub>) {
    ha_fixture_with(&[], 8)
}

/// `ha_fixture` with config edits and a reserve-ahead budget in blocks.
fn ha_fixture_with(edits: &[(&str, &str)], reserve_ahead: u16) -> (Fx, Arc<ReplHub>) {
    ha_fixture_full(edits, reserve_ahead, (false, false))
}

/// `ha_fixture` with `cluster.ha.session_hints` on (`hints`) or off.
fn ha_fixture_hints(hints: bool) -> (Fx, Arc<ReplHub>) {
    ha_fixture_full(&[], 8, (hints, false))
}

/// `ha_fixture` with `cluster.ha.session_hints = "tcp_udp"`.
fn ha_fixture_udp() -> (Fx, Arc<ReplHub>) {
    ha_fixture_full(&[], 8, (true, true))
}

/// `hints = (TCP, UDP)`: `"off"`, `"tcp"` or `"tcp_udp"`.
fn ha_fixture_full(edits: &[(&str, &str)], reserve_ahead: u16, hints: (bool, bool)) -> (Fx, Arc<ReplHub>) {
    ha_fixture_rate(edits, reserve_ahead, hints, plat_nat64::repl::DEFAULT_UDP_HINTS_PER_SEC)
}

/// [`ha_fixture_full`] with `udp_hints_per_sec = rate`.
fn ha_fixture_rate(edits: &[(&str, &str)], reserve_ahead: u16, hints: (bool, bool), rate: u32) -> (Fx, Arc<ReplHub>) {
    let cfg = config(edits);
    let setup = ClusterSetup {
        slices: SliceMap::new(&cfg.nat64.pool, 32).unwrap(),
        self_id: 0,
        steering: SteeringMode::Drop,
        steer_prefixes: Vec::new(),
        directory: Arc::new(Directory::new(cfg.nat64.table_shards, cfg.nat64.max_subscribers)),
        tcp_adopt_secs: 300,
        session_hints: hints.0,
        udp_hints: hints.1.then_some(2),
        quarantine_secs: 600,
        reserve_ahead,
    };
    let clock = Clock::new();
    let (sink, rx) = AuditSink::bounded(4096 * 4);
    let nat = Nat64::new_cluster(&cfg, setup, sink, clock.clone()).unwrap();
    for s in 0..4 {
        let m = AdoptMeta { epoch: 1, prev_owner: None, reason: AcquireReason::Startup };
        nat.state().adopt_slice(s, &AdoptInput::default(), m).unwrap();
    }
    let (hub, mut prods) = ReplHub::with_udp_hint_rate(1, 65_536, 4, rate);
    let ctx = WorkerCtx::new(Arc::new(Counters::default()), 1).with_repl(prods.remove(0));
    (Fx { nat, clock, rx, ctx }, hub)
}

/// Flow setup (new BIB per packet), HA off versus HA on (plan gate: HA on
/// within 8% of main's HA-off figure), and steady state with HA on.
fn bench_flows(c: &mut Criterion) {
    let pkts = flow_pkts();
    {
        let (mut fx, hub) = ha_fixture();
        for p in &pkts {
            assert!(run(&mut fx, p).is_ok());
        }
        assert_eq!(hub.dropped_total(), 0, "ring sized for a chunk");
    }
    let mut g = c.benchmark_group("nat64");
    g.throughput(Throughput::Elements(1));
    g.bench_function("flow_create_v6_to_v4", |b| b.iter_custom(|n| timed_flows(n, &pkts, || (fixture(&[]), ()))));
    g.bench_function("flow_create_ha_v6_to_v4", |b| b.iter_custom(|n| timed_flows(n, &pkts, ha_fixture)));
    g.finish();

    // PERF-007: HA steady state in its own group, so a filter on the
    // HA-off group never runs it.
    let mut g = c.benchmark_group("nat64_ha");
    g.throughput(Throughput::Elements(1));

    let (mut fx, _hub) = ha_fixture();
    let pkt = udp6(sub(1, 1), 5000, 0xc633_6407, 53, &[0u8; 512]);
    run(&mut fx, &pkt).unwrap();
    let mut buf = vec![0u8; HEADROOM + 2048];
    g.bench_function("v6_to_v4_udp_existing_session", |b| {
        b.iter(|| {
            buf[HEADROOM..HEADROOM + pkt.len()].copy_from_slice(&pkt);
            black_box(fx.nat.process(&mut buf, HEADROOM, pkt.len(), &mut fx.ctx));
        })
    });

    // POAM-028 (UDP hints): steady-state UDP both ways in "off", "tcp" and
    // "tcp_udp" (the session hinted first): one byte test, plus one 16-bit
    // compare once hinted.
    for (tag, mode) in [("off", (false, false)), ("tcp", (true, false)), ("tcp_udp", (true, true))] {
        let (mut fx, _hub) = ha_fixture_full(&[], 8, mode);
        let s = sub(1, 1);
        let out = udp6(s, 5001, 0xc633_6407, 443, &[0u8; 512]);
        let o = run(&mut fx, &out).unwrap();
        let (v4, p4) = (plat_packet::be32(&o, 12), plat_packet::be16(&o, 20));
        let back = udp4(0xc633_6407, 443, v4, p4, &[0u8; 512]);
        run(&mut fx, &back).unwrap();
        fx.clock.advance(Duration::from_millis(3_100));
        run(&mut fx, &out).unwrap();
        g.bench_function(format!("udp_existing_session_both_ways_{tag}"), |b| {
            b.iter(|| {
                for p in [&out, &back] {
                    buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
                    black_box(fx.nat.process(&mut buf, HEADROOM, p.len(), &mut fx.ctx));
                }
            })
        });
    }
    // PERF-001: an eligible flow whose hint the empty bucket defers (rate
    // 1, its one token spent on another flow, clock frozen): every packet
    // retries, and must cost only the token check, not a slice lookup.
    {
        let (mut fx, hub) = ha_fixture_rate(&[], 8, (true, true), 1);
        let s = sub(1, 1);
        let mut flows = Vec::new();
        for port in [5001u16, 5002] {
            let out = udp6(s, port, 0xc633_6407, 443, &[0u8; 512]);
            let o = run(&mut fx, &out).unwrap();
            let (v4, p4) = (plat_packet::be32(&o, 12), plat_packet::be16(&o, 20));
            let back = udp4(0xc633_6407, 443, v4, p4, &[0u8; 512]);
            run(&mut fx, &back).unwrap();
            flows.push((out, back));
        }
        fx.clock.advance(Duration::from_millis(3_100));
        for (out, _) in &flows {
            run(&mut fx, out).unwrap();
        }
        assert_eq!((hub.udp_hints_pushed(), hub.udp_hints_deferred()), (1, 1));
        let (out, back) = &flows[1];
        g.bench_function("udp_existing_session_both_ways_tcp_udp_deferred", |b| {
            b.iter(|| {
                for p in [out, back] {
                    buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
                    black_box(fx.nat.process(&mut buf, HEADROOM, p.len(), &mut fx.ctx));
                }
            })
        });
        assert_eq!(hub.udp_hints_pushed(), 1, "still deferred");
    }
    // New UDP session (new BIB per packet) with "tcp" versus "tcp_udp":
    // the creation writes the hint state (budget +20 ns per session).
    g.bench_function("udp_session_create_tcp", |b| b.iter_custom(|n| timed_flows(n, &pkts, || ha_fixture_hints(true))));
    g.bench_function("udp_session_create_with_hints", |b| b.iter_custom(|n| timed_flows(n, &pkts, ha_fixture_udp)));

    // POAM-028: steady-state established TCP, both directions (the
    // `refresh` path that now reports a first establish), hints on.
    for hints in [false, true] {
        let (mut fx, _hub) = ha_fixture_hints(hints);
        let s = sub(1, 1);
        let o = run(&mut fx, &tcp6(s, 6000, 0xc633_6407, 443, 0x02)).unwrap();
        let (v4, p4) = (plat_packet::be32(&o, 12), plat_packet::be16(&o, 20));
        run(&mut fx, &tcp4(0xc633_6407, 443, v4, p4, 0x12)).unwrap();
        let out = tcp6(s, 6000, 0xc633_6407, 443, 0x10);
        let back = tcp4(0xc633_6407, 443, v4, p4, 0x10);
        let tag = if hints { "hints" } else { "nohints" };
        g.bench_function(format!("tcp_existing_session_both_ways_{tag}"), |b| {
            b.iter(|| {
                for p in [&out, &back] {
                    buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
                    black_box(fx.nat.process(&mut buf, HEADROOM, p.len(), &mut fx.ctx));
                }
            })
        });
        // The establishing packet (V4 SYN+ACK on a V6 INIT session): one
        // hint push per iteration with hints on.
        g.bench_function(format!("tcp_establish_{tag}"), |b| b.iter_custom(|n| timed_establish(n, hints)));
    }
    g.finish();
}

/// Sessions per engine in [`timed_establish`] (under the per-subscriber
/// session cap and the ring size).
const EST_CHUNK: usize = 2000;

/// Times only the IPv4 SYN+ACK that makes each new session ESTABLISHED
/// (one BIB, one remote port per session); SYNs and setup untimed.
fn timed_establish(iters: u64, hints: bool) -> Duration {
    let mut buf = vec![0u8; HEADROOM + 2048];
    let mut total = Duration::ZERO;
    let mut left = iters as usize;
    let s = sub(1, 1);
    while left > 0 {
        let n = left.min(EST_CHUNK);
        let (mut fx, hub) = ha_fixture_hints(hints);
        let mut acks = Vec::with_capacity(n);
        for i in 0..n {
            let o = run(&mut fx, &tcp6(s, 6000, 0xc633_6407, 1000 + i as u16, 0x02)).unwrap();
            let (v4, p4) = (plat_packet::be32(&o, 12), plat_packet::be16(&o, 20));
            acks.push(tcp4(0xc633_6407, 1000 + i as u16, v4, p4, 0x12));
        }
        let start = Instant::now();
        for p in &acks {
            buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
            black_box(fx.nat.process(&mut buf, HEADROOM, p.len(), &mut fx.ctx));
        }
        total += start.elapsed();
        assert_eq!(hub.dropped_total(), 0);
        drop((fx, hub));
        left -= n;
    }
    total
}

/// Audit queue for the layout benches: well above the block records one
/// chunk writes, so `try_send` never hits a full queue (PERF-003).
const LAYOUT_QUEUE: usize = 1 << 16;

/// New-flow churn for subscribers that grow past 512 ports: 2 subscribers
/// x 2000 source ports, so each fills 4 blocks at 512 x 4 or 16 blocks at
/// 128 x 16 (same 2048-port maximum), HA off and HA on (reserve-ahead 8 at
/// 512, 32 at 128). The audit receiver is not drained, so record
/// formatting and writing are excluded.
///
/// `block_spill_*` isolates the per-block cost: every subscriber uses
/// `size` ports (1 block) or `size + 1` ports (2 blocks). The per-block
/// cost is `(spill - fill)` per subscriber minus one flow.
fn bench_block_layouts(c: &mut Criterion) {
    let pkts: Vec<Vec<u8>> = (0..FLOW_CHUNK)
        .map(|i| udp6(sub((i / 2000) as u16 + 1, 1), 1000 + (i % 2000) as u16, 0xc633_6407, 53, b"q"))
        .collect();
    let mut g = c.benchmark_group("nat64_block_layout");
    g.throughput(Throughput::Elements(1));
    for (name, size, max) in [("512x4", "512", "4"), ("128x16", "128", "16")] {
        let edits = [
            ("port_block_size = 512", &*format!("port_block_size = {size}")),
            ("max_blocks_per_subscriber = 4", &*format!("max_blocks_per_subscriber = {max}")),
        ];
        let mut fx = fixture_q(&edits, LAYOUT_QUEUE);
        for p in &pkts {
            assert!(run(&mut fx, p).is_ok(), "{name}: every flow gets a port");
        }
        drop(fx);
        g.bench_function(format!("flow_churn_{name}"), |b| {
            b.iter_custom(|n| timed_flows(n, &pkts, || (fixture_q(&edits, LAYOUT_QUEUE), ())))
        });
    }
    // HA on. `128x16_ra8` keeps the 512 x 4 reserve-ahead count, so block
    // size and reserve-ahead budget can be told apart.
    for (name, size, max, reserve) in
        [("512x4", "512", "4", 8u16), ("128x16", "128", "16", 32), ("128x16_ra8", "128", "16", 8)]
    {
        let edits = [
            ("port_block_size = 512", &*format!("port_block_size = {size}")),
            ("max_blocks_per_subscriber = 4", &*format!("max_blocks_per_subscriber = {max}")),
        ];
        {
            let (mut fx, hub) = ha_fixture_with(&edits, reserve);
            for p in &pkts {
                assert!(run(&mut fx, p).is_ok(), "ha {name}: every flow gets a port");
            }
            assert_eq!(hub.dropped_total(), 0, "ha {name}: ring sized for a chunk");
        }
        g.bench_function(format!("flow_churn_ha_{name}"), |b| {
            b.iter_custom(|n| timed_flows(n, &pkts, || ha_fixture_with(&edits, reserve)))
        });
    }
    for size in [512usize, 128] {
        let edits = [
            ("port_block_size = 512", &*format!("port_block_size = {size}")),
            ("max_blocks_per_subscriber = 4", &*format!("max_blocks_per_subscriber = {}", 2048 / size)),
        ];
        for (kind, per_sub) in [("fill", size), ("spill", size + 1)] {
            let subs = FLOW_CHUNK / per_sub;
            let pkts: Vec<Vec<u8>> = (0..subs * per_sub)
                .map(|i| udp6(sub((i / per_sub) as u16 + 1, 1), 1000 + (i % per_sub) as u16, 0xc633_6407, 53, b"q"))
                .collect();
            let mut fx = fixture_q(&edits, LAYOUT_QUEUE);
            for p in &pkts {
                assert!(run(&mut fx, p).is_ok(), "block_{kind}_{size}: every flow gets a port");
            }
            drop(fx);
            g.bench_function(format!("block_{kind}_{size}"), |b| {
                b.iter_custom(|n| timed_flows(n, &pkts, || (fixture_q(&edits, LAYOUT_QUEUE), ())))
            });
        }
    }
    g.finish();
}

/// A mirror that accepts every install and keeps nothing: measures the
/// engine side of the hook (eligibility, install call, slot store) without
/// any map cost.
#[derive(Debug, Default)]
struct NullMirror {
    next: AtomicU32,
}

impl Mirror for NullMirror {
    fn install(&self, _: &MirrorEntry, _: usize) -> Result<u32, MirrorFail> {
        Ok(self.next.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff)
    }

    fn retire(&self, _: u32, _: &MirrorKeys) {}

    fn seen_ms(&self, _: u32) -> u64 {
        0
    }

    fn slice_state(&self, _: SliceId, _: SliceState, _: u32) {}
}

fn mirrored_fixture() -> Fx {
    let mut fx = fixture(&[]);
    fx.nat.set_mirror(Arc::new(NullMirror::default()));
    fx
}

/// Mirror on (no-op mirror) versus the `nat64` group's mirror-off figures
/// of the same names (plan §8: within noise when off; the on figures show
/// the hook's engine-side cost).
fn bench_mirror(c: &mut Criterion) {
    let mut fx = mirrored_fixture();
    let pkt = udp6(sub(1, 1), 5000, 0xc633_6407, 53, &[0u8; 512]);
    let out = run(&mut fx, &pkt).unwrap();
    let (ia, ip) = (plat_packet::be32(&out, 12), plat_packet::be16(&out, 20));
    let reply = udp4(0xc633_6407, 53, ia, ip, &[0u8; 512]);
    assert!(run(&mut fx, &reply).is_ok(), "reply translates");
    let mut g = c.benchmark_group("nat64_mirror");
    g.throughput(Throughput::Elements(1));
    let mut buf = vec![0u8; HEADROOM + 2048];
    g.bench_function("v6_to_v4_udp_existing_session", |b| {
        b.iter(|| {
            buf[HEADROOM..HEADROOM + pkt.len()].copy_from_slice(&pkt);
            black_box(fx.nat.process(&mut buf, HEADROOM, pkt.len(), &mut fx.ctx));
        })
    });
    g.bench_function("v4_to_v6_udp_existing_session", |b| {
        b.iter(|| {
            buf[HEADROOM..HEADROOM + reply.len()].copy_from_slice(&reply);
            black_box(fx.nat.process(&mut buf, HEADROOM, reply.len(), &mut fx.ctx));
        })
    });
    let pkts = flow_pkts();
    g.bench_function("flow_create_v6_to_v4", |b| b.iter_custom(|n| timed_flows(n, &pkts, || (mirrored_fixture(), ()))));
    g.finish();
}

/// Most worker threads in the one-subscriber steering benches.
const STEER_THREADS: usize = 8;

/// One worker thread of the `one_subscriber_*` benches: sends `per` packets,
/// rotating over the 16 flows `pkts`. `dst`: the steering address of the
/// owner's side, written over the packets' destination. Setup ends at `ready`.
fn steer_worker(
    nat: &Nat64,
    ctx: &mut WorkerCtx,
    mut pkts: Vec<Vec<u8>>,
    dst: Option<&[u8]>,
    per: u64,
    ready: &std::sync::Barrier,
) {
    if let Some(dst) = dst {
        for p in &mut pkts {
            p[24..40].copy_from_slice(dst);
        }
    }
    let mut buf = vec![0u8; HEADROOM + 2048];
    ready.wait();
    for k in 0..per {
        let p = &pkts[(k % 16) as usize];
        buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
        black_box(nat.process(&mut buf, HEADROOM, p.len(), ctx));
    }
}

/// `cluster.steering.mode = "forward"` (POAM-017 (b)), 512-byte payload:
/// a packet sent on to its owner (UDP: one missed `bib6` and `subs`
/// lookup and two in the directory; TCP without state: `bib6` and directory), and the
/// owner's side against the same packet delivered directly.
///
/// The `one_subscriber_*` benches run the same on several workers for a
/// single subscriber (PERF-001): forwarded flows meet on one `subs` and one
/// directory shard whatever their ports, steered flows at the owner spread
/// over `bib6` by port. Time per packet of every thread together.
fn bench_steer(c: &mut Criterion) {
    let cfg = config(&[]);
    let directory = Arc::new(Directory::new(cfg.nat64.table_shards, cfg.nat64.max_subscribers));
    let setup = ClusterSetup {
        slices: SliceMap::new(&cfg.nat64.pool, 32).unwrap(),
        self_id: 0,
        steering: SteeringMode::Forward,
        steer_prefixes: vec![(0, "2001:db8:5e:1::/96".parse().unwrap()), (1, "2001:db8:5e:2::/96".parse().unwrap())],
        directory: directory.clone(),
        tcp_adopt_secs: 300,
        session_hints: true,
        udp_hints: None,
        quarantine_secs: 600,
        reserve_ahead: 8,
    };
    let clock = Clock::new();
    let (sink, rx) = AuditSink::bounded(4096);
    let nat = Nat64::new_cluster(&cfg, setup, sink, clock.clone()).unwrap();
    for s in 0..2 {
        let m = AdoptMeta { epoch: 1, prev_owner: None, reason: AcquireReason::Startup };
        nat.state().adopt_slice(s, &AdoptInput::default(), m).unwrap();
    }
    nat.state().set_slice_owners(&[Some(0), Some(0), Some(1), Some(1)]);
    let (_hub, mut prods) = ReplHub::new(1 + STEER_THREADS, 65_536, 4);
    let ctx = WorkerCtx::new(Arc::new(Counters::default()), 1).with_repl(prods.remove(0));
    let mut fx = Fx { nat, clock, rx, ctx };
    const SERVER: u32 = 0xc633_6407;
    let (here, there) = (sub(1, 1), sub(2, 1));
    assert!(directory.insert(there & !u128::from(u64::MAX), Home { node: 1, slice: 2 }));
    let direct = udp6(here, 5000, SERVER, 53, &[0u8; 512]);
    run(&mut fx, &direct).unwrap();
    let mut steered = direct.clone();
    steered[24..40].copy_from_slice(&(0x2001_0db8_005e_0001_u128 << 64 | u128::from(SERVER)).to_be_bytes());
    let udp = udp6(there, 5000, SERVER, 53, &[0u8; 512]);
    let mut tcp = tcp6(there, 5000, SERVER, 443, 0x10);
    tcp.truncate(60);
    let mut buf = vec![0u8; HEADROOM + 2048];
    let mut g = c.benchmark_group("nat64_steer");
    g.throughput(Throughput::Elements(1));
    for (name, pkt, v) in [
        ("forward_udp", &udp, 6),
        ("forward_tcp_no_state", &tcp, 6),
        ("owner_direct_existing_session", &direct, 4),
        ("owner_steered_existing_session", &steered, 4),
    ] {
        assert_eq!(run(&mut fx, pkt).unwrap()[0] >> 4, v, "{name}");
        g.bench_function(name, |b| {
            b.iter(|| {
                buf[HEADROOM..HEADROOM + pkt.len()].copy_from_slice(pkt);
                black_box(fx.nat.process(&mut buf, HEADROOM, pkt.len(), &mut fx.ctx));
            })
        });
    }
    // 16 flows per thread; the owner's exist before the timing starts.
    let flow = |s: u128, t: usize, i: usize| udp6(s, (6000 + t * 16 + i) as u16, SERVER, 53, &[0u8; 512]);
    for t in 0..STEER_THREADS {
        for i in 0..16 {
            assert_eq!(run(&mut fx, &flow(here, t, i)).unwrap()[0] >> 4, 4);
        }
    }
    let mut workers: Vec<_> =
        prods.into_iter().map(|p| WorkerCtx::new(Arc::new(Counters::default()), 2).with_repl(p)).collect();
    let nat = &fx.nat;
    for (name, s, own) in [("forward_udp", there, false), ("owner_steered", here, true)] {
        for threads in [1, 2, 4, STEER_THREADS] {
            g.bench_function(format!("one_subscriber_{name}_{threads}t"), |b| {
                b.iter_custom(|iters| {
                    let per = iters.div_ceil(threads as u64);
                    let ready = std::sync::Barrier::new(threads + 1);
                    let start = std::thread::scope(|sc| {
                        for (t, ctx) in workers.iter_mut().take(threads).enumerate() {
                            let (ready, flow, steered) = (&ready, &flow, &steered);
                            sc.spawn(move || {
                                let pkts = (0..16).map(|i| flow(s, t, i)).collect();
                                steer_worker(nat, ctx, pkts, own.then_some(&steered[24..40]), per, ready);
                            });
                        }
                        ready.wait();
                        Instant::now()
                    });
                    start.elapsed()
                })
            });
        }
    }
    g.finish();
}

criterion_group!(benches, bench, bench_flows, bench_steer, bench_block_layouts, bench_mirror);
criterion_main!(benches);
