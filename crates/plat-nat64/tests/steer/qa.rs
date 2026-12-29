//! QA: hostile and malformed steered packets, hop limit and MTU edges,
//! ICMPv6 errors about steered packets, loops of every packet kind,
//! fail-secure cases, attribution records and lock order.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

const ROUTER: u128 = (0x2001_0db8_00ff << 80) | 1;

/// `p` as a member that takes `id` for the owner sends it on.
fn steered(id: u16, p: &[u8]) -> Vec<u8> {
    let mut p = p.to_vec();
    let v4 = be128(&p, 24) as u32;
    p[24..40].copy_from_slice(&steer_dst(id, v4).to_be_bytes());
    p
}

/// RFC 1071 sum from scratch, independent of `plat_packet::checksum`.
fn sum16(parts: &[&[u8]]) -> u16 {
    let mut s = 0u64;
    for p in parts {
        for c in p.chunks(2) {
            s += u64::from(c[0]) << 8 | u64::from(*c.get(1).unwrap_or(&0));
        }
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// Every checksum of an IPv4 or IPv6 UDP/TCP/ICMPv6 packet is valid.
fn check_sums(p: &[u8]) {
    if p[0] >> 4 == 4 {
        assert_eq!(sum16(&[&p[..20]]), 0xffff, "IPv4 header checksum");
        let l4 = &p[20..];
        let ph = [0, p[9], (l4.len() >> 8) as u8, l4.len() as u8];
        assert_eq!(sum16(&[&p[12..20], &ph, l4]), 0xffff, "IPv4 transport checksum");
    } else {
        let l4 = &p[40..];
        let ph = [(l4.len() >> 8) as u8, l4.len() as u8, 0, p[6]];
        assert_eq!(sum16(&[&p[8..40], &ph, l4]), 0xffff, "IPv6 transport checksum");
    }
}

/// A node outside [`Cluster`]: any steering prefixes, any audit queue. Every
/// slice belongs to `owner`.
fn node_with(
    id: u16,
    owner: u16,
    prefixes: &[(u16, &str)],
    queue: usize,
    extra: &[(&str, &str)],
) -> Result<(Fx, Arc<Directory>), String> {
    let mut e = vec![("192.0.2.0/30", "192.0.2.0/28"), ("table_shards = 1024", "table_shards = 4")];
    e.extend_from_slice(extra);
    let cfg = config(&e);
    let dir = Arc::new(Directory::new(4, 1000));
    let setup = ClusterSetup {
        slices: SliceMap::new(&cfg.nat64.pool, 32).unwrap(),
        self_id: id,
        steering: SteeringMode::Forward,
        steer_prefixes: prefixes.iter().map(|(m, p)| (*m, p.parse().unwrap())).collect(),
        directory: dir.clone(),
        tcp_adopt_secs: 300,
        session_hints: false,
        udp_hints: None,
        quarantine_secs: 600,
        reserve_ahead: 2,
    };
    let clock = Clock::new();
    let (sink, rx) = AuditSink::bounded(queue);
    let nat = Nat64::new_cluster(&cfg, setup, sink, clock.clone())?;
    nat.state().set_slice_owners(&[Some(owner); SLICES]);
    if owner == id {
        (0..SLICES as u16).for_each(|s| {
            nat.state().set_slice_state(s, SliceState::Active);
        });
    }
    let ctx = nat.new_worker(Arc::new(Counters::default()), id);
    Ok((Fx { nat, clock, rx, ctx }, dir))
}

/// RFC 6052 §2.2 known answer: only the destination differs, and the UDP
/// checksum stays the one computed over the NAT64 destination.
#[test]
fn steered_packet_known_answer() {
    let (mut fx, dir) = node_with(0, 1, &[(0, "2001:db8:5e:1::/96"), (1, "2001:db8:5e:2::/96")], 16, &[]).unwrap();
    let hex = |s: &str| -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    };
    let head = "60000000 000a 11 40 20010db8010000050000000000000001";
    let l4 = "03e8 0035 000a";
    let build = |dst: &str, sum: &str| hex(&format!("{head} {dst} {l4} {sum} 6869"));
    let mut pkt = build("0064ff9b0001000000000000c6336407", "0000");
    let ph = [0u8, 10, 0, 17];
    let sum = format!("{:04x}", !sum16(&[&pkt[8..40], &ph, &pkt[40..]]));
    pkt = build("0064ff9b0001000000000000c6336407", &sum);
    check_sums(&pkt);
    dir.insert(prefix_of(be128(&pkt, 8)), Home { node: 1, slice: 0 });
    assert_eq!(run(&mut fx, &pkt).unwrap(), build("20010db8005e000200000000c6336407", &sum));
}

/// SI-10, SC-7: what the owner refuses from the access side it refuses with
/// the same reason at its steering prefix; the first node refuses it too and
/// sends nothing on. Nothing is created, nothing is logged.
#[test]
fn malformed_and_forbidden_packets_are_refused_on_both_nodes() {
    let (mut c, s, _) = moved(SteeringMode::Forward);
    c.collect();
    let subs: Vec<_> = c.n.iter().map(|n| n.fx.nat.state().subscriber_count()).collect();
    let good = udp6(s, 9, SERVER, 53, &[1; 64]);
    let edit = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut p = good.clone();
        f(&mut p);
        p
    };
    let to = |v4: u32| udp6(s, 9, v4, 53, b"x");
    // An extension header chain in front of UDP: `n` headers of type `t`.
    let ext = |t: u8, n: usize, body: [u8; 6]| {
        let mut p = good[..40].to_vec();
        p[6] = t;
        for i in 0..n {
            p.extend_from_slice(&[if i + 1 == n { proto::UDP } else { t }, 0]);
            p.extend_from_slice(&body);
        }
        p.extend_from_slice(&good[40..]);
        let l = p.len() as u16 - 40;
        put16(&mut p, 4, l);
        p
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("cut inside the IPv6 header", good[..39].to_vec()),
        ("IPv6 header only", good[..40].to_vec()),
        ("cut inside UDP", good[..45].to_vec()),
        ("payload length beyond the packet", edit(&|p| put16(p, 4, 500))),
        ("payload length inside UDP", edit(&|p| put16(p, 4, 5))),
        ("zero UDP checksum", edit(&|p| put16(p, 46, 0))),
        ("no next header", edit(&|p| p[6] = 59)),
        ("GRE", edit(&|p| p[6] = 47)),
        ("extension header chain", ext(60, 64, [1, 4, 0, 0, 0, 0])),
        ("router solicitation", {
            let mut p = echo6(s, 1, SERVER);
            p[40] = 133;
            p
        }),
        ("source ::", edit(&|p| p[8..24].fill(0))),
        ("source multicast", edit(&|p| p[8] = 0xff)),
        ("source in the NAT64 prefix", edit(&|p| p[8..24].copy_from_slice(&synth(SERVER).to_be_bytes()))),
        ("source in the own steering prefix", edit(&|p| p[8..24].copy_from_slice(&steer_dst(1, SERVER).to_be_bytes()))),
        ("source in a peer's prefix", edit(&|p| p[8..24].copy_from_slice(&steer_dst(0, SERVER).to_be_bytes()))),
        ("0.0.0.0", to(0)),
        ("loopback", to(0x7f00_0001)),
        ("multicast", to(0xe000_0001)),
        ("broadcast", to(u32::MAX)),
    ];
    for (what, p) in cases {
        let direct = run_all(&mut c.n[1].fx, &p);
        assert!(direct.is_err(), "{what}: {direct:?}");
        assert_eq!(run_all(&mut c.n[0].fx, &p), direct, "{what}: first node");
        if p.len() >= 40 {
            assert_eq!(run_all(&mut c.n[1].fx, &steered(1, &p)), direct, "{what}: steered");
        }
    }
    // RFC 7915 §5.1: a source route with segments left is answered by the
    // first node (Parameter Problem), so it never arrives steered; one that
    // does is dropped without an answer from the steering address.
    let p = ext(43, 1, [0, 1, 0, 0, 0, 0]);
    let e = run(&mut c.n[0].fx, &p).unwrap();
    assert_eq!((e[40], be128(&e, 8), be128(&e, 24)), (4, synth(SERVER), s));
    assert!(run_all(&mut c.n[1].fx, &steered(1, &p)).is_err());
    assert_eq!(c.count(0, Counter::ClusterSteerForwarded), 0);
    for (n, subs) in c.n.iter().zip(subs) {
        assert_eq!(n.fx.nat.state().subscriber_count(), subs);
        assert_eq!(events(&n.fx), [], "no record");
    }
}

/// SC-7: the default destination policy (no non-global IPv4) holds on both
/// nodes, for whole packets and fragments.
#[test]
fn non_global_destinations_are_refused_on_both_nodes() {
    let strict = [("allow_non_global_destinations = true", "allow_non_global_destinations = false")];
    let mut c = Cluster::new(2, &[0, 1], &[SteeringMode::Forward], &strict);
    let s = sub(3, 1);
    let slice = c.owners.iter().position(|o| *o == Some(1)).unwrap() as u16;
    c.n[0].dir.insert(prefix_of(s), Home { node: 1, slice });
    for v4 in [0x0a00_0001, 0x6440_0001, 0xa9fe_a9fe, 0xac10_0001, 0xc0a8_0001] {
        let whole = udp6(s, 1, v4, 53, &[0; 300]);
        for p in std::iter::once(whole.clone()).chain(frag6(&whole, v4, 104)) {
            for (n, p) in [(0, p.clone()), (1, steered(1, &p))] {
                let r = run_all(&mut c.n[n].fx, &p);
                // A non-first fragment waits for its first one (refused), as
                // for direct traffic; it goes nowhere.
                assert!(matches!(r, Err(DropReason::DstForbidden)) || (r == Ok(Vec::new()) && p[6] == proto::FRAGMENT));
            }
        }
    }
    assert_eq!(c.count(0, Counter::ClusterSteerForwarded), 0);
    // Control: a global destination is sent on.
    assert!(c.udp(0, s, 1).is_err(), "documentation range");
    let (at, _) = c.send(0, &udp6(s, 1, 0x0808_0808, 53, b"x")).unwrap();
    assert_eq!((at, c.count(0, Counter::ClusterSteerForwarded)), (1, 1));
}

/// RFC 4443 §3.3: the first node answers a packet that is expired, or would
/// expire in a kernel on the way to the owner (each of the two takes one
/// step), and sends on the others with their hop limit; one that expires in
/// the owner's engine is answered there. Every answer names the address the
/// client used. The answers stay within the token bucket (SC-5).
#[test]
fn hop_limit_edges() {
    let (mut c, s, _) = moved(SteeringMode::Forward);
    let pkt = |hop: u8| {
        let mut p = udp6(s, 1000, SERVER, 53, b"ttl");
        p[7] = hop;
        p
    };
    let answered = |out: &[u8], sent: &[u8]| {
        assert_eq!((out[6], out[40], out[41]), (proto::ICMPV6, 3, 0));
        assert_eq!((be128(out, 8), be128(out, 24)), (synth(SERVER), s));
        assert_eq!(&out[48..], sent, "quotes the packet as the client sent it");
        check_sums(out);
    };
    for hop in [0, 1] {
        answered(&run(&mut c.n[0].fx, &pkt(hop)).unwrap(), &pkt(hop));
        answered(&run(&mut c.n[1].fx, &steered(1, &pkt(hop))).unwrap(), &pkt(hop));
    }
    answered(&run(&mut c.n[0].fx, &pkt(2)).unwrap(), &pkt(2));
    // The owner translates it when it arrives directly.
    assert!(c.udp(1, s, 1000).is_ok());
    assert_eq!(run(&mut c.n[1].fx, &pkt(2)).unwrap()[0] >> 4, 4);
    // Not about a fragment other than the first, nor an ICMPv6 error.
    let mut f = frag6(&udp6(s, 1000, SERVER, 53, &[0; 300]), 9, 104);
    f.iter_mut().for_each(|p| p[7] = 2);
    answered(&run(&mut c.n[0].fx, &f[0]).unwrap(), &f[0]);
    assert_eq!(run(&mut c.n[0].fx, &f[1]), Err(DropReason::HopLimit));
    let mut quoted = udp6(synth(SERVER), 53, 0, 1000, &[1; 40]);
    quoted[24..40].copy_from_slice(&s.to_be_bytes());
    let mut e = Vec::new();
    for from in [s, ROUTER] {
        e = err6(from, synth(SERVER), 1, 0, &quoted);
        e[7] = 2;
        assert_eq!(run(&mut c.n[0].fx, &e), Err(DropReason::HopLimit));
    }
    assert_eq!(c.count(0, Counter::ClusterSteerForwarded), 0);
    e[7] = 3;
    assert_eq!(run(&mut c.n[0].fx, &e).unwrap(), steered(1, &e));
    for hop in [3, 255] {
        assert_eq!(run(&mut c.n[0].fx, &pkt(hop)).unwrap(), steered(1, &pkt(hop)));
        assert!(run(&mut c.n[1].fx, &steered(1, &pkt(hop))).is_ok());
    }
    // Not for a stranger, nor about an ICMPv6 error.
    let mut p = steered(1, &pkt(1));
    p[8..24].copy_from_slice(&ROUTER.to_be_bytes());
    assert_eq!(run(&mut c.n[1].fx, &p), Err(DropReason::HopLimit));
    let mut p = steered(1, &err6(ROUTER, synth(SERVER), 3, 0, &pkt(9)));
    p[7] = 1;
    assert_eq!(run(&mut c.n[1].fx, &p), Err(DropReason::HopLimit));
    let sent = (0..5_000).filter(|_| run(&mut c.n[1].fx, &steered(1, &pkt(1))).is_ok()).count();
    assert!(sent < 2_500, "{sent} errors for 5000 packets without the clock moving");
    // Switched off: dropped all the same, not sent on.
    let off = [("send_time_exceeded = true", "send_time_exceeded = false")];
    let mut c = Cluster::new(2, &[0], &[SteeringMode::Forward], &off);
    let subs = c.subscribers(0, 24);
    c.set_view(&[0, 1], |_| {});
    let (s, ..) = *subs.iter().find(|x| c.owners[(x.1.0 & 0xf) as usize] == Some(1)).unwrap();
    let mut p = udp6(s, 1000, SERVER, 53, b"ttl");
    p[7] = 2;
    assert_eq!(run(&mut c.n[0].fx, &p), Err(DropReason::HopLimit));
    assert_eq!(c.count(0, Counter::ClusterSteerForwarded), 0);
}

/// RFC 7915 §5.1: Packet Too Big at exactly the same size through either
/// node, quoting the address the client used, and no added bytes between
/// the nodes; a packet the owner has to split is sent on whole.
#[test]
fn mtu_edges() {
    for mtu in [1400usize, 1300] {
        let edit = format!("ipv4_mtu = {mtu}");
        let mut c = Cluster::new(2, &[0], &[SteeringMode::Forward], &[("ipv4_mtu = 1500", &edit)]);
        let subs = c.subscribers(0, 24);
        c.set_view(&[0, 1], |_| {});
        let (s, m, _) = *subs.iter().find(|x| c.owners[(x.1.0 & 0xf) as usize] == Some(1)).unwrap();
        // The largest that fits, and one byte more.
        let fits = udp6(s, 1000, SERVER, 53, &vec![5; mtu - 28]);
        let (at, out) = c.send(0, &fits).unwrap();
        assert_eq!((at, out.len(), out[0].len(), tuple4(&out[0])), (1, 1, mtu, m));
        check_sums(&out[0]);
        let big = udp6(s, 1000, SERVER, 53, &vec![5; mtu - 27]);
        let sent = c.count(0, Counter::ClusterSteerForwarded);
        for (n, p) in [(0, big.clone()), (1, big.clone()), (1, steered(1, &big))] {
            let e = run(&mut c.n[n].fx, &p).unwrap();
            assert_eq!((e[6], e[40], be32(&e, 44) as usize), (proto::ICMPV6, 2, mtu + 20));
            assert_eq!((be128(&e, 8), be128(&e, 24)), (synth(SERVER), s));
            assert_eq!(e[48..], big[..e.len() - 48]);
            check_sums(&e);
        }
        assert_eq!(c.count(0, Counter::ClusterSteerForwarded), sent);
    }
    let mut c = Cluster::new(2, &[0], &[SteeringMode::Forward], &[("ipv4_mtu = 1500", "ipv4_mtu = 576")]);
    let subs = c.subscribers(0, 24);
    c.set_view(&[0, 1], |_| {});
    let (s, ..) = *subs.iter().find(|x| c.owners[(x.1.0 & 0xf) as usize] == Some(1)).unwrap();
    let p = udp6(s, 1000, SERVER, 53, &[6; 1232]);
    assert_eq!(p.len(), 1280);
    let (at, out) = c.send(0, &p).unwrap();
    assert!(at == 1 && out.len() == 3 && out.iter().all(|f| f.len() <= 576), "{} fragments", out.len());
    assert_eq!(out.iter().map(|f| f.len() - 20).sum::<usize>(), 1240);
}

/// RFC 4443 §3.2, RFC 8201: a packet longer than `ipv6_mtu` is not sent on,
/// where a router between the members would answer for the steering address:
/// the first node answers for the client's destination, with that MTU, for
/// every kind of packet and every fragment, never about an ICMPv6 error,
/// and within the token bucket.
#[test]
fn a_packet_over_the_ipv6_mtu_is_answered_not_sent_on() {
    for mtu in [1450usize, 1280] {
        let edit = format!("ipv6_mtu = {mtu}\nipv4");
        let mut c = Cluster::new(2, &[0], &[SteeringMode::Forward], &[("ipv6_mtu = 1500\nipv4", &edit)]);
        let subs = c.subscribers(0, 24);
        c.set_view(&[0, 1], |_| {});
        let (s, m, _) = *subs.iter().find(|x| c.owners[(x.1.0 & 0xf) as usize] == Some(1)).unwrap();
        let sized = |len: usize| udp6(s, 1000, SERVER, 53, &vec![5; len - 48]);
        let (at, out) = c.send(0, &sized(mtu)).unwrap();
        assert_eq!((at, tuple4(&out[0])), (1, m), "exactly the MTU is sent on");
        let sent = c.count(0, Counter::ClusterSteerForwarded);
        let mut tcp = tcp6(s, 2000, SERVER, 443, ACK);
        tcp.resize(1500, 7);
        put16(&mut tcp, 4, 1460);
        l4_sum6(&mut tcp, s, synth(SERVER), proto::TCP, 16);
        let mut echo = echo6(s, 7, SERVER);
        echo.resize(2500, 3);
        put16(&mut echo, 4, 2460);
        // 48 bytes of headers: fragments of 1504 and 1504 or 1052 bytes.
        let mut pkts = vec![sized(mtu + 1), sized(1500), tcp];
        pkts.extend(frag6(&udp6(s, 1001, SERVER, 53, &[1; 2904]), 1, 1456));
        pkts.push(frag6(&echo, 2, 1456).swap_remove(0));
        for (i, p) in pkts.iter().enumerate() {
            assert!(p.len() > mtu);
            let e = run(&mut c.n[0].fx, p).unwrap();
            assert_eq!((e[6], e[40], e[41], be32(&e, 44) as usize), (proto::ICMPV6, 2, 0, mtu), "packet {i}");
            assert_eq!((be128(&e, 8), be128(&e, 24)), (synth(SERVER), s));
            assert_eq!(e[48..], p[..e.len() - 48], "quotes the packet as the client sent it");
            check_sums(&e);
        }
        assert_eq!(c.drops(0, DropReason::TooBig), pkts.len() as u64);
        // The owner itself has no such limit: only `ipv4_mtu` applies there.
        assert_eq!(run(&mut c.n[1].fx, &sized(1500)).unwrap()[0] >> 4, 4);
        // An oversize ICMPv6 error, or a later fragment that may belong to
        // one, gets no answer.
        let mut quoted = udp6(synth(SERVER), 53, 0, 1000, &[1; 1452]);
        quoted[24..40].copy_from_slice(&s.to_be_bytes());
        let e = err6(ROUTER, synth(SERVER), 1, 0, &quoted);
        let last = frag6(&echo6_of(s, 3000), 3, 1456).swap_remove(1);
        for p in [&e, &last] {
            assert!(p.len() > mtu);
            assert_eq!(run(&mut c.n[0].fx, p), Err(DropReason::TooBig));
        }
        assert_eq!(c.count(0, Counter::ClusterSteerForwarded), sent);
        let n = (0..5_000).filter(|_| run(&mut c.n[0].fx, &pkts[0]).is_ok()).count();
        assert!(n < 2_500, "{n} errors for 5000 packets without the clock moving");
    }
}

/// An echo request with `len` bytes of ICMPv6.
fn echo6_of(s: u128, len: usize) -> Vec<u8> {
    let mut p = echo6(s, 7, SERVER);
    p.resize(40 + len, 3);
    put16(&mut p, 4, len as u16);
    p
}

/// SEC-004: a stale home whose slice now belongs to a member at its
/// directory cap is healed like any other.
#[test]
fn a_stale_home_heals_when_its_owner_is_at_the_directory_cap() {
    let mut c = Cluster::forward(3, &[0, 1, 2]);
    let slice_of = |c: &Cluster, m| c.owners.iter().position(|o| *o == Some(m)).unwrap() as u16;
    let (on_b, on_c) = (slice_of(&c, 1), slice_of(&c, 2));
    let s = sub(5, 1);
    // A: an old entry (C served the slice), and B is at its cap of 1000.
    for i in 0..1000 {
        assert!(c.n[0].dir.insert(prefix_of(sub(100 + i, 1)), Home { node: 1, slice: on_b }));
    }
    assert!(!c.n[0].dir.insert(1, Home { node: 1, slice: on_b }), "at the cap");
    assert!(c.n[0].dir.insert(prefix_of(s), Home { node: 2, slice: on_b }));
    assert!(c.n[1].dir.insert(prefix_of(s), Home { node: 2, slice: on_c }));
    c.advance(Duration::from_secs(60));
    for _ in 0..=10 {
        assert_eq!(c.udp(0, s, 1), Err(DropReason::SteerLoop));
        c.pump();
        c.advance(Duration::from_secs(1));
    }
    assert_eq!(c.n[0].dir.home_of(prefix_of(s)), None);
    assert_eq!(c.n[0].dir.len(), 1000);
    assert_eq!(c.count(1, Counter::ClusterSteerHealed), 1);
    assert_eq!(c.udp(0, s, 1).unwrap().0, 0);
}

/// PERF-005, NIST-006: subscribers whose loops persist at the same moment
/// heal in small batches per clock tick; one that finds the limit reached or
/// the ring full reports with its next packet, not 10 s later. Each report
/// is counted once.
#[test]
fn many_stale_homes_heal_together() {
    const N: u16 = 200;
    let mut c = Cluster::forward(2, &[0, 1]);
    let slice_of = |c: &Cluster, m| c.owners.iter().position(|o| *o == Some(m)).unwrap() as u16;
    let (h0, h1) = (Home { node: 1, slice: slice_of(&c, 1) }, Home { node: 0, slice: slice_of(&c, 0) });
    let subs: Vec<u128> = (1..=N).map(|i| sub(i, 1)).collect();
    // B's worker starts with a full ring.
    let (hub, mut prods) = ReplHub::new(1, 64, SLICES);
    while prods[0].push(ReplRecord::SubGone { sub: 1 }) {}
    let b = &mut c.n[1];
    b.fx.ctx = b.fx.nat.new_worker(Arc::new(Counters::default()), 1).with_repl(prods.remove(0));
    let old = std::mem::replace(&mut b.hub, hub);
    for s in &subs {
        c.n[0].dir.insert(prefix_of(*s), h0);
        c.n[1].dir.insert(prefix_of(*s), h1);
    }
    c.advance(Duration::from_secs(60));
    let loops = |c: &mut Cluster| {
        for s in &subs {
            let _ = c.udp(0, *s, 1);
        }
    };
    // The last round is due; nothing fits, and nobody's run is lost.
    for _ in 0..=10 {
        loops(&mut c);
        c.advance(Duration::from_secs(1));
    }
    assert_eq!(c.count(1, Counter::ClusterSteerHealed), 0);
    c.pump();
    drop(old);
    // One round of packets per 10 ms.
    let mut last = 0;
    for tick in 1u64.. {
        c.advance(Duration::from_millis(10));
        loops(&mut c);
        c.pump();
        let n = c.count(1, Counter::ClusterSteerHealed);
        assert!((1..=16).contains(&(n - last)), "tick {tick}: {} reports", n - last);
        last = n;
        if n == u64::from(N) {
            assert_eq!(tick, 13, "16 per tick");
            break;
        }
    }
    loops(&mut c);
    assert!(subs.iter().all(|s| c.n[0].dir.home_of(prefix_of(*s)).is_none()));
    assert_eq!(c.count(1, Counter::ClusterSteerHealed), u64::from(N), "each reported once");
}

/// SC-7: ICMPv6 errors about steered flows: all four types reach the owner;
/// truncated or forged quotes do not leave either node; another subscriber
/// cannot use the steering path to report about flows that are not its own.
#[test]
fn icmpv6_errors_about_steered_flows() {
    let (mut c, s, m) = moved(SteeringMode::Forward);
    let back = run(&mut c.n[1].fx, &udp4(SERVER, 53, m.0, m.1, &[9; 600]));
    assert!(back.is_err() || c.udp(0, s, 1000).is_ok());
    assert_eq!(c.udp(0, s, 1000), Ok((1, m)));
    let back = run(&mut c.n[1].fx, &udp4(SERVER, 53, m.0, m.1, &[9; 600])).unwrap();
    for (ty, rest) in [(1, 0), (2, 1300), (3, 0), (4, 6)] {
        for from in [ROUTER, s] {
            let e = err6(from, synth(SERVER), ty, rest, &back);
            let direct = c.send(1, &e);
            let via = c.send(0, &e);
            match (via, direct) {
                (Ok((at, v)), Ok((_, d))) => {
                    assert_eq!((at, stable(&v[0])), (1, stable(&d[0])), "type {ty}");
                    assert_eq!((v[0][9], be32(&v[0], 12), be32(&v[0], 16)), (proto::ICMP, m.0, SERVER));
                    assert_eq!(sum16(&[&v[0][..20]]), 0xffff);
                    assert_eq!(sum16(&[&v[0][20..]]), 0xffff);
                }
                (v, d) => assert_eq!(v, d, "type {ty}"),
            }
        }
    }
    let sent = c.count(0, Counter::ClusterSteerForwarded);
    assert!(sent > 6);
    let received = c.count(1, Counter::ClusterSteerReceived);
    let refused = |c: &mut Cluster, what: &str, e: &[u8]| {
        let direct = run_all(&mut c.n[1].fx, e);
        assert!(direct.is_err(), "{what}: {direct:?}");
        assert_eq!(run_all(&mut c.n[0].fx, e), direct, "{what}: first node");
        assert_eq!(run_all(&mut c.n[1].fx, &steered(1, e)), direct, "{what}: steered");
    };
    for n in [0, 7, 39, 40, 44] {
        refused(&mut c, &format!("quote of {n} bytes"), &err6(ROUTER, synth(SERVER), 1, 0, &back[..n]));
    }
    refused(&mut c, "from another subscriber", &err6(sub(200, 1), synth(SERVER), 1, 0, &back));
    refused(&mut c, "from inside the NAT64 prefix", &err6(synth(1), synth(SERVER), 1, 0, &back));
    refused(&mut c, "to another address than quoted", &err6(ROUTER, synth(SERVER + 1), 1, 0, &back));
    let mut q = back.clone();
    q[24..40].copy_from_slice(&ROUTER.to_be_bytes());
    refused(&mut c, "about a packet to a non-client", &err6(ROUTER, synth(SERVER), 1, 0, &q));
    // The quote names the steering address: nobody sent such a packet.
    let mut q = back.clone();
    q[8..24].copy_from_slice(&steer_dst(1, SERVER).to_be_bytes());
    let e = err6(ROUTER, steer_dst(1, SERVER), 1, 0, &q);
    assert_eq!(run_all(&mut c.n[1].fx, &e), Err(DropReason::Filtered));
    assert_eq!(c.count(0, Counter::ClusterSteerForwarded), sent, "none of them sent on");
    assert!(c.count(1, Counter::ClusterSteerReceived) > received);
    // Known gap: a fragmented error is reassembled here and not sent on.
    for f in frag6(&err6(ROUTER, synth(SERVER), 2, 1300, &back), 77, 104) {
        assert!(!run_all(&mut c.n[0].fx, &f).is_ok_and(|o| !o.is_empty()));
    }
    assert_eq!(c.count(0, Counter::ClusterSteerForwarded), sent);
}

/// SC-5: no kind of steered packet leaves a node that is not the owner, and
/// none leaves anything in its fragment table.
#[test]
fn every_kind_of_loop_stops_after_one_hop() {
    let mut c = Cluster::forward(2, &[0, 1]);
    let slice_of = |c: &Cluster, m| c.owners.iter().position(|o| *o == Some(m)).unwrap() as u16;
    let s = sub(5, 1);
    let homes = [Home { node: 1, slice: slice_of(&c, 1) }, Home { node: 0, slice: slice_of(&c, 0) }];
    c.n[0].dir.insert(prefix_of(s), homes[0]);
    c.n[1].dir.insert(prefix_of(s), homes[1]);
    let mut quoted = udp6(synth(SERVER), 53, 0, 1000, &[1; 40]);
    quoted[24..40].copy_from_slice(&s.to_be_bytes());
    let mut echo = echo6(s, 7, SERVER);
    echo.resize(448, 3);
    put16(&mut echo, 4, 408);
    let mut pkts = vec![
        udp6(s, 1, SERVER, 53, b"x"),
        tcp6(s, 1, SERVER, 443, SYN),
        tcp6(s, 1, SERVER, 443, ACK),
        echo6(s, 1, SERVER),
        err6(ROUTER, synth(SERVER), 2, 1280, &quoted),
    ];
    pkts.extend(frag6(&udp6(s, 2, SERVER, 53, &[1; 300]), 1, 104));
    pkts.extend(frag6(&echo, 2, 104).into_iter().rev());
    for (i, p) in pkts.iter().enumerate() {
        for e in [0, 1] {
            assert_eq!(c.send(e, p), Err(DropReason::SteerLoop), "packet {i} from {e}");
        }
    }
    for n in 0..2 {
        let k = pkts.len() as u64;
        assert_eq!(c.count(n, Counter::ClusterSteerForwarded), k);
        assert_eq!(c.count(n, Counter::ClusterSteerReceived), k);
        assert_eq!(c.drops(n, DropReason::SteerLoop), k);
        assert_eq!(c.n[n].fx.ctx.fragment_entries(), 0);
        assert_eq!(c.n[n].fx.nat.state().subscriber_count(), 0);
    }
}

/// SC-24: what cannot be steered is dropped, never served or sent anywhere:
/// an owner without a prefix, a node without one, no HA, a fenced owner.
/// Unusable prefixes refuse the start.
#[test]
fn steering_fails_secure() {
    let (p0, p1) = ((0, "2001:db8:5e:1::/96"), (1, "2001:db8:5e:2::/96"));
    let s = sub(4, 1);
    let pkt = udp6(s, 1, SERVER, 53, b"x");
    let (mut fx, dir) = node_with(0, 1, &[p0], 16, &[]).unwrap();
    dir.insert(prefix_of(s), Home { node: 1, slice: 0 });
    assert_eq!(run(&mut fx, &pkt), Err(DropReason::Missteered));
    assert_eq!(run(&mut fx, &tcp6(s, 1, SERVER, 443, ACK)), Err(DropReason::TcpNoState));
    assert_eq!(fx.ctx.counters.get(Counter::ClusterSteerForwarded), 0);
    for list in [&[p1][..], &[]] {
        let (mut fx, _) = node_with(0, 0, list, 16, &[]).unwrap();
        for id in [0, 1] {
            assert_eq!(run(&mut fx, &steered(id, &pkt)), Err(DropReason::DstNotTranslatable));
        }
        assert_eq!(fx.ctx.counters.get(Counter::ClusterSteerReceived), 0);
        assert!(run(&mut fx, &pkt).is_ok());
    }
    assert_eq!(run(&mut fixture(&[]), &steered(0, &pkt)), Err(DropReason::DstNotTranslatable));
    // Even with a directory entry for a non-client nothing of it is sent on.
    let (mut fx, dir) = node_with(0, 1, &[p0, p1], 16, &[]).unwrap();
    dir.insert(prefix_of(ROUTER), Home { node: 1, slice: 0 });
    let whole = udp6(ROUTER, 1, SERVER, 53, &[0; 300]);
    for p in std::iter::once(whole.clone()).chain(frag6(&whole, 1, 104)) {
        assert_eq!(run_all(&mut fx, &p), Err(DropReason::SrcNotAllowed));
    }
    for bad in [(0, "2001:db8:5e:1::/64"), (1, "2001:db8:5e:1::/64"), (u16::MAX, "2001:db8:5e:1::/96")] {
        assert!(node_with(0, 0, &[bad], 16, &[]).is_err(), "{bad:?}");
    }
    // The owner lost its lease: both flow kinds end there.
    let (mut c, s, m) = moved(SteeringMode::Forward);
    c.collect();
    let allocs = c.allocs.clone();
    c.n[1].fx.nat.state().fence_slice((m.0 & 0xf) as u16);
    for port in [1000, 1001] {
        assert!(c.udp(0, s, port).is_err());
        assert!(c.udp(1, s, port).is_err());
    }
    c.collect();
    assert_eq!(c.allocs, allocs);
}

/// AU-12, AU-10: the forwarding node logs nothing at all; the owner logs the
/// blocks it assigns to steered flows with the subscriber and the address of
/// the packets it sends, and enforces the subscriber's limit.
#[test]
fn only_the_owner_logs_and_limits() {
    let small = [("port_block_size = 512", "port_block_size = 64"), NO_UNREACH];
    let mut c = Cluster::new(2, &[0], &[SteeringMode::Forward], &small);
    let subs = c.subscribers(0, 24);
    c.set_view(&[0, 1], |_| {});
    let (s, m, _) = *subs.iter().find(|x| c.owners[(x.1.0 & 0xf) as usize] == Some(1)).unwrap();
    c.collect();
    let (mut blocks, mut limits, mut seen) = (Vec::new(), 0, vec![m]);
    for port in 2000..2400 {
        match c.udp(0, s, port) {
            Ok((at, t)) => {
                assert_eq!((at, t.0), (1, m.0));
                seen.push(t);
            }
            Err(e) => assert_eq!(e, DropReason::SubscriberLimit),
        }
        assert_eq!(events(&c.n[0].fx), []);
        for e in events(&c.n[1].fx) {
            match e {
                Event::PortBlockAlloc { sub, v4, port_lo, port_hi, .. } => {
                    assert_eq!((sub, v4), (prefix_of(s), m.0));
                    blocks.push(port_lo..=port_hi);
                }
                Event::Limit { .. } => limits += 1,
                e => panic!("{e:?}"),
            }
        }
    }
    assert_eq!((seen.len(), blocks.len()), (256, 3), "4 blocks of 64 ports, one from before");
    let old = seen.iter().filter(|t| !blocks.iter().any(|b| b.contains(&t.1))).count();
    assert_eq!(old, 64, "every other mapping lies in a block logged by the owner");
    assert!(limits > 0);
    assert_eq!(c.drops(0, DropReason::SubscriberLimit), 0);
}

/// AU-5: with a full audit queue the owner assigns nothing to a steered
/// flow (`refuse_new_bindings`), and serves it once there is room.
#[test]
fn a_full_audit_queue_on_the_owner_refuses_steered_flows() {
    let list = [(0, "2001:db8:5e:1::/96"), (1, "2001:db8:5e:2::/96")];
    let (mut fx, _) = node_with(1, 1, &list, 1, &[]).unwrap();
    assert!(run(&mut fx, &steered(1, &udp6(sub(1, 1), 1, SERVER, 53, b"x"))).is_ok());
    let p = steered(1, &udp6(sub(2, 1), 1, SERVER, 53, b"x"));
    assert_eq!(run(&mut fx, &p), Err(DropReason::AuditUnavailable));
    assert_eq!(fx.nat.state().subscriber_count(), 1);
    assert_eq!(events(&fx).len(), 1);
    assert!(run(&mut fx, &p).is_ok());
    assert!(matches!(events(&fx)[..], [Event::PortBlockAlloc { .. }]));
}

/// SC-7: a mapping made for a steered flow is filtered like any other, and
/// the first node does not take its return traffic. A hairpin between two
/// subscribers works through the wrong node.
#[test]
fn return_traffic_and_hairpin() {
    let mut c = Cluster::new(2, &[0], &[SteeringMode::Forward], &[]);
    let subs = c.subscribers(0, 24);
    c.set_view(&[0, 1], |_| {});
    let on_b: Vec<_> = subs.iter().filter(|x| c.owners[(x.1.0 & 0xf) as usize] == Some(1)).collect();
    let (x, y) = (on_b[0], on_b[1]);
    let (_, m) = c.udp(0, x.0, 3000).unwrap();
    assert!(run(&mut c.n[1].fx, &udp4(SERVER, 53, m.0, m.1, b"r")).is_ok());
    assert!(run(&mut c.n[1].fx, &udp4(SERVER + 1, 53, m.0, m.1, b"r")).is_err(), "unsolicited");
    assert!(run(&mut c.n[0].fx, &udp4(SERVER, 53, m.0, m.1, b"r")).is_err(), "not this node's slice");
    // Each side opens its filter; then both directions work.
    let _ = c.send(0, &udp6(x.0, 3000, y.1.0, y.1.1, b"1"));
    let _ = c.send(0, &udp6(y.0, 1000, m.0, m.1, b"2"));
    for (from, sport, to) in [(x.0, 3000, (y.1, y.0)), (y.0, 1000, (m, x.0))] {
        let p = udp6(from, sport, to.0.0, to.0.1, b"hairpin");
        let (at, via) = c.send(0, &p).unwrap();
        let (_, direct) = c.send(1, &p).unwrap();
        assert_eq!((at, stable(&via[0])), (1, stable(&direct[0])));
        assert_eq!((be128(&via[0], 24), &via[0][48..]), (to.1, &b"hairpin"[..]));
        check_sums(&via[0]);
    }
}

/// Lock order (`subs → directory`): workers with steered, looping and
/// direct traffic, view changes, directory updates and the sweeper at the
/// same time neither deadlock nor panic.
#[test]
fn concurrent_steering_does_not_deadlock() {
    let (fx, dir) = node_with(1, 1, &[(0, "2001:db8:5e:1::/96"), (1, "2001:db8:5e:2::/96")], 1 << 16, &[]).unwrap();
    let Fx { nat, clock, rx, .. } = fx;
    let (nat, stop) = (Arc::new(nat), Arc::new(AtomicBool::new(false)));
    let (tx, done) = std::sync::mpsc::channel();
    for w in 0..4u16 {
        let (nat, tx) = (nat.clone(), tx.clone());
        std::thread::spawn(move || {
            let mut ctx = nat.new_worker(Arc::new(Counters::default()), w);
            let mut buf = vec![0u8; plat_xlat::HEADROOM + 2048];
            for i in 0..20_000u32 {
                let s = sub(1 + (i % 16) as u16, 1);
                let mut p = match i % 5 {
                    0 => tcp6(s, 9, SERVER, 443, ACK),
                    1 => frag6(&udp6(s, 5, SERVER, 53, &[0; 200]), i, 104).swap_remove((i % 2) as usize),
                    _ => udp6(s, 1000 + (i % 8) as u16, SERVER, 53, b"x"),
                };
                if i % 3 != 0 {
                    p = steered(1, &p);
                }
                let h = plat_xlat::HEADROOM;
                buf[h..h + p.len()].copy_from_slice(&p);
                let _ = nat.process(&mut buf, h, p.len(), &mut ctx);
            }
            tx.send(()).unwrap();
        });
    }
    drop(tx);
    let control = {
        let (nat, stop) = (nat.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut i = 0u32;
            while !stop.load(Ordering::Relaxed) {
                i += 1;
                let slice = (i % SLICES as u32) as u16;
                nat.state().set_slice_owners(&[Some((i % 2) as u16); SLICES]);
                dir.insert(prefix_of(sub(1 + (i % 16) as u16, 1)), Home { node: 0, slice });
                dir.rehome_slice(slice, (i % 2) as u16, 1);
                nat.state().fence_slice(slice);
                nat.state().set_slice_state(slice, SliceState::Active);
                clock.advance(Duration::from_secs(1));
                nat.state().sweep();
                let _ = rx.try_iter().count();
            }
        })
    };
    for _ in 0..4 {
        done.recv_timeout(Duration::from_secs(120)).expect("a worker is stuck or panicked");
    }
    stop.store(true, Ordering::Relaxed);
    control.join().unwrap();
    let (kept, scanned) = nat.state().own_slices_active_check();
    assert_eq!(kept, scanned);
}

/// A subscriber served by B, first seen there.
fn on_b() -> (Cluster, u128) {
    let mut c = Cluster::forward(2, &[0, 1]);
    let s = sub(7, 1);
    assert_eq!(c.udp(1, s, 1000).unwrap().0, 1);
    c.pump();
    (c, s)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 200, ..ProptestConfig::default() })]

    /// v6 → A → B → v4 and the answer back: ports and payload are kept, all
    /// checksums are right when computed from scratch.
    #[test]
    fn steered_round_trip_keeps_payload_and_ports(
        sport in 1u16.., dport in 1u16.., tcp: bool,
        payload in prop::collection::vec(any::<u8>(), 0..1200),
    ) {
        let (mut c, s) = on_b();
        let p = if tcp { tcp6(s, sport, SERVER, dport, SYN) } else { udp6(s, sport, SERVER, dport, &payload) };
        let (at, out) = c.send(0, &p).unwrap();
        let o = &out[0];
        prop_assert_eq!((at, out.len()), (1, 1));
        check_sums(o);
        prop_assert_eq!((be32(o, 16), be16(o, 22)), (SERVER, dport));
        let (v4, port) = tuple4(o);
        let back = if tcp {
            tcp4(SERVER, dport, v4, port, SYN | ACK)
        } else {
            prop_assert_eq!(&o[28..], &payload[..]);
            udp4(SERVER, dport, v4, port, &payload)
        };
        let r = run(&mut c.n[1].fx, &back).unwrap();
        check_sums(&r);
        prop_assert_eq!((be128(&r, 8), be128(&r, 24)), (synth(SERVER), s));
        prop_assert_eq!((be16(&r, 40), be16(&r, 42)), (dport, sport));
        if !tcp {
            prop_assert_eq!(&r[48..], &payload[..]);
        }
    }

    /// SI-10: any damage outside the destination address gives the same
    /// verdict at the steering prefix as at the NAT64 prefix. Two equal
    /// nodes, so that neither sees the other's packet.
    #[test]
    fn damaged_packets_fare_the_same_steered_or_direct(
        kind in 0u8..6, cut in 40usize..400,
        hits in prop::collection::vec((0usize..200, any::<u8>()), 0..5),
    ) {
        let ((mut a, s), (mut b, _)) = (on_b(), on_b());
        let mut quoted = udp6(synth(SERVER), 53, 0, 1000, &[1; 40]);
        quoted[24..40].copy_from_slice(&s.to_be_bytes());
        let mut p = match kind {
            0 => udp6(s, 1000, SERVER, 53, &[1; 100]),
            1 => tcp6(s, 1, SERVER, 443, SYN),
            2 => echo6(s, 1, SERVER),
            3 => err6(ROUTER, synth(SERVER), 1, 0, &quoted),
            k => frag6(&udp6(s, 1, SERVER, 53, &[1; 300]), 1, 104).swap_remove(usize::from(k) - 4),
        };
        for (i, v) in hits {
            // Not 43: an active Routing header is answered on the first
            // node and dropped at the steering prefix (tested above).
            if !(24..40).contains(&i) && i != 0 && v != 43 && let Some(x) = p.get_mut(i) {
                *x = v;
            }
        }
        p.truncate(cut);
        let shape = |r: Result<Vec<Vec<u8>>, DropReason>| {
            r.map(|v| v.iter().map(|o| (o.len(), o[0] >> 4, o[if o[0] >> 4 == 4 { 9 } else { 6 }])).collect::<Vec<_>>())
        };
        let direct = shape(run_all(&mut a.n[1].fx, &p));
        let via = shape(run_all(&mut b.n[1].fx, &steered(1, &p)));
        prop_assert_eq!(via, direct);
    }
}
