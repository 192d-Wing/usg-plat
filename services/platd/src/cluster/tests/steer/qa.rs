//! QA: the use of `SyncStatus` between live members (questions about and
//! confirmations of subscriber homes) with unexpected senders, stale and
//! repeated messages, and a peer that never answers; the bounds on waits and
//! home passes.

use std::sync::atomic::{AtomicBool, Ordering};

use plat_cluster::View;

use super::*;
use crate::cluster::control::{Voter, peer_specs};
use crate::cluster::peer::{Net, NetConfig};
use crate::cluster::replicator::{PeerInfo, ReplSettings, Replicator, settled};

/// Member 0 of three members plus a witness (id 3): a replicator without a
/// control plane and without any connection.
fn unlinked(mode: SteeringMode) -> (Pki, ShortDir, Replicator) {
    unlinked_with(mode, true)
}

fn unlinked_with(mode: SteeringMode, auto_failover: bool) -> (Pki, ShortDir, Replicator) {
    let (pki, dir, l) = (Pki::new(), ShortDir::new("u"), Layout::new(3, true));
    let cfg = steer(member_cfg(&l, 0, l.ports[0], &pki, &dir.0, "", None), mode);
    let sink = collector(256).0;
    let (nat, repl) = crate::run::build_engine(&cfg, 1, &sink, &Clock::new()).unwrap();
    let voter = |id: u16| Voter {
        id,
        name: format!("plat-{id}"),
        identity: format!("dns:{}", ident(id)),
        addr: format!("127.0.0.1:{}", 7000 + id).parse().unwrap(),
        witness: id == 3,
    };
    let voters: Vec<Voter> = (0..4).map(voter).collect();
    let net = NetConfig {
        me: 0,
        name: "plat-0".into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        i_am_witness: false,
        peers: peer_specs(&voters, 0).unwrap(),
        digest_full: [0; 32],
        digest_vote: [0; 32],
        max_frame: 64 << 10,
        queue_bytes: 1 << 20,
        keepalive: Duration::from_millis(100),
        idle_timeout: Duration::from_secs(2),
    };
    let net = Net::new(net, peer_configs(&cfg), sink.clone(), Arc::new(AtomicBool::new(false))).unwrap();
    let n = &cfg.nat64;
    let map = nat.state().slice_map().unwrap().clone();
    let shadow = plat_nat64::Shadow::new(map, n.port_min, n.port_max, n.port_block_size, 0, n.max_sessions);
    let s = ReplSettings {
        me: 0,
        data_members: vec![0, 1, 2],
        max_frame: 64 << 10,
        queue_bytes: 1 << 20,
        clients: cfg.translation.client_prefixes.clone(),
        steering: mode,
        auto_failover,
        peers: (1..3)
            .map(|id| PeerInfo {
                id,
                name: format!("plat-{id}"),
                identity: ident(id),
                ip: "127.0.0.1".parse().unwrap(),
            })
            .collect(),
    };
    let r = Replicator::new(s, Arc::new(nat), repl.unwrap().0, net, Arc::new(shadow), sink).unwrap();
    (pki, dir, r)
}

fn view(epoch: u64, live: &[u16], standby: &[u16]) -> View {
    View { epoch, live: live.to_vec(), standby: standby.to_vec(), leader: live[0] }
}

/// AC-3, SC-24: only a live data member confirms, only for the current
/// view, and only on the connection it was sent on. Everything else leaves
/// the gate shut.
#[test]
fn only_a_live_member_confirms_homes_in_the_current_view() {
    let _serial = crate::test_pki::cluster_test();
    let (_p, _d, mut r) = unlinked(FWD);
    // Before any view a confirmation means nothing.
    r.on_sync_status(1, 0, true);
    assert_eq!(r.homes_state(1).2, None);
    assert!(!r.homes_known(false) && !r.homes_known(true));

    r.set_view(&view(10, &[0, 1], &[2]), &[1; 3]);
    let none = (None, None, None, 0);
    // This node itself, the witness, an id nobody has.
    for from in [0, 3, 4, u16::MAX] {
        r.on_sync_status(from, 10, true);
        r.on_sync_status(from, 10, false);
    }
    assert_eq!([0, 1, 2].map(|m| r.homes_state(m)), [none; 3]);
    // Stale and future epochs.
    for e in [0, 9, 11, u64::MAX] {
        r.on_sync_status(1, e, true);
    }
    assert_eq!(r.homes_state(1), none);
    // A standby member's `true` is its own status: a question, no answer.
    r.on_sync_status(2, 10, true);
    assert_eq!(r.homes_state(2), (Some(10), None, None, 0));
    // So is a live member's `false`.
    r.on_sync_status(1, 10, false);
    assert_eq!(r.homes_state(1), (Some(10), None, None, 0));
    assert!(!r.homes_known(false) && !r.homes_known(true));

    r.on_sync_status(1, 10, true);
    assert_eq!(r.homes_state(1).2, Some(10));
    assert!(r.homes_known(false) && r.homes_known(true), "a standby member is not waited for");
    // The next view needs a new confirmation; the old one, again, is none.
    r.set_view(&view(11, &[0, 1], &[2]), &[1; 3]);
    r.on_sync_status(1, 10, true);
    assert!(r.homes_known(false) && !r.homes_known(true));
    // The third member goes live: it has never confirmed.
    r.set_view(&view(12, &[0, 1, 2], &[]), &[1; 3]);
    r.on_sync_status(1, 12, true);
    assert!(!r.homes_known(false));
    r.on_sync_status(2, 12, true);
    assert!(r.homes_known(true));
    // A lost connection takes the confirmation with it.
    r.link_down(2);
    assert!(!r.homes_known(false));
    assert_eq!(r.stats.homes_unconfirmed.load(Ordering::Relaxed), 0);
    // Other modes never wait.
    let (_p, _d, mut r) = unlinked(SteeringMode::Drop);
    r.set_view(&view(10, &[0, 1, 2], &[]), &[1; 3]);
    assert!(r.homes_known(false) && r.homes_known(true));
}

fn given_up(r: &Replicator) -> u64 {
    r.stats.homes_unconfirmed.load(Ordering::Relaxed)
}

/// `r` serves slice `s` from now on.
fn adopt(r: &Replicator, s: SliceId) {
    let meta = plat_nat64::AdoptMeta { epoch: 1, prev_owner: None, reason: AuditAcquire::Startup };
    r.nat().state().adopt_slice(s, &plat_nat64::AdoptInput { in_sync: true, ..Default::default() }, meta).unwrap();
}

/// SC-5, CP-10: a peer that never answers holds this node back for the
/// limit and no longer; that is counted once, and both gates stay open, in
/// later views too, until this node has served.
#[test]
fn a_silent_peer_holds_back_for_a_bounded_time() {
    let _serial = crate::test_pki::cluster_test();
    let (_p, _d, mut r) = unlinked(FWD);
    let limit = Duration::from_millis(300);
    r.homes_limit = limit;
    let t = Instant::now();
    r.set_view(&view(21, &[0, 1, 2], &[]), &[1; 3]);
    // One of two answers: not enough.
    r.on_sync_status(1, 21, true);
    while !r.homes_known(true) {
        assert_eq!(given_up(&r), 0);
        assert!(t.elapsed() < Duration::from_secs(5));
        r.pump();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(t.elapsed() >= limit, "gave up after {:?}", t.elapsed());
    for e in 22..25 {
        assert!((0..100).all(|_| r.homes_known(true) && r.homes_known(false)));
        r.set_view(&view(e, &[0, 1, 2], &[]), &[1; 3]);
        r.pump();
    }
    assert_eq!(given_up(&r), 1, "once");
    r.on_sync_status(2, 24, true);
    assert_eq!(r.homes_state(2).2, Some(24), "a late confirmation is still taken");
    // Once this node has served, the next wait is a new one.
    adopt(&r, 0);
    r.pump();
    r.set_view(&view(25, &[0, 1, 2], &[]), &[1; 3]);
    assert!(!r.homes_known(true));
    assert_eq!(given_up(&r), 1);
}

/// SEC-005: views that change faster than the limit do not restart the
/// wait, neither for the first slice nor for the failback.
#[test]
fn changing_views_do_not_prolong_the_wait() {
    let _serial = crate::test_pki::cluster_test();
    for fresh in [false, true] {
        let (_p, _d, mut r) = unlinked(FWD);
        r.homes_limit = Duration::from_millis(400);
        let t = Instant::now();
        let mut e = 30;
        loop {
            // Member 1 comes and goes; member 2 never answers.
            e += 1;
            let v = if e % 2 == 0 { view(e, &[0, 1, 2], &[]) } else { view(e, &[0, 2], &[1]) };
            r.set_view(&v, &[1; 3]);
            r.on_sync_status(1, e, true);
            r.pump();
            if r.homes_known(fresh) {
                break;
            }
            assert!(t.elapsed() < Duration::from_secs(4), "still waiting after {} views", e - 30);
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(t.elapsed() >= Duration::from_millis(400) && e > 32, "{:?}, view {e}", t.elapsed());
        assert_eq!(given_up(&r), 1);
    }
}

/// PERF-002, SC-5: homes that keep arriving from the member that has not
/// confirmed prolong the wait, up to the cap; those of a member that has
/// confirmed do not.
#[test]
fn arriving_homes_prolong_the_wait_up_to_the_cap() {
    let _serial = crate::test_pki::timed_cluster_test();
    let (limit, cap) = (Duration::from_millis(300), Duration::from_millis(1_200));
    for (from, least, most) in [(2, cap, Duration::from_secs(5)), (1, limit, Duration::from_millis(1_100))] {
        let (_p, _d, mut r) = unlinked(FWD);
        (r.homes_limit, r.homes_cap) = (limit, cap);
        r.set_view(&view(40, &[0, 1, 2], &[]), &[1; 3]);
        r.on_sync_status(1, 40, true);
        let slice = (0..16).find(|&s| r.owners(s).0 == Some(from)).unwrap();
        let t = Instant::now();
        let mut i = 0;
        while !r.homes_known(true) {
            assert!(t.elapsed() < Duration::from_secs(10));
            r.on_data(from, Msg::SubHome { sub: sub_addr(i) - 1, slice }).unwrap();
            i += 1;
            std::thread::sleep(Duration::from_millis(10));
        }
        let e = t.elapsed();
        assert!(e >= least && e < most, "homes from {from}: {e:?}");
        assert_eq!(given_up(&r), 1);
    }
}

/// A serving node confirms its homes only when every slice it owns is
/// Active: those of a slice still being adopted are not announced yet.
#[test]
fn a_member_answers_only_when_its_slices_are_settled() {
    let _serial = crate::test_pki::cluster_test();
    let (_p, _d, mut r) = unlinked(FWD);
    r.set_view(&view(10, &[0, 1, 2], &[]), &[1; 3]);
    let owners: Vec<_> = (0..16).map(|s| r.owners(s)).collect();
    let mine: Vec<SliceId> = (0..16).filter(|&s| r.owners(s).0 == Some(0)).collect();
    assert!(mine.len() > 1 && mine.len() < 16);
    let nat = r.nat().clone();
    assert!(settled(&nat, &owners, 0), "serves nothing: answers, or two starting nodes wait for each other");
    r.on_sync_status(1, 10, false);
    let (last, first) = mine.split_last().unwrap();
    for &s in first {
        adopt(&r, s);
        assert!(!settled(&nat, &owners, 0), "{s} of {mine:?}");
        r.plan_answer(1, Instant::now());
        assert_eq!(r.homes_pass(1), None);
    }
    adopt(&r, *last);
    assert!(settled(&nat, &owners, 0));
    r.plan_answer(1, Instant::now());
    assert_eq!(r.homes_pass(1).map(|p| p.0), Some(10));
}

/// SEC-002, SC-5: with manual failover any epoch in a question is as good
/// as another; it starts one pass per second at most, and the last question
/// is not forgotten.
#[test]
fn manual_mode_questions_cost_one_pass_per_second() {
    let _serial = crate::test_pki::cluster_test();
    let (_p, _d, mut r) = unlinked_with(FWD, false);
    r.set_view(&view(10, &[0, 1, 2], &[]), &[1; 3]);
    let t0 = Instant::now();
    let mut started = Vec::new();
    for i in 0..300u32 {
        r.on_sync_status(1, 100 + u64::from(i), false);
        r.plan_answer(1, t0 + Duration::from_millis(10) * i);
        let p = r.homes_pass(1).unwrap().0;
        if started.last() != Some(&p) {
            started.push(p);
        }
    }
    assert_eq!(started, [100, 200, 300], "3 s of questions");
    r.plan_answer(1, t0 + Duration::from_secs(3));
    assert_eq!(r.homes_pass(1).unwrap().0, 399);
    // The limit is per peer.
    r.on_sync_status(2, 7, false);
    r.plan_answer(2, t0 + Duration::from_secs(3));
    assert_eq!(r.homes_pass(2).unwrap().0, 7);
}

/// SI-4 (RFC-003): a home announced for a subscriber that is served here as
/// well is counted; others are not. Nothing is merged.
#[test]
fn a_second_home_is_counted() {
    let _serial = crate::test_pki::cluster_test();
    let mut b = Bed::new(&[FWD, FWD], |_| {});
    b.start(0);
    b.start(1);
    b.wait_settled("16 slices");
    let r = b.repl(0);
    let i = (0..64).find(|&i| b.udp(0, i, 40_000).is_some_and(|x| x.0 == 0)).unwrap();
    let m = b.udp(0, i, 40_000);
    let dual = || r.lock().stats.dual_home.load(Ordering::Relaxed);
    assert_eq!(dual(), 0);
    let theirs = (0..16).find(|&s| r.lock().owners(s).0 == Some(1)).unwrap();
    let home = |n: usize, slice| r.lock().on_data(1, Msg::SubHome { sub: sub_addr(n) - 1, slice });
    home(999, theirs).unwrap();
    assert_eq!(dual(), 0, "not served here");
    home(i, theirs).unwrap();
    assert_eq!(dual(), 1);
    // Refused: member 1 does not own the slice.
    let ours = (0..16).find(|&s| r.lock().owners(s).0 == Some(0)).unwrap();
    assert!(home(i, ours).is_err());
    assert_eq!(dual(), 1);
    assert_eq!(b.udp(0, i, 40_000), m, "still served here");
}

/// SC-5: a member that repeats its question, or asks about other views,
/// causes no further passes over the subscriber table, no view change and
/// no lost link; the question it is entitled to is still answered, and what
/// it claims about other views is ignored.
#[test]
fn repeated_and_stale_questions_are_cheap() {
    let _serial = crate::test_pki::cluster_test();
    let mut b = Bed::new(&[FWD, FWD], |_| {});
    b.start(0);
    b.start(1);
    b.wait_settled("16 slices");
    let subs = b.load(0..300);
    b.wait_known(&subs);
    let (r, from) = (b.repl(0), b.node(1).h().shared.net.clone());
    let v = b.node(0).h().shared.view().unwrap();
    let active = b.node(0).active();
    let ask = |epoch, in_sync| from.send(0, &Msg::SyncStatus { epoch, in_sync });
    let answered = || {
        let s = r.lock().homes_state(1);
        s.0.is_none() && s.1 == Some(v.epoch)
    };
    assert!(ask(v.epoch, false));
    wait("the first answer", Duration::from_secs(5), answered);
    std::thread::sleep(Duration::from_millis(300));
    let before = r.lock().homes_state(1);
    let mut sent = 0;
    for i in 0..3_000u64 {
        // Some are refused at the full control queue, as any flood.
        sent += u64::from(ask(v.epoch, false));
        sent += u64::from(ask(v.epoch + 1 + i, false));
        sent += u64::from(ask(v.epoch + 1 + i, true));
        sent += u64::from(ask(v.epoch - 1, true));
        if i % 100 == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert!(sent > 1_000, "{sent}");
    wait("the last question is accepted", Duration::from_secs(5), || ask(v.epoch, false));
    wait("and answered", Duration::from_secs(5), answered);
    let after = r.lock().homes_state(1);
    assert_eq!(after.2, before.2, "no confirmation taken from another view");
    assert_eq!(after.3, before.3, "no new pass over the table for {sent} messages");
    for i in 0..2 {
        assert_eq!(b.node(i).h().shared.view().unwrap(), v, "member {i}");
    }
    assert_eq!(b.node(0).active(), active);
    assert!(b.node(0).h().shared.net.is_up(1));
    b.check_reachable(&subs, 41_000);
}
