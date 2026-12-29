//! TCP session state machine (RFC 6146 §3.5.2).
//!
//! Simultaneous open: an unsolicited inbound SYN refused by ADF/APDF on a
//! bound port is held, not as a session but as a slot on its BIB
//! ([`crate::held`]); a subscriber SYN to the same remote before
//! TCP_INCOMING_SYN expires creates the session in the state V4 INIT + V6
//! SYN reaches, ESTABLISHED. A SYN to an unbound port is silently dropped
//! (RFC 6146 §3.5.2.2 security-policy clause).

/// Which side a packet came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    V6,
    V4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    V6Init,
    V4Init,
    Established,
    V6FinRcv,
    V4FinRcv,
    BothFinRcv,
    Trans,
    /// Picked up on an adopted BIB after a takeover (POAM-028): runs on the
    /// transitory timer until the IPv4 side confirms the connection.
    Pickup,
    /// Picked up from an IPv6 FIN (SEC-004): V6 FIN RCV that stays on the
    /// transitory timer until the IPv4 side speaks, so IPv6 packets alone
    /// never move it to TCP_EST.
    PickupFin,
}

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

/// Which idle timer applies after a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timer {
    Established,
    Transitory,
    /// Leave the current deadline unchanged.
    Keep,
}

/// The first segment of a connection: SYN without ACK or FIN (RST is handled
/// before).
fn opens(flags: u8) -> bool {
    flags & (SYN | ACK | FIN) == SYN
}

/// Initial state for a session created by `side` (RFC 6146 §3.5.2.2), or
/// `None` if only a SYN may create state.
pub fn initial(side: Side, flags: u8) -> Option<TcpState> {
    if flags & SYN == 0 || flags & RST != 0 {
        return None;
    }
    Some(match side {
        Side::V6 => TcpState::V6Init,
        Side::V4 => TcpState::V4Init,
    })
}

/// State of a session picked up from a non-SYN, non-RST outbound segment
/// on an adopted BIB (RFC-002 / SEC-8): a FIN maps to
/// [`TcpState::PickupFin`] (V6 FIN RCV, SEC-004), anything else to
/// [`TcpState::Pickup`]. Both start on the transitory timer.
pub fn pickup(flags: u8) -> TcpState {
    if flags & FIN != 0 { TcpState::PickupFin } else { TcpState::Pickup }
}

/// Whether a transition makes a session hint due (POAM-028): the session
/// became ESTABLISHED from V6 INIT, V4 INIT, Pickup or TRANS. TRANS counts
/// for a packet of either side: a reset session is not exported, so a
/// snapshot taken meanwhile has removed its hint at the backup although the
/// connection goes on. A session can pass here at packet rate (reopened, or
/// RST and ACK in a loop), so the caller limits repeats.
pub fn hint_due(from: TcpState, to: TcpState) -> bool {
    use TcpState::*;
    to == Established && matches!(from, V6Init | V4Init | Pickup | Trans)
}

/// Advances the state machine for one packet.
///
/// COMPLIANCE MAPPING:
/// - RFC 6146 §3.5.2.2 - TCP session state machine
/// - RFC 6146 §3.5.2.2 - documented deviation: a SYN in V6 FIN + V4 FIN RCV
///   starts a new connection on the same 5-tuple. The RFC forwards all
///   packets and gives expiry as the only exit, as does RFC 7857 §2, so the
///   new connection would end with TCP_TRANS of the closed one, against RFC
///   5382 REQ-5 (TCP_EST for an established connection)
/// - RFC 5382 §4.3 - address and port-dependent filtering permits an inbound
///   SYN during TIME_WAIT to open a new connection
/// - NIST 800-53: SC-10 - a RST cannot extend an INIT/BOTH-FIN/TRANS
///   session's lifetime. A SYN extends a closed session by TCP_TRANS, also
///   one from the IPv4 side alone: under address and port-dependent
///   filtering its exact remote endpoint (or a sender forging it) can so
///   keep a closed session and its port; under the other filters any port of
///   that address already can. It never reaches TCP_EST without the
///   subscriber's SYN
pub fn step(s: TcpState, side: Side, flags: u8) -> (TcpState, Timer) {
    use TcpState::*;
    if flags & RST != 0 {
        return match s {
            // INIT and BOTH FIN RCV already run on the transitory timer;
            // TRANS keeps its deadline (repeated RSTs never refresh it).
            V6Init | V4Init | BothFinRcv | Trans | Pickup | PickupFin => (s, Timer::Keep),
            _ => (Trans, Timer::Transitory),
        };
    }
    let fin = flags & FIN != 0;
    let syn = flags & SYN != 0;
    match (s, side) {
        (V6Init, Side::V4) if syn => (Established, Timer::Established),
        (V4Init, Side::V6) if syn => (Established, Timer::Established),
        // A retransmitted SYN from the opening side refreshes TCP_TRANS.
        (V6Init, Side::V6) | (V4Init, Side::V4) if syn => (s, Timer::Transitory),
        (V6Init | V4Init, _) => (s, Timer::Keep),
        (Established, Side::V6) if fin => (V6FinRcv, Timer::Established),
        (Established, Side::V4) if fin => (V4FinRcv, Timer::Established),
        (Established, _) => (Established, Timer::Established),
        (V6FinRcv, Side::V4) if fin => (BothFinRcv, Timer::Transitory),
        (V4FinRcv, Side::V6) if fin => (BothFinRcv, Timer::Transitory),
        (V6FinRcv | V4FinRcv, _) => (s, Timer::Established),
        // The old connection is over: the same state and lifetime as a
        // session created by this SYN. A SYN-ACK or a late segment of the
        // old connection does not count.
        (BothFinRcv, Side::V6) if opens(flags) => (V6Init, Timer::Transitory),
        (BothFinRcv, Side::V4) if opens(flags) => (V4Init, Timer::Transitory),
        (BothFinRcv, _) => (BothFinRcv, Timer::Keep),
        // RFC-002 / SEC-8: only the IPv4 peer's answer proves the picked-up
        // connection is live; the IPv6 side alone never extends it.
        (Pickup, Side::V4) if fin => (V4FinRcv, Timer::Established),
        (Pickup, Side::V4) => (Established, Timer::Established),
        (Pickup, Side::V6) if fin => (PickupFin, Timer::Transitory),
        (Pickup, Side::V6) => (Pickup, Timer::Keep),
        // SEC-004: a picked-up V6 FIN RCV becomes the ordinary state (same
        // transition as V6 FIN RCV) only once the IPv4 side speaks; IPv6
        // packets keep the transitory deadline.
        (PickupFin, Side::V4) if fin => (BothFinRcv, Timer::Transitory),
        (PickupFin, Side::V4) => (V6FinRcv, Timer::Established),
        (PickupFin, Side::V6) => (PickupFin, Timer::Keep),
        (Trans, _) => (Established, Timer::Established),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// POAM-028: a hint is due when a session becomes ESTABLISHED, not while
    /// it is or from a FIN state.
    #[test]
    fn hint_is_due_on_becoming_established() {
        use TcpState::*;
        let (e, _) = step(V6Init, Side::V4, SYN | ACK);
        assert!(hint_due(V6Init, e));
        assert!(hint_due(V4Init, step(V4Init, Side::V6, SYN).0));
        assert!(hint_due(Pickup, step(Pickup, Side::V4, ACK).0));
        let (t, _) = step(Established, Side::V4, RST);
        assert_eq!(t, Trans);
        let (back, _) = step(t, Side::V6, ACK);
        assert_eq!(back, Established);
        assert!(hint_due(t, back));
        for s in [V6FinRcv, V4FinRcv, BothFinRcv, Established] {
            assert!(!hint_due(s, Established));
        }
    }

    /// SEC-004: a FIN pickup is not extended by the IPv6 side alone.
    #[test]
    fn fin_pickup_waits_for_v4() {
        use TcpState::*;
        let s = pickup(FIN);
        assert_eq!(s, PickupFin);
        for f in [ACK, FIN | ACK, SYN, 0] {
            assert_eq!(step(s, Side::V6, f), (PickupFin, Timer::Keep));
        }
        assert_eq!(step(s, Side::V6, RST), (PickupFin, Timer::Keep));
        assert_eq!(step(Pickup, Side::V6, FIN), (PickupFin, Timer::Transitory));
        assert_eq!(step(s, Side::V4, ACK), (V6FinRcv, Timer::Established));
        assert_eq!(step(s, Side::V4, FIN | ACK), (BothFinRcv, Timer::Transitory));
        assert!(!hint_due(s, Established));
    }

    #[test]
    fn handshake_and_close() {
        let s = initial(Side::V6, SYN).unwrap();
        assert_eq!(s, TcpState::V6Init);
        let (s, t) = step(s, Side::V4, SYN | 0x10);
        assert_eq!((s, t), (TcpState::Established, Timer::Established));
        let (s, _) = step(s, Side::V6, FIN | 0x10);
        assert_eq!(s, TcpState::V6FinRcv);
        let (s, t) = step(s, Side::V4, FIN | 0x10);
        assert_eq!((s, t), (TcpState::BothFinRcv, Timer::Transitory));
    }

    #[test]
    fn rst_and_syn_retransmit_in_each_state() {
        use TcpState::*;
        assert_eq!(step(V6Init, Side::V4, RST), (V6Init, Timer::Keep));
        assert_eq!(step(V4Init, Side::V6, RST), (V4Init, Timer::Keep));
        assert_eq!(step(BothFinRcv, Side::V4, RST), (BothFinRcv, Timer::Keep));
        assert_eq!(step(Trans, Side::V6, RST), (Trans, Timer::Keep));
        assert_eq!(step(V6FinRcv, Side::V4, RST), (Trans, Timer::Transitory));
        assert_eq!(step(V6Init, Side::V6, SYN), (V6Init, Timer::Transitory));
        assert_eq!(step(V4Init, Side::V4, SYN), (V4Init, Timer::Transitory));
        assert_eq!(step(V6Init, Side::V6, 0x10), (V6Init, Timer::Keep));
    }

    /// A new connection on the 5-tuple of a closed one gets its own lifetime
    /// and session hint; nothing else leaves BOTH FIN RCV.
    #[test]
    fn syn_after_both_fins_starts_a_new_connection() {
        use TcpState::*;
        for (side, init, peer) in [(Side::V6, V6Init, Side::V4), (Side::V4, V4Init, Side::V6)] {
            assert_eq!(step(BothFinRcv, side, SYN), (init, Timer::Transitory));
            assert_eq!(step(init, peer, SYN | ACK), (Established, Timer::Established));
            assert!(hint_due(init, Established));
            for f in [ACK, FIN | ACK, SYN | ACK, SYN | FIN, RST, SYN | RST, 0] {
                assert_eq!(step(BothFinRcv, side, f), (BothFinRcv, Timer::Keep), "flags {f:#x}");
            }
        }
    }

    /// SEC-VM2-005: any packet but a RST ends TRANS and makes a hint due.
    #[test]
    fn every_return_from_trans_makes_a_hint_due() {
        use TcpState::*;
        for side in [Side::V6, Side::V4] {
            for f in [SYN, SYN | ACK, ACK, FIN | ACK, 0] {
                let (n, _) = step(Trans, side, f);
                assert!(hint_due(Trans, n), "{side:?} {f:#x}");
            }
            assert!(!hint_due(Trans, step(Trans, side, RST).0));
        }
    }

    #[test]
    fn pickup_needs_the_v4_side() {
        use TcpState::*;
        assert_eq!(pickup(0x10), Pickup);
        assert_eq!(pickup(FIN | 0x10), PickupFin);
        assert_eq!(step(Pickup, Side::V6, 0x10), (Pickup, Timer::Keep));
        assert_eq!(step(Pickup, Side::V6, FIN | 0x10), (PickupFin, Timer::Transitory));
        assert_eq!(step(Pickup, Side::V4, 0x10), (Established, Timer::Established));
        assert_eq!(step(Pickup, Side::V4, FIN | 0x10), (V4FinRcv, Timer::Established));
        assert_eq!(step(Pickup, Side::V4, RST), (Pickup, Timer::Keep));
    }

    #[test]
    fn rst_goes_transitory_and_non_syn_cannot_create() {
        assert_eq!(step(TcpState::Established, Side::V4, RST).0, TcpState::Trans);
        assert!(initial(Side::V6, 0x10).is_none());
        assert!(initial(Side::V6, SYN | RST).is_none());
    }
}
