//! Background refresher thread (`plat-revocation`).
//!
//! One thread per process, owned by `platd run`, shared with every
//! verifier through the `Arc<RevocationChecker>`. It lets the OCSP and CRL
//! sources do due work (pre-fetch configured CRLs, refresh before
//! `nextUpdate`, back off on failure); the sources decide what is due.
//!
//! Shutdown: an idle thread wakes on `notify`, or within 500 ms, and exits.
//! During a pass `stop` is tested before each due source, so the thread
//! contacts no further source. A fetch already in flight is not cancelled:
//! the join can still take up to that fetch's `timeout_ms` (`ocsp` or
//! `crl`), or as long waiting for a handshake thread that is fetching the
//! same source. `platd` joins this thread before the audit logger stops.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: IA-5(2)(b)(1), IA-5(2)(b)(2) - revocation data kept fresh so handshakes rarely
//!   block on a fetch; SC-5 - serial, one fetch at a time;
//!   shutdown waits for at most one of them
//! - NIST 800-53: AU-12 - the bounded join lets `platd` write its stop record

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use rustls_pki_types::UnixTime;

use super::RevocationChecker;

/// Longest idle sleep between `stop` checks (a pass may take longer).
pub const MAX_WAIT: Duration = Duration::from_millis(500);

/// Spawns the refresher. Set `stop` and call [`RevocationChecker::notify`]
/// to end an idle sleep at once, then join. The join is bounded by the one
/// fetch in flight (its configured `timeout_ms`), not by the sleep.
pub fn spawn_refresher(c: Arc<RevocationChecker>, stop: Arc<AtomicBool>) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new().name("plat-revocation".into()).spawn(move || {
        // Acquire pairs with the caller's Release store of `stop`.
        while !stop.load(Ordering::Acquire) {
            let wait = c.refresh_until(UnixTime::now(), MAX_WAIT, &stop);
            if stop.load(Ordering::Acquire) {
                break;
            }
            c.wait(wait);
        }
    })
}
