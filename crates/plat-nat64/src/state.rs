//! BIB, session and subscriber tables (RFC 6146 §3.1–3.5) and the expiry
//! sweeper.

use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ahash::RandomState;
use crossbeam_utils::CachePadded;
use parking_lot::MutexGuard;
use plat_audit::{AcquireReason, AuditSink, BlockReleaseReason, Event, LimitKind, TryEmit};
use plat_cluster::{MemberId, SliceId, SliceMap, SnapRecord, WireBib, WireBlock, WireHint};
use plat_common::config::{AuditMode, Config, Filtering, OverflowPolicy, SteeringMode};
use plat_common::{Clock, Counter, Counters, DropReason, Ipv4Cidr, Ipv6Cidr};
use plat_packet::proto;
use plat_xlat::Prefix6052;

use crate::held::{HeldBox, HeldCtx, HeldSlot, HeldSlots, HeldSynExpiry, SLOTS, SynMeta, expiry_of};
use crate::mirror::{INSTALL_BACKOFF_MS, Mirror, MirrorEntry, MirrorFail, MirrorKeys, NO_SLOT};
use crate::pool::{AllocFail, BlockRef, Pool, SliceState};
use crate::repl::{AdoptInput, Directory, Home, ReplProducer, ReplRecord};
use crate::shard::{Map, Sharded, lower_due};
use crate::tcp::{self, Side, TcpState, Timer};

#[path = "adopt.rs"]
mod adopt;
pub use adopt::{ADOPT_BATCH, ADOPT_STEP_BUDGET, ADOPT_STEP_MAX_ITEMS, AdoptSource, Adoption, HINT_IMPORT_COST, Step};
use adopt::{Budget, Emit, Walk};
#[path = "release.rs"]
mod release;
pub use release::{RELEASE_STEP_BUDGET, Release, ReleaseStep};

/// An empty port block is kept this long before returning to the pool, so
/// short-lived flows do not churn allocate/release records.
pub const BLOCK_LINGER_MS: u64 = 60_000;
/// An empty BIB is kept for at least this long (avoids racing a session insert).
pub const BIB_GRACE_MS: u64 = 2_000;
/// The sweeper looks again this soon at a block or BIB it would expire but
/// keeps because its slice is still being adopted.
const ADOPTING_RECHECK_MS: u64 = 1_000;

/// IPv6 transport address. `proto` uses IPv4 numbering (6, 17, 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key6 {
    pub proto: u8,
    pub addr: u128,
    pub port: u16,
}

/// `bib4` hold-time probe (feature `hold-probe`, measurement builds only;
/// expands to nothing otherwise). Declared right after the guard, so it is
/// dropped just before it.
#[cfg(feature = "hold-probe")]
macro_rules! hold_probe {
    () => {
        let _hold_probe = crate::probe::Probe::start(crate::probe::Holder::Worker);
    };
}
#[cfg(not(feature = "hold-probe"))]
macro_rules! hold_probe {
    () => {};
}

/// IPv4 transport address in the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key4 {
    pub proto: u8,
    pub addr: u32,
    pub port: u16,
}

/// The IPv4 side of a BIB as `bib6` stores it. The pool index rides along
/// so the HA outbound ownership check is one `AtomicU8` load, without a
/// second pool lookup (PERF-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapped {
    pub k4: Key4,
    /// Pool index of `k4.addr`.
    pub idx: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct Session {
    pub expires_ms: u64,
    pub tcp: Option<TcpState>,
    /// UDP session-hint state ([`U_PEND`], [`U_V6`], [`U_V4`],
    /// [`U_RESTORED`], [`U_LIVE`]); always 0 unless
    /// `cluster.ha.session_hints = "tcp_udp"` (and for ICMP). TCP: 0, or
    /// [`T_DUE`] while a repeated session hint waits.
    pub uf: u8,
    /// Coarse time (wrapping, units of 1.024 s, [`udp_mark_s`]) of the
    /// session's creation while [`U_PEND`], then of its last hint (or
    /// restore). TCP: the time of the last hint, 0 for none yet.
    pub mark_s: u16,
    /// Session mirror slot ([`NO_SLOT`]: not mirrored; always so without a
    /// mirror).
    pub slot: u32,
}

impl Session {
    pub(crate) fn new(expires_ms: u64, tcp: Option<TcpState>) -> Self {
        Self { expires_ms, tcp, uf: 0, mark_s: 0, slot: NO_SLOT }
    }

    /// A session with UDP hint state `uf` marked at `mark_s`.
    pub(crate) fn with_hint(expires_ms: u64, tcp: Option<TcpState>, uf: u8, mark_s: u16) -> Self {
        Self { expires_ms, tcp, uf, mark_s, slot: NO_SLOT }
    }
}

// A session exists per flow (up to `nat64.max_sessions`): the mirror slot
// and the UDP hint state fit in the padding after the one-byte
// `Option<TcpState>` (plan §4.4, UDP hints §1.4).
const _: () = assert!(size_of::<Option<TcpState>>() == 1);
const _: () = assert!(size_of::<Session>() == 16);

/// [`Session::uf`]: the UDP hint is not sent yet.
pub(crate) const U_PEND: u8 = 1;
/// [`Session::uf`] while [`U_PEND`]: a packet from the IPv6 side was seen.
pub(crate) const U_V6: u8 = 2;
/// [`Session::uf`] while [`U_PEND`]: a packet from the IPv4 side was seen.
pub(crate) const U_V4: u8 = 4;
/// [`Session::uf`]: restored on adoption from a hint, the IPv4 side has not
/// spoken yet (refreshed by either side, but neither exported nor mirrored).
pub(crate) const U_RESTORED: u8 = 8;
/// [`Session::uf`]: hinted; re-hinted once per `timeouts.udp_secs`.
pub(crate) const U_LIVE: u8 = 16;
/// [`Session::uf`] of a TCP session: it became ESTABLISHED again within
/// [`TCP_REHINT_S`] of its last hint; hinted by its first packet after that.
const T_DUE: u8 = 32;

/// Least time between two hints of one TCP session, in [`udp_mark_s`] units
/// (about 61 s). Far below TCP_TRANS, so a waiting hint is short-lived, and one
/// session cannot fill the shared ring.
const TCP_REHINT_S: u16 = 60;

/// Coarse wrapping time of an engine time in units of 1.024 s (a shift,
/// not a division, on the per-packet path), as kept in
/// [`Session::mark_s`]. A wrap (about 67 000 s) only delays a hint.
#[inline(always)]
pub(crate) fn udp_mark_s(now_ms: u64) -> u16 {
    (now_ms >> 10) as u16
}

/// Seconds as [`udp_mark_s`] units, rounded up (`up`) or down, capped to
/// the `u16` range.
fn udp_units(secs: u32, up: bool) -> u16 {
    let ms = u64::from(secs) * 1000;
    let u = if up { ms.div_ceil(1024) } else { ms / 1024 };
    u.min(u64::from(u16::MAX)) as u16
}

#[derive(Debug)]
pub struct Bib {
    pub k6: Key6,
    pub sub: u128,
    pub created_wall_us: u64,
    /// Adopted on takeover: kept without sessions until then, and (TCP) a
    /// non-SYN outbound segment may create a session before then. 0 for
    /// every BIB created locally. The low bit is [`ADOPT_LOOSE`].
    pub adopt_until_ms: u64,
    empty_since: Option<u64>,
    sub_sessions: Arc<AtomicU32>,
    /// Keyed by remote IPv4 (address, port); port 0 for ICMP.
    pub sessions: Map<(u32, u16), Session>,
    /// Number of sessions per remote IPv4 address, so address-dependent
    /// filtering is one hash lookup instead of a scan of `sessions`.
    /// Present only under address-dependent filtering (PERF-102).
    remotes: Option<Box<Map<u32, u32>>>,
    /// Held inbound SYNs (RFC 6146 §3.5.2.2 V4 INIT, see [`crate::held`]).
    /// Not sessions: never forwarded, never matched by filtering, never
    /// keep the BIB alive.
    held: HeldSlots,
}

/// Low bit of [`Bib::adopt_until_ms`] (a 1 ms shift of the window): the
/// BIB was adopted with an incomplete hint set (a remote evicted, or a
/// hint older than TCP_EST dropped), so pickup stays allowed on it under
/// strict mode (SEC-002). Kept in the existing field: no BIB growth.
pub(crate) const ADOPT_LOOSE: u64 = 1;

// PERF-002: a BIB exists per binding (up to `nat64.max_bibs`); any growth
// must be deliberate and reflected in `plat_common::memory`. The held-SYN
// field is one thin pointer.
const _: () = assert!(size_of::<Bib>() == 176);

impl Bib {
    fn insert_session(&mut self, remote: (u32, u16), s: Session) {
        self.sessions.insert(remote, s);
        if let Some(r) = self.remotes.as_mut() {
            *r.entry(remote.0).or_insert(0) += 1;
        }
        self.empty_since = None;
    }

    /// Has this BIB a session with any port of `addr`? (ADF index; an
    /// expired session counts until the sweeper removes it.)
    fn has_remote(&self, addr: u32) -> bool {
        self.remotes.as_ref().is_some_and(|r| r.contains_key(&addr))
    }
}

/// Decrements the ADF index entry for `addr`.
fn forget_remote(remotes: &mut Option<Box<Map<u32, u32>>>, addr: u32) {
    if let Some(r) = remotes.as_mut()
        && let Some(n) = r.get_mut(&addr)
    {
        *n -= 1;
        if *n == 0 {
            r.remove(&addr);
        }
    }
}

#[derive(Debug)]
struct Block {
    r: BlockRef,
    wall_us: u64,
    /// One bitmap per protocol (TCP, UDP, ICMP).
    used: [Box<[u64]>; 3],
    in_use: u32,
    empty_since: Option<u64>,
    /// The release record was abandoned on a disconnected audit sink and
    /// already counted as lost; later retries do not count it again
    /// (NIST-401).
    loss_counted: bool,
}

#[inline]
fn proto_idx(p: u8) -> usize {
    match p {
        proto::TCP => 0,
        proto::UDP => 1,
        _ => 2,
    }
}

impl Block {
    fn new(r: BlockRef, size: u16, wall_us: u64, now: u64) -> Self {
        let words = usize::from(size).div_ceil(64);
        let mk = || vec![0u64; words].into_boxed_slice();
        Self { r, wall_us, used: [mk(), mk(), mk()], in_use: 0, empty_since: Some(now), loss_counted: false }
    }

    /// Marks port offset `off` used (an adopted BIB). False if out of range
    /// or already used.
    fn mark(&mut self, pi: usize, off: u16) -> bool {
        let (w, b) = (usize::from(off) / 64, usize::from(off) % 64);
        match self.used.get_mut(pi).and_then(|m| m.get_mut(w)) {
            Some(word) if *word & (1 << b) == 0 => {
                *word |= 1 << b;
                self.in_use += 1;
                self.empty_since = None;
                true
            }
            _ => false,
        }
    }

    /// Allocates a random free port offset (RFC 6056 style randomisation
    /// within the block): a random word, then a random free bit in it.
    fn alloc(&mut self, pi: usize, rng: &mut u64, size: u16) -> Option<u16> {
        let map = &mut self.used[pi];
        let words = map.len();
        *rng ^= *rng << 13;
        *rng ^= *rng >> 7;
        *rng ^= *rng << 17;
        let start = (*rng % words as u64) as usize;
        for i in 0..words {
            let w = (start + i) % words;
            let valid =
                if (w + 1) * 64 <= usize::from(size) { u64::MAX } else { (1u64 << (usize::from(size) % 64)) - 1 };
            let free = !map[w] & valid;
            if free != 0 {
                // Select the r-th free bit (r uniform over the free bits).
                let mut f = free;
                for _ in 0..((*rng >> 32) as u32 % free.count_ones()) {
                    f &= f - 1;
                }
                let bit = f.trailing_zeros() as usize;
                map[w] |= 1 << bit;
                self.in_use += 1;
                self.empty_since = None;
                return Some((w * 64 + bit) as u16);
            }
        }
        None
    }

    fn free(&mut self, pi: usize, off: u16, now: u64) {
        let (w, b) = (usize::from(off) / 64, usize::from(off) % 64);
        if let Some(word) = self.used[pi].get_mut(w)
            && *word & (1 << b) != 0
        {
            *word &= !(1 << b);
            self.in_use -= 1;
            if self.in_use == 0 {
                self.empty_since = Some(now);
            }
        }
    }
}

#[derive(Debug)]
struct Subscriber {
    blocks: Vec<Block>,
    sessions: Arc<AtomicU32>,
    rng: u64,
}

#[derive(Debug, Clone, Copy)]
struct TimeoutsMs {
    udp: u64,
    tcp_est: u64,
    tcp_trans: u64,
    icmp: u64,
}

/// Results of one sweeper pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SweepStats {
    pub sessions_expired: u64,
    pub bibs_removed: u64,
    pub blocks_released: u64,
    /// Empty blocks kept for another pass because their release record
    /// could not be queued (not counted as lost audit records).
    pub releases_deferred: u64,
    /// Shards skipped without locking because nothing in them was due.
    pub shards_skipped: u64,
    /// Shards walked (due hint passed).
    pub shards_visited: u64,
    /// Shard lock holds of the pass.
    pub holds: u64,
    /// Mirrored sessions retired (removed from the session mirror) by the
    /// pass.
    pub mirror_retired: u64,
    /// Holds longer than 20 µs (preemption, or one BIB with very many
    /// sessions).
    pub long_holds: u64,
    /// Longest single shard lock hold of the pass, in nanoseconds.
    pub max_hold_ns: u64,
    /// The pass reached the end of its cycle (`false`: the budget ran out
    /// and the next pass resumes).
    pub complete: bool,
}

impl SweepStats {
    fn note_hold(&mut self, t: Instant) {
        let ns = t.elapsed().as_nanos() as u64;
        self.holds += 1;
        if ns > 20_000 {
            self.long_holds += 1;
        }
        self.max_hold_ns = self.max_hold_ns.max(ns);
    }
}

/// `bib4` has this many times `nat64.table_shards` shards (at most
/// [`BIB4_MAX_SHARDS`]): the sweeper walks a shard in place, in one hold,
/// when it is small enough: at 4 M BIBs and the default 1024 that is about
/// 250 BIBs per shard (POAM-012). Workers lock one shard per packet either
/// way.
pub const BIB4_SHARD_FACTOR: u32 = 16;
/// Upper bound of the `bib4` shard count (8 MiB of padded shard headers).
pub const BIB4_MAX_SHARDS: u32 = 1 << 16;
/// Target length of a sweeper lock hold (POAM-012). It is a soft bound:
/// the clock is read only once at least [`HOLD_CHECK_UNITS`] (32) more work
/// units have been done, and an entry is never split, so a hold ends at
/// the first entry boundary after the check that sees the time passed. It
/// can therefore run past this by up to the 32 units since the previous
/// check plus one whole entry; a BIB with many sessions (at most
/// `nat64.max_sessions_per_subscriber`) or preemption makes it longer
/// (`SweepStats::long_holds`, `max_hold_ns`).
pub const SWEEP_HOLD: Duration = Duration::from_micros(15);
/// Default work-unit cap per sweeper lock hold ([`SWEEP_ENTRY_COST`] per
/// BIB or subscriber plus one per session or block), on top of
/// [`SWEEP_HOLD`]; tests lower it with [`State::set_sweep_chunk`].
pub const SWEEP_CHUNK: usize = 1 << 16;
/// Work units of one BIB or subscriber visit relative to one session or
/// block.
pub const SWEEP_ENTRY_COST: usize = 4;
/// Extra work units of retiring one mirrored session (plan §5). With the
/// XDP writer's deferred deletes (WU5) a retire under the hold is a key-echo
/// read of the `SLOT` record, one `DEAD` store and a push onto its slot
/// partition's queue; the two `BPF_MAP_DELETE_ELEM` run later on the
/// publisher thread. Measured (plat-xdp `tests/hold_gate.rs` `sweep_cost`,
/// 6.8 VM, 20 000 expired one-session BIBs): 215 ns per session without the
/// mirror, i.e. about 43 ns per work unit (`SWEEP_ENTRY_COST` + 1), and
/// 360-400 ns more per retired session, i.e. 8-9 units: 10 with margin.
/// Below `HOLD_CHECK_UNITS`, so the clock is read about every third retire
/// ([`Hold::charge`]). It was 64 while the deletes ran under the hold
/// (PERF-003, 0.62 µs mean).
pub const SWEEP_RETIRE_COST: usize = 10;
/// Keys copied per hold, per work unit of the chunk, when a shard continues
/// from a key snapshot.
pub const SWEEP_KEYS_PER_UNIT: usize = 8;

/// Resume state of the sweeper (sweeper thread only, so its mutex is
/// uncontended). The scratch vectors are reused across passes.
#[derive(Debug, Default)]
struct SweepCursor {
    /// Next shard of the cycle: `bib4` shards `0..n`, then `subs` shards.
    unit: usize,
    keys4: Vec<Key4>,
    subs: Vec<u128>,
    gone: Vec<u128>,
    dead: Vec<(Key4, Key6)>,
    /// Held-SYN arrays emptied under a `bib4` guard, freed after it.
    spill: Vec<HeldBox>,
    /// Per-shard table position the next walk starts at (`bib4` shards,
    /// then `subs` shards; sized on first use): where an interrupted walk
    /// stopped, so churn cannot starve a shard's tail (PERF-2).
    start: Vec<usize>,
}

/// Cluster (sliced pool) settings of the engine.
#[derive(Debug, Clone)]
pub struct ClusterSetup {
    pub slices: SliceMap,
    /// This node's member id (`node.id`).
    pub self_id: MemberId,
    pub steering: SteeringMode,
    /// `(member id, steering prefix)` of the members that have one
    /// (`ClusterConfig::steer_prefixes`). This node accepts steered packets
    /// at its own prefix in every steering mode.
    pub steer_prefixes: Vec<(MemberId, Ipv6Cidr)>,
    /// Shared with the replicator, which applies peers' `SubHome`/`SubGone`.
    pub directory: Arc<Directory>,
    /// `cluster.ha.tcp_adopt_secs` (0 disables the TCP pickup window).
    pub tcp_adopt_secs: u32,
    /// `cluster.ha.session_hints != "off"`: ESTABLISHED TCP sessions are
    /// replicated as hints and restored on adoption.
    pub session_hints: bool,
    /// `cluster.ha.session_hints = "tcp_udp"`: `Some(udp_hint_after_secs)`;
    /// aged bidirectional UDP sessions are replicated as hints and
    /// restored on adoption (under ADF/APDF). `None`: no UDP hints.
    pub udp_hints: Option<u32>,
    /// `cluster.ha.takeover_quarantine_secs`.
    pub quarantine_secs: u32,
    /// `cluster.ha.reserve_ahead_blocks`.
    pub reserve_ahead: u16,
}

impl ClusterSetup {
    /// Settings from a validated config with `cluster.partition = "slices"`.
    pub fn from_config(cfg: &Config) -> Result<Self, String> {
        if let Some(h) = cfg.cluster.ha_active() {
            let workers = match cfg.dataplane.workers {
                0 => std::thread::available_parallelism().map_or(1, usize::from),
                n => n,
            };
            check_ring_memory(workers, h.repl_ring_entries)?;
        }
        let slices = SliceMap::new(&cfg.nat64.pool, cfg.cluster.slice_prefix_len).map_err(|e| e.to_string())?;
        let ha = cfg.cluster.ha_active();
        Ok(Self {
            slices,
            self_id: cfg.node.id,
            steering: cfg.cluster.steering_mode(),
            steer_prefixes: cfg.cluster.steer_prefixes().collect(),
            directory: Arc::new(Directory::new(cfg.nat64.table_shards, cfg.nat64.max_subscribers)),
            tcp_adopt_secs: ha.map_or(0, |h| h.tcp_adopt_secs),
            session_hints: ha.is_some_and(|h| h.hints_on()),
            udp_hints: ha.filter(|h| h.udp_hints_on()).map(|h| h.udp_hint_after_secs),
            quarantine_secs: ha.map_or(600, |h| h.takeover_quarantine_secs),
            reserve_ahead: ha.map_or(8, |h| h.reserve_ahead_blocks),
        })
    }
}

/// Upper bound on the replication rings' total memory.
pub const MAX_REPL_RING_BYTES: u64 = 512 << 20;

/// Replication ring memory is `(workers + 1) × entries × 64 B` (one ring
/// per worker plus the sweeper's), preallocated at start.
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: SC-5 - the preallocated ring memory is capped
///   (PERF-004), so a large `repl_ring_entries` on a many-core host cannot
///   exhaust memory at start
pub fn check_ring_memory(workers: usize, entries: u32) -> Result<u64, String> {
    let bytes = (workers as u64 + 1)
        .saturating_mul(u64::from(entries).next_power_of_two())
        .saturating_mul(crate::repl::REPL_SLOT_BYTES);
    if bytes > MAX_REPL_RING_BYTES {
        return Err(format!(
            "cluster.ha.repl_ring_entries: ({workers} workers + 1) x {entries} entries x 64 B = {bytes} B \
             exceeds the {MAX_REPL_RING_BYTES} B ring memory cap"
        ));
    }
    Ok(bytes)
}

#[derive(Debug)]
struct ClusterCtx {
    self_id: MemberId,
    slices: SliceMap,
    steering: SteeringMode,
    /// Per slice: its owner in the current view ([`NO_OWNER`]: unknown).
    /// Written by the control plane ([`State::set_slice_owners`]), read
    /// relaxed by workers on the steering miss path only: a reader that sees
    /// half of an update acts as a node that has not adopted the view yet,
    /// which the one-hop rule already covers.
    owners: Box<[AtomicU16]>,
    /// Engine time of the last [`State::set_slice_owners`].
    owners_at_ms: AtomicU64,
    /// Stale-home reports ([`State::steer_loop`]): engine time of the
    /// current clock tick (upper bits) and reports in it (low 8 bits).
    heals: AtomicU64,
    directory: Arc<Directory>,
    tcp_adopt_ms: u64,
    /// See [`ClusterSetup::session_hints`].
    pub(super) session_hints: bool,
    /// See [`ClusterSetup::udp_hints`].
    pub(super) udp_hints: bool,
    /// Per slice: after an in-sync, hinted adoption no TCP session is
    /// picked up without a SYN (RFC 6146 §3.5.2.2). Written by the control
    /// plane (Activate, adoption and release begin), read relaxed by
    /// workers only on the cold pickup path.
    strict_tcp: Box<[std::sync::atomic::AtomicBool]>,
    /// Destination policy for restored sessions (the outbound path's).
    restore_dst: RestoreDst,
    quarantine_ms: u64,
    /// Cursor of an [`State::adopt_slice`] refused part way
    /// (`AuditUnavailable`), per slice: the retry resumes it, so each
    /// record is queued exactly once (NIST-004). Only the run-to-completion
    /// wrapper uses it (platd keeps its own cursor); at most one entry per
    /// slice (SC-5).
    adopt_stash: parking_lot::Mutex<Map<SliceId, Adoption>>,
    /// Per slice: a [`Release`] cursor is in progress (POAM-048). Written
    /// and read by the control plane only, never by a worker.
    releasing: Box<[std::sync::atomic::AtomicBool]>,
}

/// [`ClusterCtx::owners`]: no known owner.
const NO_OWNER: u16 = u16::MAX;
/// A stale home is reported only when the view is at least this old.
pub const STEER_HEAL_MS: u64 = 10_000;
/// Stale homes reported per clock tick (10 ms) on the node: 100 000 lost
/// `SubGone` records heal in about a minute, and a tick's reports stay far
/// below the smallest replication ring (1024 entries).
const HEALS_PER_TICK: u64 = 16;

impl ClusterCtx {
    #[inline]
    fn forwards(&self) -> bool {
        self.steering == SteeringMode::Forward
    }

    fn owner_of(&self, s: SliceId) -> Option<MemberId> {
        self.owners.get(usize::from(s)).map(|o| o.load(Ordering::Relaxed)).filter(|&o| o != NO_OWNER)
    }

    /// Takes one of the [`HEALS_PER_TICK`] reports of the clock tick `now`.
    /// Also false when another worker took one at the same moment: the
    /// subscriber's next packet asks again.
    fn heal_token(&self, now: u64) -> bool {
        let v = self.heals.load(Ordering::Relaxed);
        let new = match (v >> 8, v & 0xff) {
            (t, _) if t < now => (now << 8) | 1,
            (_, n) if n < HEALS_PER_TICK => v + 1,
            _ => return false,
        };
        self.heals.compare_exchange(v, new, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    }
}

/// Where a subscriber without state on this node belongs (mode `forward`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SteerHome {
    /// No home known, or a stale one: the home slice is served here and the
    /// subscriber is not in it.
    Here,
    /// The home slice is changing hands: this node owns it and does not
    /// serve it yet, or its owner is unknown.
    Moving,
    /// Another member owns the home slice.
    Member(MemberId),
}

/// Side effects of a session update on the worker path
/// ([`State::outbound_with`], [`State::inbound_with`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct SessionOpts<'a> {
    /// Mirror the session (the engine found the flow eligible).
    pub mirror: bool,
    /// This worker's replication ring (HA): session hints.
    pub repl: Option<&'a ReplProducer>,
}

/// IPv4 destinations a subscriber may not reach: never-translatable space
/// always, and non-global space outside the cluster pool when
/// `deny_non_global`. The one predicate behind the engine's outbound check
/// (`Nat64::dst_forbidden`) and the restore check
/// ([`State::restore_dest_ok`]), so the two cannot drift (SEC-003).
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: SC-7, SC-7(5) - outbound destination policy
/// - RFC 6052 §3.1 - the WKP must not reach non-global IPv4 space
#[inline]
pub(crate) fn dst_forbidden_v4(a: u32, deny_non_global: bool, cluster_pool: &[Ipv4Cidr]) -> bool {
    use plat_xlat::rfc6052::is_never_translatable_v4;
    is_never_translatable_v4(a) || (deny_non_global && non_global_foreign_v4(a, cluster_pool))
}

/// Non-global IPv4 address (RFC 6890) outside the cluster pool. The pool
/// test only runs for non-global addresses, so global traffic pays one
/// table check.
#[inline]
pub(crate) fn non_global_foreign_v4(a: u32, cluster_pool: &[Ipv4Cidr]) -> bool {
    plat_xlat::rfc6052::is_non_global_v4(a) && !cluster_pool.iter().any(|c| c.contains(a))
}

/// The engine's outbound destination policy ([`dst_forbidden_v4`]) with
/// its inputs, applied to the remote of a restored session.
#[derive(Debug)]
struct RestoreDst {
    /// Non-global IPv4 outside the cluster pool is refused.
    deny_non_global: bool,
    cluster_pool: Vec<Ipv4Cidr>,
    /// Pool remotes are restored only with `translation.cross_node_hairpin`
    /// (see [`State::restore_dest_ok`]).
    cross_node_hairpin: bool,
}

#[derive(Debug)]
pub struct State {
    pub bib6: Sharded<Key6, Mapped>,
    pub bib4: Sharded<Key4, Bib>,
    subs: Sharded<u128, Subscriber>,
    pub pool: Pool,
    sessions: CachePadded<AtomicU64>,
    /// Subscriber-table entries. Padded (PERF-101): it is written when a
    /// subscriber is created or removed and must not share a line with the
    /// read-mostly fields every packet uses (`bib6`, `sub_mask`, ...).
    sub_count: CachePadded<AtomicU64>,
    max_subs: u64,
    /// Subscribers per aggregate prefix (POAM-013). A leaf lock: taken
    /// only while a `subs` shard is held, never with `bib4`, and never
    /// holds another lock. Entries exist only for aggregates with at least
    /// one subscriber, so it is bounded by `max_subscribers`; keyed with a
    /// random `ahash` (`Sharded`).
    aggs: Sharded<u128, u32>,
    agg_mask: u128,
    agg_len: u8,
    max_per_agg: u32,
    max_sessions: u64,
    max_sessions_per_sub: u32,
    max_blocks: u16,
    sub_mask: u128,
    sub_len: u8,
    paired: bool,
    filtering: Filtering,
    to: TimeoutsMs,
    audit: AuditSink,
    audit_mode: AuditMode,
    refuse_on_overflow: bool,
    limit_last: [AtomicU64; LIMIT_SLOTS],
    clock: Clock,
    /// Per-subscriber RNG seed source; padded for the same reason as
    /// `sub_count` (PERF-101).
    seed: CachePadded<AtomicU64>,
    /// One randomly keyed hasher shared by every per-BIB map (cloning is a
    /// copy; `RandomState::new()` per BIB would be wasted work).
    hasher: RandomState,
    /// Cumulative `SweepStats::releases_deferred` (SEC-302), exported to
    /// `/metrics`. Written by the sweeper only.
    releases_deferred: AtomicU64,
    /// `nat64.block_cooldown_secs` in ms.
    cooldown_ms: u64,
    /// Sweeper resume cursor and scratch (POAM-012).
    sweep_cur: parking_lot::Mutex<SweepCursor>,
    sweep_chunk: AtomicUsize,
    /// Cumulative passes that stopped on their budget (SI-4).
    sweep_resumed: AtomicU64,
    /// Sliced-pool (HA) settings; `None` in legacy mode.
    cluster: Option<Box<ClusterCtx>>,
    /// Held-SYN settings, gauge and expiry ring; `None` while holding is
    /// off (POAM-008 closed).
    held: Option<Box<HeldCtx>>,
    /// Session mirror (fast-path index); `None` without one.
    mirror: Option<Box<MirrorCtx>>,
    /// [`Session::uf`] of a new UDP session: [`U_PEND`] with
    /// `session_hints = "tcp_udp"`, else 0 (no per-packet hint work).
    udp_hint_init: u8,
    /// `cluster.ha.udp_hint_after_secs` in [`udp_mark_s`] units, rounded
    /// up plus one (both marks truncate): never earlier than configured.
    udp_after_s: u16,
    /// Re-hint interval: `timeouts.udp_secs` in [`udp_mark_s`] units
    /// (rounded down: never later), capped to the `mark_s` range.
    udp_rehint_s: u16,
}

/// The attached session mirror and what the engine needs to build its keys.
#[derive(Debug)]
struct MirrorCtx {
    m: Arc<dyn Mirror>,
    prefix: Prefix6052,
    /// Remotes never mirrored (the cluster pool: hairpins and the pool
    /// source guard stay on the slow path). Scanned only just before an
    /// install (PERF-007), not per packet.
    exclude: Box<[Ipv4Cidr]>,
    /// No install before this engine time (after any [`MirrorFail`]), per
    /// back-off lane (`bib4` shard modulo [`MIRROR_BACKOFF_LANES`], the
    /// XDP slot partitions): a full partition backs off its own shards,
    /// not every install (NEW-2). Written only on a failure. PERF-008:
    /// deliberately not padded (eight lanes share a line): written only
    /// after a failed install and read only on the cold install path, so
    /// sharing costs nothing measurable, unlike the padded `stats`.
    backoff_until: Box<[AtomicU64]>,
    /// Install counters per lane (`bib4` shard modulo [`MIRROR_STAT_LANES`],
    /// each lane on its own cache line, NEW-1), written only on the cold
    /// install path and summed on read.
    stats: Box<[CachePadded<MirrorLaneStats>]>,
}

/// Install back-off lanes: the same partitioning as the XDP slot
/// allocator (`plat_xdp::slots::PARTITIONS`, `shard % 1024`).
pub const MIRROR_BACKOFF_LANES: usize = 1024;
/// Install counter lanes (cache-line padded).
pub const MIRROR_STAT_LANES: usize = 64;

#[derive(Debug, Default)]
struct MirrorLaneStats {
    installed: AtomicU64,
    failed: AtomicU64,
    retries: AtomicU64,
    backed_off: AtomicU64,
}

/// Session-mirror install counters ([`State::mirror_install_stats`]), summed
/// over the lanes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MirrorInstallStats {
    /// Install calls that returned a slot.
    pub installed: u64,
    /// Install calls that failed (any [`MirrorFail`]); each starts a
    /// back-off of [`INSTALL_BACKOFF_MS`] on its lane.
    pub failed: u64,
    /// Installs retried on a slow-path hit of an existing session that is
    /// not mirrored (after a failure, a back-off or a slice activation).
    pub retries: u64,
    /// Install attempts skipped inside a back-off.
    pub backed_off: u64,
}

/// One bounded sweeper lock hold (POAM-012): full after `chunk` work
/// units or [`SWEEP_HOLD`] of time, whichever comes first (the clock is read
/// about every 32 work units). At least one entry is always processed.
struct Hold {
    t: Instant,
    work: usize,
    entries: usize,
    chunk: usize,
    check_at: usize,
    over: bool,
}

/// Work units between two clock reads of a [`Hold`].
const HOLD_CHECK_UNITS: usize = 32;

impl Hold {
    fn start(chunk: usize) -> Self {
        Self { t: Instant::now(), work: 0, entries: 0, chunk, check_at: HOLD_CHECK_UNITS, over: false }
    }

    /// Work without a new entry (mirror retires of the last entry); runs
    /// the same clock check as [`Hold::add`] (PERF-003).
    #[inline]
    fn charge(&mut self, work: usize) {
        self.work += work;
        if self.work >= self.check_at {
            self.check_at = self.work + HOLD_CHECK_UNITS;
            self.over = self.t.elapsed() >= SWEEP_HOLD;
        }
    }

    #[inline]
    fn add(&mut self, work: usize) {
        self.work += work;
        self.entries += 1;
        if self.work >= self.check_at {
            self.check_at = self.work + HOLD_CHECK_UNITS;
            self.over = self.t.elapsed() >= SWEEP_HOLD;
        }
    }

    #[inline]
    fn full(&self) -> bool {
        self.entries > 0 && (self.over || self.work >= self.chunk)
    }
}

/// Where a shard walk stopped. The walk visits table positions `start..`
/// to the end, then wraps to `0..start` (`start` from the per-shard
/// cursor, PERF-2). `pos` is the next position, `wrapped` whether the walk
/// is in its second part, and `len`, `cap`, `gen` the table's length,
/// capacity and removal generation at the end of the hold that visited the
/// positions before `pos`.
#[derive(Debug, Clone, Copy)]
struct Resume {
    pos: usize,
    start: usize,
    wrapped: bool,
    len: usize,
    cap: usize,
    removals: u64,
}

impl Resume {
    /// After an in-place hold that started at `start` and visited `n`
    /// entries, with the shard still locked.
    fn after<K, V>(g: &Map<K, V>, removals: u64, start: usize, n: usize) -> Self {
        Self { pos: start + n, start, wrapped: false, len: g.len(), cap: g.capacity(), removals }
    }
}

#[cfg(test)]
thread_local! {
    /// Test hook: between two snapshot holds, remove and re-insert one key
    /// of the shard, as worst-case churn (every snapshot breaks).
    static CHURN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Copies the keys of shard `i` of `t` not yet visited by the walk
/// described by `from` into `out`, one bounded hold at a time (POAM-012).
/// Returns `None` when the copy covers the whole walk, or the table
/// position it stopped at (the next pass starts there).
///
/// Between holds the copy resumes by position. An insert before the
/// position only shifts keys up, so it repeats a key (processing is
/// idempotent); in the wrapped part the copy reads as many positions past
/// `start` as the table grew, so a shifted key is not lost either, and
/// every insert lowers the due hint. A removal (removal generation
/// changed, SEC-002) or a rehash (capacity change) could move an unread
/// key behind the position, so then the copy stops with the keys read so
/// far and lowers the hint to `now`: the shard is walked again next pass,
/// from where this copy stopped.
fn snapshot_keys<K: std::hash::Hash + Eq + Copy, V>(
    t: &Sharded<K, V>,
    i: usize,
    chunk: usize,
    now: u64,
    from: Resume,
    out: &mut Vec<K>,
    st: &mut SweepStats,
) -> Option<usize> {
    out.clear();
    let due = t.due_index(i)?;
    let Resume { mut pos, start, mut wrapped, len, cap, removals } = from;
    let piece = chunk.saturating_mul(SWEEP_KEYS_PER_UNIT);
    loop {
        let g = t.lock_index(i);
        let mut h = Hold::start(piece);
        if t.removals_index(i) != Some(removals) || g.capacity() != cap {
            lower_due(due, now);
            st.note_hold(h.t);
            return Some(pos);
        }
        // No removal since `len`: the growth is the number of inserts.
        let end = if wrapped { (start + g.len().saturating_sub(len)).min(g.len()) } else { g.len() };
        let mut more = false;
        for k in g.keys().skip(pos).take(end.saturating_sub(pos)) {
            if h.full() {
                more = true;
                break;
            }
            h.add(1);
            out.push(*k);
        }
        pos += h.entries;
        st.note_hold(h.t);
        if !more {
            if wrapped || start == 0 {
                return None;
            }
            wrapped = true;
            pos = 0;
        }
        drop(g);
        #[cfg(test)]
        if CHURN.get() {
            let mut g = t.lock_index(i);
            if let Some(k) = g.keys().next().copied()
                && let Some(v) = g.remove(&k)
            {
                t.note_removal_index(i);
                g.insert(k, v);
            }
        }
    }
}

/// Rate-limit slots for `Limit` records, indexed by `LimitKind as usize`.
const LIMIT_SLOTS: usize = 8;

impl State {
    /// Legacy engine state over this node's `owned` addresses.
    pub fn new(cfg: &Config, owned: Vec<u32>, audit: AuditSink, clock: Clock) -> Self {
        let n = &cfg.nat64;
        let pool = Pool::new(owned, n.port_min, n.port_max, n.port_block_size);
        Self::build(cfg, pool, None, audit, clock)
    }

    /// Engine state over the whole sliced cluster pool; every slice starts
    /// [`SliceState::Inactive`].
    pub fn new_cluster(cfg: &Config, setup: ClusterSetup, audit: AuditSink, clock: Clock) -> Result<Self, String> {
        let n = &cfg.nat64;
        let pool = Pool::new_sliced(&setup.slices, n.port_min, n.port_max, n.port_block_size, setup.reserve_ahead)?;
        let n_slices = setup.slices.len();
        let t = &cfg.translation;
        let wkp = Prefix6052::new(t.nat64_prefix.network(), t.nat64_prefix.prefix_len()).is_none_or(|p| p.is_wkp());
        let ctx = ClusterCtx {
            self_id: setup.self_id,
            slices: setup.slices,
            steering: setup.steering,
            owners: (0..n_slices).map(|_| AtomicU16::new(NO_OWNER)).collect(),
            owners_at_ms: AtomicU64::new(clock.now_ms()),
            heals: AtomicU64::new(0),
            directory: setup.directory,
            tcp_adopt_ms: u64::from(setup.tcp_adopt_secs) * 1000,
            session_hints: setup.session_hints,
            udp_hints: setup.udp_hints.is_some(),
            strict_tcp: (0..n_slices).map(|_| std::sync::atomic::AtomicBool::new(false)).collect(),
            restore_dst: RestoreDst {
                deny_non_global: wkp || !t.allow_non_global_destinations,
                cluster_pool: n.pool.clone(),
                cross_node_hairpin: t.cross_node_hairpin,
            },
            quarantine_ms: u64::from(setup.quarantine_secs) * 1000,
            adopt_stash: parking_lot::Mutex::new(Map::with_hasher(RandomState::new())),
            releasing: (0..n_slices).map(|_| std::sync::atomic::AtomicBool::new(false)).collect(),
        };
        let mut st = Self::build(cfg, pool, Some(Box::new(ctx)), audit, clock);
        if let Some(after) = setup.udp_hints {
            st.udp_hint_init = U_PEND;
            // One unit more than rounded up: both marks truncate, so a
            // hint is never earlier than `udp_hint_after_secs`.
            st.udp_after_s = udp_units(after.max(1), true).saturating_add(1);
        }
        Ok(st)
    }

    fn build(cfg: &Config, pool: Pool, cluster: Option<Box<ClusterCtx>>, audit: AuditSink, clock: Clock) -> Self {
        let n = &cfg.nat64;
        let t = &cfg.timeouts;
        let shards = n.table_shards;
        let cooldown_ms = u64::from(n.block_cooldown_secs) * 1000;
        Self {
            bib6: Sharded::new(shards),
            bib4: Sharded::new(shards.saturating_mul(BIB4_SHARD_FACTOR).min(BIB4_MAX_SHARDS)),
            subs: Sharded::new(shards),
            pool: pool.with_cooldown(cooldown_ms),
            sessions: CachePadded::new(AtomicU64::new(0)),
            sub_count: CachePadded::new(AtomicU64::new(0)),
            max_subs: u64::from(n.max_subscribers),
            aggs: Sharded::new(shards),
            agg_mask: Ipv6Cidr::mask_of(n.aggregate_prefix_len),
            agg_len: n.aggregate_prefix_len,
            max_per_agg: n.max_subscribers_per_aggregate,
            max_sessions: n.max_sessions,
            max_sessions_per_sub: n.max_sessions_per_subscriber,
            max_blocks: n.max_blocks_per_subscriber,
            sub_mask: Ipv6Cidr::mask_of(n.subscriber_prefix_len),
            sub_len: n.subscriber_prefix_len,
            paired: n.paired_pooling,
            filtering: n.filtering,
            to: TimeoutsMs {
                udp: u64::from(t.udp_secs) * 1000,
                tcp_est: u64::from(t.tcp_established_secs) * 1000,
                tcp_trans: u64::from(t.tcp_transitory_secs) * 1000,
                icmp: u64::from(t.icmp_secs) * 1000,
            },
            audit,
            audit_mode: cfg.audit.mode,
            refuse_on_overflow: cfg.audit.on_overflow == OverflowPolicy::RefuseNewBindings,
            limit_last: Default::default(),
            clock,
            // SEC-010: seed from the OS RNG (ahash runtime-rng), not the clock.
            seed: CachePadded::new(AtomicU64::new(RandomState::new().hash_one(Clock::wall_us()) | 1)),
            hasher: RandomState::new(),
            releases_deferred: AtomicU64::new(0),
            cooldown_ms,
            sweep_cur: parking_lot::Mutex::new(SweepCursor::default()),
            sweep_chunk: AtomicUsize::new(SWEEP_CHUNK),
            sweep_resumed: AtomicU64::new(0),
            cluster,
            held: HeldCtx::from_config(n),
            mirror: None,
            udp_hint_init: 0,
            udp_after_s: 2,
            udp_rehint_s: udp_units(t.udp_secs, false),
        }
    }

    /// Attaches a session mirror (call before workers start; `platd`
    /// attaches the XDP writer here with `[xdp]` enabled). `prefix` is the engine's RFC 6052 prefix, used for
    /// the canonical `dst6` key. A mirror that is not [`Mirror::enabled`]
    /// ([`crate::mirror::NoMirror`]) is ignored, so the engine behaves
    /// exactly as without one.
    ///
    /// `exclude` (the cluster pool) lists remote IPv4 addresses whose
    /// sessions are never mirrored (hairpins, pool source guard).
    pub fn set_mirror(&mut self, m: Arc<dyn Mirror>, prefix: Prefix6052, exclude: &[Ipv4Cidr]) {
        if !m.enabled() {
            return;
        }
        self.pool.set_mirror(m.clone());
        self.mirror = Some(Box::new(MirrorCtx {
            m,
            prefix,
            exclude: exclude.into(),
            backoff_until: (0..MIRROR_BACKOFF_LANES).map(|_| AtomicU64::new(0)).collect(),
            stats: (0..MIRROR_STAT_LANES).map(|_| CachePadded::new(MirrorLaneStats::default())).collect(),
        }));
    }

    /// The session-mirror install counters (summed over the lanes); `None`
    /// without a mirror. Control path only.
    pub fn mirror_install_stats(&self) -> Option<MirrorInstallStats> {
        let mc = self.mirror.as_deref()?;
        let ld = |a: &AtomicU64| a.load(Ordering::Relaxed);
        Some(mc.stats.iter().fold(MirrorInstallStats::default(), |t, l| MirrorInstallStats {
            installed: t.installed.wrapping_add(ld(&l.installed)),
            failed: t.failed.wrapping_add(ld(&l.failed)),
            retries: t.retries.wrapping_add(ld(&l.retries)),
            backed_off: t.backed_off.wrapping_add(ld(&l.backed_off)),
        }))
    }

    /// A session mirror is attached.
    #[inline]
    pub fn mirror_on(&self) -> bool {
        self.mirror.is_some()
    }

    /// The `bib4` shard index of `k4` (the `shard` a mirror install gets).
    pub fn bib4_shard_of(&self, k4: Key4) -> usize {
        self.bib4.index_of(&k4)
    }

    /// The mirror slot of session `remote` of BIB `k4`: `None` without such
    /// a session (expired or not), [`NO_SLOT`] when it is not mirrored. One
    /// `bib4` shard lock (diagnostics and tests).
    pub fn session_slot(&self, k4: Key4, remote: (u32, u16)) -> Option<u32> {
        self.bib4.lock(&k4).get(&k4).and_then(|b| b.sessions.get(&remote)).map(|s| s.slot)
    }

    /// Mirrors session `remote` of `bib` (just created, or a slow-path hit
    /// of a session not mirrored yet). Called with the `bib4` shard held,
    /// after the session is in the table, so a usable mirror entry always
    /// has its session (plan §4.2 I1). Only UDP and only in an Active slice
    /// (I3); the caller has already applied the engine's eligibility (no
    /// hairpin, no pool remote).
    ///
    /// `retry`: the session already existed (a slow-path hit), counted in
    /// [`MirrorInstallStats::retries`].
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: AU-12, AU-10 - a session is mirrored only after
    ///   `bib_for` returned, i.e. after its attributing record (block
    ///   allocation, or `bib_create` in session mode) was handed to the
    ///   audit sink; with `refuse_new_bindings` and no queue room no session
    ///   exists (I4). Under `on_overflow = "drop_and_alert"` that record may
    ///   have been dropped (and alerted) and the session is mirrored all the
    ///   same, exactly as the slow path uses its mapping (CLAUDE.md rule 4
    ///   exception; test `drop_and_alert_installs_even_when_the_record_is_lost`
    ///   in `tests/mirror.rs`)
    /// - NIST 800-53: SC-5 - any failed install (full, existing key, other
    ///   error) backs installs off for `INSTALL_BACKOFF_MS`, so a failing
    ///   mirror costs at most one attempt per back-off, not one per packet
    ///   (PERF-002); the session stays on the slow path
    /// - NIST 800-53: SC-7 - remotes in the cluster pool are never mirrored
    #[cold]
    #[inline(never)]
    fn mirror_install(&self, k4: Key4, bib: &mut Bib, remote: (u32, u16), retry: bool) {
        let Some(mc) = self.mirror.as_deref() else { return };
        let now = self.clock.now_ms();
        if k4.proto != proto::UDP {
            return;
        }
        let shard = self.bib4.index_of(&k4);
        let (Some(backoff), Some(stats)) =
            (mc.backoff_until.get(shard % MIRROR_BACKOFF_LANES), mc.stats.get(shard % MIRROR_STAT_LANES))
        else {
            return;
        };
        if backoff.load(Ordering::Relaxed) > now {
            stats.backed_off.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // PERF-007: the pool scan runs here, only for a session about to be
        // mirrored, not for every UDP packet.
        if mc.exclude.iter().any(|c| c.contains(remote.0)) {
            return;
        }
        let Some(idx) = self.pool.index(k4.addr) else { return };
        let slice = self.pool.slice_of_idx(idx).unwrap_or(0);
        // Acquire (pool) pairs with the activation's Release, so the
        // generation read next is this activation's or a later one.
        if self.pool.is_sliced() && self.pool.slice_state(slice) != Some(SliceState::Active) {
            return;
        }
        let generation = self.pool.slice_gen(slice);
        let keys = MirrorKeys { k6: bib.k6, k4, remote, dst6: mc.prefix.embed(remote.0) };
        let Some(s) = bib.sessions.get_mut(&remote) else { return };
        if retry {
            stats.retries.fetch_add(1, Ordering::Relaxed);
        }
        match mc.m.install(&MirrorEntry { keys, slice, generation }, shard) {
            Ok(slot) if slot != NO_SLOT => {
                s.slot = slot;
                stats.installed.fetch_add(1, Ordering::Relaxed);
            }
            // PERF-002 / QA F3: every failure class backs off, not only
            // `Full` (an implementation maps "no free slot" to `Full`);
            // NEW-2: only this lane's shards.
            Ok(_) | Err(MirrorFail::Full | MirrorFail::Exists | MirrorFail::Error) => {
                stats.failed.fetch_add(1, Ordering::Relaxed);
                backoff.store(now + INSTALL_BACKOFF_MS, Ordering::Relaxed);
            }
        }
    }

    /// Lock order (NIST-003): mirror calls run under one `bib4` shard (or a
    /// slice mutex) and take only the mirror's leaf locks: the XDP writer's
    /// slot-partition mutex (`bib4 → xslot`). The writer's publisher and
    /// the control thread never hold a partition lock or the publisher
    /// mutex while they take `bib4` (`mirror_gc`), `bib6` or `subs`.
    ///
    /// Removes session `remote` of BIB `k4` / `k6` from the mirror, with
    /// the `bib4` shard held, in the critical section that removes it.
    #[cold]
    #[inline(never)]
    fn mirror_retire(&self, k4: Key4, k6: Key6, remote: (u32, u16), slot: u32) {
        if let Some(mc) = self.mirror.as_deref() {
            mc.m.retire(slot, &MirrorKeys { k6, k4, remote, dst6: mc.prefix.embed(remote.0) });
        }
    }

    /// Retires every mirrored session of a BIB being removed.
    fn mirror_retire_bib(&self, k4: Key4, bib: &Bib) {
        if self.mirror.is_none() {
            return;
        }
        for (r, s) in &bib.sessions {
            if s.slot != NO_SLOT {
                self.mirror_retire(k4, bib.k6, *r, s.slot);
            }
        }
    }

    /// Stale-generation collection of one mirrored entry (plan §4.3
    /// slice-wide invalidation): a mirror found `slot`, installed for
    /// session `remote` of BIB `k4` / `k6`, under a slice generation that
    /// is no longer current. Under the `bib4` shard of `k4` (the shard
    /// every install and retire of that entry runs in) `still_stale` is
    /// asked again, so a slot retired and re-installed for the same keys
    /// since the scan is never collected; then the entry is retired and the
    /// session (if it still holds the slot) is marked not mirrored, so a
    /// later slow-path hit can mirror it again under the current
    /// generation. Returns whether the entry was retired.
    ///
    /// Lock order: `bib4` alone, then the mirror's leaf locks (rule 5).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-24, SC-5 - entries unusable since a slice changed
    ///   hands are removed from the bounded fast-path maps
    pub fn mirror_gc(
        &self,
        k4: Key4,
        k6: Key6,
        remote: (u32, u16),
        slot: u32,
        still_stale: impl FnOnce() -> bool,
    ) -> bool {
        if self.mirror.is_none() || slot == NO_SLOT {
            return false;
        }
        let mut g = self.bib4.lock(&k4);
        if !still_stale() {
            return false;
        }
        if let Some(s) = g.get_mut(&k4).and_then(|b| b.sessions.get_mut(&remote)).filter(|s| s.slot == slot) {
            s.slot = NO_SLOT;
        }
        self.mirror_retire(k4, k6, remote, slot);
        drop(g);
        true
    }

    /// Seen read-back (plan §5): a mirrored session that looks expired is
    /// live if the fast path used it within the UDP timeout; its expiry is
    /// then extended to `seen + udp`. Raising an expiry never needs the due
    /// hint lowered.
    ///
    /// COMPLIANCE MAPPING:
    /// - RFC 6146 §3.5.1, RFC 4787 REQ-6 - fast-path packets refresh the
    ///   session (both directions)
    /// - NIST 800-53: SC-10 - the session still ends one timeout after its
    ///   last packet on either path
    #[cold]
    #[inline(never)]
    fn revive(&self, s: &mut Session, now: u64) -> bool {
        let Some(mc) = self.mirror.as_deref() else { return false };
        // RFC-005: `to.udp` is the session's own timeout because only UDP
        // sessions ever hold a slot: `mirror_install` returns before
        // `install` for any other protocol (I3), and `s.slot` stays
        // `NO_SLOT`. A TCP or ICMP mirror (Phase 2-3) must pass the
        // session's protocol here.
        let seen = mc.m.seen_ms(s.slot);
        let until = seen.saturating_add(self.to.udp);
        if seen != 0 && until > now {
            s.expires_ms = until;
            true
        } else {
            false
        }
    }

    /// Is session `s` live at `now`, counting fast-path use? Without a
    /// mirror this is the plain expiry test (`slot` is always `NO_SLOT`).
    #[inline(always)]
    fn live(&self, s: &mut Session, now: u64) -> bool {
        s.expires_ms > now || (s.slot != NO_SLOT && self.revive(s, now))
    }

    /// Coarse monotonic milliseconds (the engine's clock).
    #[inline]
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Number of subscriber-table entries.
    pub fn subscriber_count(&self) -> u64 {
        self.sub_count.load(Ordering::Relaxed)
    }

    pub fn session_count(&self) -> u64 {
        self.sessions.load(Ordering::Relaxed)
    }

    pub fn audit(&self) -> &AuditSink {
        &self.audit
    }

    /// Subscribers counted against the aggregate holding `sub`.
    pub fn aggregate_count(&self, sub: u128) -> u32 {
        let a = sub & self.agg_mask;
        self.aggs.lock(&a).get(&a).copied().unwrap_or(0)
    }

    /// Counts one new subscriber against its aggregate; `false` (nothing
    /// changed) when the aggregate is full. Called with the subscriber's
    /// `subs` shard held (lock order `subs → aggs`).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-5 - per-aggregate subscriber bound (POAM-013)
    /// - RFC 6888 REQ-4 - limits per subscriber aggregate
    fn agg_acquire(&self, sub: u128) -> bool {
        let a = sub & self.agg_mask;
        let mut g = self.aggs.lock(&a);
        let n = g.entry(a).or_insert(0);
        if *n >= self.max_per_agg {
            if *n == 0 {
                g.remove(&a);
            }
            return false;
        }
        *n += 1;
        true
    }

    /// Undoes one [`State::agg_acquire`]; drops the entry at zero so the
    /// table holds only live aggregates.
    fn agg_release(&self, sub: u128) {
        let a = sub & self.agg_mask;
        let mut g = self.aggs.lock(&a);
        if let Some(n) = g.get_mut(&a) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.remove(&a);
            }
        }
    }

    /// Emits a resource-limit record at most once per second per kind.
    /// Cold and out of line so the session fast path stays compact
    /// (PERF-001).
    #[cold]
    #[inline(never)]
    fn limit(&self, kind: LimitKind, sub: u128) {
        self.limit_len(kind, sub, self.sub_len);
    }

    /// [`State::limit`] for a prefix of length `len` (the aggregate).
    #[cold]
    #[inline(never)]
    fn limit_len(&self, kind: LimitKind, sub: u128, len: u8) {
        // Slots hold `now + 1`; 0 means "never emitted".
        let stamp = self.clock.now_ms() + 1;
        let Some(slot) = self.limit_last.get(kind as usize) else { return };
        let last = slot.load(Ordering::Relaxed);
        if (last == 0 || stamp.saturating_sub(last) >= 1000)
            && slot.compare_exchange(last, stamp, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            self.audit.emit(Event::Limit { ts_us: Clock::wall_us(), kind, sub, sub_len: len });
        }
    }

    /// Queues a `port_block_alloc` record (once per block: cold, out of
    /// line, PERF-001). `false` if the queue refused it.
    #[cold]
    #[inline(never)]
    fn emit_port_block_alloc(&self, wall: u64, sub: u128, r: BlockRef, lo: u16, size: u16) -> bool {
        self.audit.emit(Event::PortBlockAlloc {
            ts_us: wall,
            sub,
            sub_len: self.sub_len,
            v4: self.pool.addr(r.addr_idx),
            port_lo: lo,
            port_hi: lo + (size - 1),
        })
    }

    /// Queues a `bib_create` record (session mode; new bindings only, out
    /// of line so the existing-session path stays compact, PERF-001).
    #[inline(never)]
    fn emit_bib_create(&self, wall: u64, k6: Key6, k4: Key4) -> bool {
        self.audit.emit(Event::BibCreate {
            ts_us: wall,
            proto: k6.proto,
            v6: k6.addr,
            v6_port: k6.port,
            v4: k4.addr,
            v4_port: k4.port,
        })
    }

    /// Queues a replication record (HA only; never blocks). The ring's
    /// tail is the pushed count (`ReplHub::pushed_total`), so no counter is
    /// written here.
    #[inline]
    fn repl(&self, repl: Option<&ReplProducer>, rec: ReplRecord) {
        if self.cluster.is_some()
            && let Some(tx) = repl
        {
            tx.push(rec);
        }
    }

    #[inline]
    fn wire_block(&self, r: BlockRef) -> WireBlock {
        WireBlock { addr: self.pool.addr(r.addr_idx), block: r.block }
    }

    /// Slice of a pool address (0 when not sliced; only used for records,
    /// which exist only when sliced).
    #[inline]
    fn slice_of_addr(&self, a: u32) -> SliceId {
        self.pool.index(a).and_then(|i| self.pool.slice_of_idx(i)).unwrap_or(0)
    }

    fn alloc_port(
        &self,
        s: &mut Subscriber,
        (sub, known): (u128, bool),
        p: u8,
        counters: &Counters,
        repl: Option<&ReplProducer>,
    ) -> Result<(Key4, u32), DropReason> {
        let pi = proto_idx(p);
        let size = self.pool.block_size();
        let Subscriber { blocks, rng, .. } = s;
        for b in blocks.iter_mut() {
            // A block in a slice this node no longer serves is not used.
            if !self.pool.idx_active(b.r.addr_idx) {
                continue;
            }
            if let Some(off) = b.alloc(pi, rng, size) {
                let k4 = Key4 { proto: p, addr: self.pool.addr(b.r.addr_idx), port: self.pool.port_lo(b.r) + off };
                return Ok((k4, b.r.addr_idx));
            }
        }
        let prefer = blocks.iter().find(|b| self.pool.idx_active(b.r.addr_idx)).map(|b| b.r.addr_idx);
        // COMPLIANCE MAPPING:
        // - NIST 800-53: SC-24, AU-10 - a known subscriber whose every block
        //   sits in a slice changing hands gets no block in another slice
        //   (mode `forward`): it would have a second home once the slice is
        //   served again. The sender retries. Decided from the same reads
        //   that would pick the address, so a slice fenced meanwhile cannot
        //   slip through.
        // - RFC 4787 REQ-2 - the external address is kept
        if known && prefer.is_none() && self.forwards() {
            return Err(DropReason::ClusterFenced);
        }
        if blocks.len() >= usize::from(self.max_blocks) {
            self.limit(LimitKind::SubscriberBlocks, sub);
            return Err(DropReason::SubscriberLimit);
        }
        let r = match self.pool.alloc_block(prefer, self.paired) {
            Ok(r) => r,
            Err(f) => {
                // COMPLIANCE MAPPING:
                // - NIST 800-53: AU-10, CP-10 - with an in-sync backup a block
                //   is handed out only after the backup acknowledged its
                //   reservation; none left is counted, never waited for
                // - NIST 800-53: SC-5, SI-4 - every refusal with free blocks
                //   left is counted by cause (B-8): reserve starvation, or
                //   the paired address (RFC 4787 REQ-2) exhausted
                match f {
                    AllocFail::Starved => counters.inc(Counter::ClusterReserveStarved),
                    AllocFail::PairedExhausted => counters.inc(Counter::PoolPairedExhausted),
                    AllocFail::Exhausted => {}
                }
                self.limit(LimitKind::PoolExhausted, sub);
                return Err(DropReason::PortExhausted);
            }
        };
        let wall = Clock::wall_us();
        let lo = self.pool.port_lo(r);
        // COMPLIANCE MAPPING:
        // - NIST 800-53: AU-12, AU-5 - attribution record precedes use; under
        //   refuse_new_bindings an unloggable block is never handed out.
        // - RFC 6888 §4, REQ-14 / RFC 7422 - port-block logging (no destinations, REQ-12).
        if !self.emit_port_block_alloc(wall, sub, r, lo, size) && self.refuse_on_overflow {
            self.pool.unalloc(r);
            return Err(DropReason::AuditUnavailable);
        }
        if let Some(sl) = self.pool.slice_of_idx(r.addr_idx) {
            self.repl(repl, ReplRecord::BlockAlloc { slice: sl, sub, block: self.wire_block(r), wall_us: wall });
        }
        let mut b = Block::new(r, size, wall, self.clock.now_ms());
        let off = b.alloc(pi, rng, size).ok_or(DropReason::PortExhausted)?;
        blocks.push(b);
        Ok((Key4 { proto: p, addr: self.pool.addr(r.addr_idx), port: lo + off }, r.addr_idx))
    }

    /// Returns a port to its subscriber's block.
    fn free_port(&self, sub: u128, k4: Key4) {
        let Some(ai) = self.pool.index(k4.addr) else { return };
        let Some(r) = self.pool.block_of(ai, k4.port) else { return };
        let now = self.clock.now_ms();
        let (mut g, due) = self.subs.lock_due(&sub);
        if let Some(s) = g.get_mut(&sub)
            && let Some(b) = s.blocks.iter_mut().find(|b| b.r == r)
        {
            b.free(proto_idx(k4.proto), k4.port - self.pool.port_lo(r), now);
            if b.in_use == 0 {
                lower_due(due, now + BLOCK_LINGER_MS);
            }
        }
    }

    /// Finds or creates the BIB entry for an outbound flow (RFC 6146
    /// §3.5.1.1, endpoint-independent mapping). With `create == false` a
    /// missing entry is `Err(TcpNoState)` and nothing is allocated (RFC 6146
    /// §3.5.2.2: only a SYN may create TCP state). With HA, new blocks,
    /// BIBs and subscribers are pushed to `repl`, which is only read on
    /// the (cold) create path (PERF-001). Returns the mapping with its pool
    /// index (PERF-002).
    #[inline]
    pub fn bib_for(
        &self,
        k6: Key6,
        create: bool,
        counters: &Counters,
        repl: &Option<ReplProducer>,
    ) -> Result<Mapped, DropReason> {
        let g6 = self.bib6.lock(&k6);
        if let Some(m) = g6.get(&k6) {
            return Ok(*m);
        }
        self.bib_create(g6, k6, create, counters, repl, false)
    }

    /// [`State::bib_for`] for a packet another member steered here.
    pub(crate) fn bib_for_steered(
        &self,
        k6: Key6,
        create: bool,
        counters: &Counters,
        repl: &Option<ReplProducer>,
    ) -> Result<Mapped, DropReason> {
        let g6 = self.bib6.lock(&k6);
        if let Some(m) = g6.get(&k6) {
            return Ok(*m);
        }
        self.bib_create(g6, k6, create, counters, repl, true)
    }

    /// The miss path of [`State::bib_for`], out of line so the per-packet
    /// hit path stays small (the bib6 shard stays locked across).
    #[inline(never)]
    fn bib_create(
        &self,
        mut g6: MutexGuard<'_, Map<Key6, Mapped>>,
        k6: Key6,
        create: bool,
        counters: &Counters,
        repl: &Option<ReplProducer>,
        steered: bool,
    ) -> Result<Mapped, DropReason> {
        let repl = repl.as_ref();
        if !create {
            return Err(DropReason::TcpNoState);
        }
        if self.refuse_on_overflow && !self.audit.has_room() {
            return Err(DropReason::AuditUnavailable);
        }
        let sub = k6.addr & self.sub_mask;
        let (k4, ai, sub_sessions) = {
            let (mut gs, sub_due) = self.subs.lock_due(&sub);
            let is_new = !gs.contains_key(&sub);
            if is_new && let Some(c) = &self.cluster {
                self.check_home(c, sub, counters, steered)?;
            }
            if is_new {
                // COMPLIANCE MAPPING:
                // - NIST 800-53: SC-5 - bounded subscriber table; both
                //   rejections are read-only (PERF-101), so a flood of new
                //   subscribers against an exhausted pool or a full table
                //   writes no shared cache line and creates no entry.
                if self.pool.free_blocks() == 0 {
                    // B-2: blocks held back by the cluster (quarantine,
                    // reservations) are reserve starvation, not a pool
                    // that is too small (SI-4: the operator sees why).
                    if self.pool.cluster_starved() {
                        counters.inc(Counter::ClusterReserveStarved);
                    }
                    self.limit(LimitKind::PoolExhausted, sub);
                    return Err(DropReason::PortExhausted);
                }
                if self.sub_count.load(Ordering::Relaxed) >= self.max_subs {
                    self.limit(LimitKind::SubscriberTable, sub);
                    return Err(DropReason::SubscriberTableFull);
                }
                if self.sub_count.fetch_add(1, Ordering::Relaxed) >= self.max_subs {
                    self.sub_count.fetch_sub(1, Ordering::Relaxed);
                    self.limit(LimitKind::SubscriberTable, sub);
                    return Err(DropReason::SubscriberTableFull);
                }
                // COMPLIANCE MAPPING:
                // - NIST 800-53: SC-5 - per-aggregate bound, checked before
                //   any subscriber entry or port block exists (POAM-013)
                // - RFC 6888 REQ-4 - aggregate subscriber limit
                if !self.agg_acquire(sub) {
                    self.sub_count.fetch_sub(1, Ordering::Relaxed);
                    self.limit_len(LimitKind::AggregateSubscribers, sub & self.agg_mask, self.agg_len);
                    return Err(DropReason::AggregateSubscriberLimit);
                }
            }
            if is_new {
                // A new entry may shift a sweeper key snapshot of this shard
                // (see `snapshot_keys`): have the shard walked again.
                lower_due(sub_due, self.clock.now_ms());
            }
            let s = gs.entry(sub).or_insert_with(|| Subscriber {
                blocks: Vec::new(),
                sessions: Arc::new(AtomicU32::new(0)),
                rng: self.seed.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed) | 1,
            });
            match self.alloc_port(s, (sub, !is_new), k6.proto, counters, repl) {
                Ok((k4, ai)) => {
                    if is_new && let Some(slice) = self.pool.slice_of_idx(ai) {
                        self.repl(repl, ReplRecord::SubHome { sub, slice });
                    }
                    (k4, ai, s.sessions.clone())
                }
                Err(e) => {
                    // Never leave an empty subscriber entry behind (SC-5).
                    if is_new {
                        gs.remove(&sub);
                        self.subs.note_removal(&sub);
                        self.sub_count.fetch_sub(1, Ordering::Relaxed);
                        self.agg_release(sub);
                    }
                    return Err(e);
                }
            }
        };
        let wall = Clock::wall_us();
        if self.audit_mode == AuditMode::Session && !self.emit_bib_create(wall, k6, k4) && self.refuse_on_overflow {
            self.free_port(sub, k4);
            return Err(DropReason::AuditUnavailable);
        }
        let (mut g4, due) = self.bib4.lock_due(&k4);
        // PERF-001: an explicit probe, ended with the guard below (the
        // macro's binding would live to the end of the function).
        #[cfg(feature = "hold-probe")]
        let hold = crate::probe::Probe::start(crate::probe::Holder::Worker);
        g4.insert(
            k4,
            Bib {
                k6,
                sub,
                created_wall_us: wall,
                adopt_until_ms: 0,
                empty_since: None,
                sub_sessions,
                sessions: Map::with_hasher(self.hasher.clone()),
                remotes: (self.filtering == Filtering::AddressDependent)
                    .then(|| Box::new(Map::with_hasher(self.hasher.clone()))),
                held: None,
            },
        );
        // A new BIB has no session yet: the sweeper must see it (POAM-012).
        lower_due(due, self.clock.now_ms());
        #[cfg(feature = "hold-probe")]
        drop(hold);
        drop(g4);
        g6.insert(k6, Mapped { k4, idx: ai });
        counters.inc(Counter::BibCreated);
        if let Some(slice) = self.pool.slice_of_idx(ai) {
            let bib = WireBib {
                sub,
                proto: k6.proto,
                v6: k6.addr,
                port6: k6.port,
                v4: k4.addr,
                port4: k4.port,
                created_wall_us: wall,
            };
            self.repl(repl, ReplRecord::BibCreate { slice, bib });
        }
        Ok(Mapped { k4, idx: ai })
    }

    /// Mis-steering check for a new subscriber (subscriber-create path
    /// only; one directory shard lock).
    ///
    /// Home (README "Subscriber home"): a subscriber is homed on every
    /// node that holds one of its port blocks; the home a node announces
    /// (`SubHome`, [`State::local_homes`]) is the slice of its first block
    /// in an Active slice. After takeover/failback a subscriber can hold
    /// blocks on both nodes and is then homed on both: each node
    /// translates with its own, separately attributed blocks (no block is
    /// ever on two nodes). Mis-steering is therefore only possible on a
    /// node holding none of its blocks, which is exactly when this check
    /// runs (`is_new`).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: AU-10, SI-4 - a subscriber homed on another member is
    ///   counted (`cluster_steer_missteered`) and, in `drop` mode, refused
    ///   (`missteered`) so it is never attributed on two nodes at once;
    ///   in `forward` mode the engine sends it to the owner
    /// - NIST 800-53: SC-24 - in `forward` mode nothing is created while
    ///   the subscriber's slice is changing hands (`cluster_fenced`)
    // POAM: POAM-017 (b) "one home" holds only as far as this node knows the
    // home. A subscriber still gets a second one when its first packets
    // reach two members before the first `SubHome` arrives (a /64 has many
    // sources, the edge hashes each), when a `SubHome` was lost or refused
    // at the directory cap, when the wait for homes at start expired, and
    // while a member runs mode `drop` or `count` or an older version (homes
    // doubled by `count` stay doubled until idle). Each block is still
    // logged by the node that assigned it.
    #[cold]
    #[inline(never)]
    fn check_home(&self, c: &ClusterCtx, sub: u128, counters: &Counters, steered: bool) -> Result<(), DropReason> {
        if c.forwards() {
            return match self.home_in_view(c, sub) {
                (SteerHome::Member(_), _) => {
                    counters.inc(Counter::ClusterSteerMissteered);
                    Err(DropReason::Missteered)
                }
                (SteerHome::Moving, _) => Err(DropReason::ClusterFenced),
                // A peer says this subscriber lives here, and it is not
                // known at all: while a slice of this node is still being
                // adopted, the subscriber may be in it.
                (SteerHome::Here, false) if steered && !self.pool.own_slices_active() => Err(DropReason::ClusterFenced),
                (SteerHome::Here, _) => Ok(()),
            };
        }
        match c.directory.home_of(sub) {
            Some(h) if h.node != c.self_id => {
                counters.inc(Counter::ClusterSteerMissteered);
                match c.steering {
                    SteeringMode::Count => Ok(()),
                    // `forward` returned above.
                    SteeringMode::Drop | SteeringMode::Forward => Err(DropReason::Missteered),
                }
            }
            _ => Ok(()),
        }
    }

    /// Steering mode `forward` is on (false without a cluster).
    #[inline]
    pub(crate) fn forwards(&self) -> bool {
        self.cluster.as_deref().is_some_and(ClusterCtx::forwards)
    }

    /// The home of `sub` through the current view, and whether the
    /// directory has an entry at all.
    fn home_in_view(&self, c: &ClusterCtx, sub: u128) -> (SteerHome, bool) {
        match c.directory.resolve(sub, |s| c.owner_of(s)) {
            None => (SteerHome::Here, false),
            Some((_, Some(m))) if m != c.self_id => (SteerHome::Member(m), true),
            Some((s, Some(_))) if self.pool.slice_state(s) == Some(SliceState::Active) => (SteerHome::Here, true),
            Some(_) => (SteerHome::Moving, true),
        }
    }

    /// Whether every slice the view gives this node is Active: as
    /// maintained, and recomputed from the owner table and the slice states
    /// (test support; they must agree).
    #[cfg(any(test, feature = "model"))]
    pub fn own_slices_active_check(&self) -> (bool, bool) {
        let scan = self.cluster.as_deref().is_none_or(|c| {
            (0..c.owners.len())
                .map(|i| i as SliceId)
                .filter(|&s| c.owner_of(s) == Some(c.self_id))
                .all(|s| self.pool.slice_state(s) == Some(SliceState::Active))
        });
        assert_eq!(scan, self.pool.own_slices_active_scan(), "the pool's owner flags follow the owner table");
        (self.pool.own_slices_active(), scan)
    }

    /// Where a packet of the subscriber holding `addr` belongs when this
    /// node has no mapping for it (one directory shard lock). Always
    /// [`SteerHome::Here`] outside mode `forward`. The subscriber may also
    /// have blocks here (two homes): the mapping can still be the other
    /// node's.
    #[cold]
    #[inline(never)]
    pub(crate) fn steer_target(&self, addr: u128) -> SteerHome {
        match self.cluster.as_deref() {
            Some(c) if c.forwards() => self.home_in_view(c, addr & self.sub_mask).0,
            _ => SteerHome::Here,
        }
    }

    /// [`State::steer_target`] for a fragment, which cannot be matched to a
    /// mapping: [`SteerHome::Here`] also when the subscriber is known here
    /// (directory shard, released, then the `subs` shard).
    pub(crate) fn steer_target_unknown(&self, addr: u128) -> SteerHome {
        match self.steer_target(addr) {
            SteerHome::Member(_) if self.has_subscriber(addr) => SteerHome::Here,
            h => h,
        }
    }

    /// Whether the subscriber holding `addr` has an entry on this node
    /// (serving or not).
    ///
    /// For the replicator: a `SubGone` drained after the subscriber came
    /// back (its new `SubHome` is on another ring, so it may have been
    /// drained first) must not be sent.
    pub fn has_subscriber(&self, addr: u128) -> bool {
        let sub = addr & self.sub_mask;
        self.subs.lock(&sub).contains_key(&sub)
    }

    /// A steered packet of the subscriber holding `addr` would have to be
    /// forwarded again: the sender takes this node for the owner, this
    /// node's directory names another member, so one entry is stale. This
    /// node knows only one thing for certain: the subscriber is not here.
    /// When the loop has gone on for 10 s, under a view at least as old and
    /// with every own slice served, it says so (`SubGone`, the existing
    /// peer message), which removes exactly the entries that name this node.
    /// The local entry stays: it may be right, and deleting it would give
    /// the subscriber a second home here.
    ///
    /// Lock order `subs → directory`, as in the create path; holding `subs`
    /// orders the record against a `SubHome` for the same subscriber.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-24, AU-10 - a stale home heals without a second
    ///   one being created on a guess
    /// - NIST 800-53: SC-5 - constant work per packet; at most one record
    ///   per subscriber and 10 s, and [`HEALS_PER_TICK`] per clock tick on
    ///   the node. A subscriber that finds the limit reached, or the ring
    ///   full, keeps its run and reports with a later packet
    /// - NIST 800-53: SI-4 - reports are counted (`cluster_steer_healed`)
    #[cold]
    #[inline(never)]
    pub(crate) fn steer_loop(&self, addr: u128, counters: &Counters, repl: Option<&ReplProducer>) {
        let (Some(c), Some(tx)) = (self.cluster.as_deref(), repl) else { return };
        let now = self.clock.now_ms();
        if now.saturating_sub(c.owners_at_ms.load(Ordering::Relaxed)) < STEER_HEAL_MS || !self.pool.own_slices_active()
        {
            return;
        }
        let sub = addr & self.sub_mask;
        let g = self.subs.lock(&sub);
        if g.contains_key(&sub) || !c.directory.loop_persists(sub, now) || !c.heal_token(now) {
            return;
        }
        if tx.push(ReplRecord::SubGone { sub }) {
            c.directory.loop_reported(sub);
            counters.inc(Counter::ClusterSteerHealed);
        }
        drop(g);
    }

    /// Records, in mode `forward`, that `sub`'s blocks of slice `s` left
    /// this node with the slice: until the next owner announces the
    /// subscriber, its packets are sent there instead of getting a second
    /// home here. Called with the `subs` shard held that also decides
    /// whether a subscriber is new (`subs → directory`), so there is no gap.
    fn note_moved(&self, s: SliceId, sub: u128) {
        if let Some(c) = self.cluster.as_deref().filter(|c| c.forwards()) {
            // Refused at the member's cap: served as new, as without an entry.
            c.directory.insert(sub, Home { node: c.owner_of(s).unwrap_or(c.self_id), slice: s });
        }
    }

    #[inline]
    fn timeout(&self, p: u8, t: Option<TcpState>) -> u64 {
        match (p, t) {
            (proto::TCP, Some(TcpState::Established | TcpState::V6FinRcv | TcpState::V4FinRcv)) => self.to.tcp_est,
            (proto::TCP, _) => self.to.tcp_trans,
            (proto::UDP, _) => self.to.udp,
            _ => self.to.icmp,
        }
    }

    fn admit_session(&self, bib: &Bib) -> Result<(), DropReason> {
        if self.sessions.fetch_add(1, Ordering::Relaxed) >= self.max_sessions {
            self.sessions.fetch_sub(1, Ordering::Relaxed);
            self.limit(LimitKind::GlobalSessions, bib.sub);
            return Err(DropReason::SessionLimit);
        }
        if bib.sub_sessions.fetch_add(1, Ordering::Relaxed) >= self.max_sessions_per_sub {
            bib.sub_sessions.fetch_sub(1, Ordering::Relaxed);
            self.sessions.fetch_sub(1, Ordering::Relaxed);
            self.limit(LimitKind::SubscriberSessions, bib.sub);
            return Err(DropReason::SubscriberLimit);
        }
        Ok(())
    }

    /// Refreshes a session. Stores only when a value changes: the coarse
    /// clock moves every 10 ms, so most packets leave the session's cache
    /// line clean instead of dirtying it on every packet.
    ///
    /// A refresh only lowers the shard's due hint when a TCP transition
    /// shortens the lifetime (rare); a steady-state refresh never touches it
    /// (POAM-012).
    ///
    /// Returns true when the session became ESTABLISHED
    /// ([`tcp::hint_due`]): the caller then calls [`Self::hint`], which
    /// limits repeats per session (SC-5).
    #[inline]
    fn refresh(&self, p: u8, s: &mut Session, side: Side, flags: u8, now: u64, due: &AtomicU64) -> bool {
        let mut est = false;
        let timer = match s.tcp {
            Some(st) => {
                let (n, t) = tcp::step(st, side, flags);
                if n != st {
                    s.tcp = Some(n);
                    est = tcp::hint_due(st, n);
                }
                t
            }
            None => Timer::Established,
        };
        let expires = match timer {
            Timer::Keep => return est,
            Timer::Transitory => now + self.to.tcp_trans,
            Timer::Established => now + self.timeout(p, s.tcp),
        };
        if s.expires_ms != expires {
            if expires < s.expires_ms {
                lower_due(due, expires);
            }
            s.expires_ms = expires;
        }
        est
    }

    /// Queues the session hint of a TCP session that just became
    /// ESTABLISHED (cold), under the `bib4` shard the caller holds. No
    /// lock, no allocation: one SPSC push, dropped and counted (slice
    /// resynced) when the ring is full.
    ///
    /// A session can become ESTABLISHED at packet rate (5-tuple reopened, or
    /// RST and ACK in a loop), so it is hinted at most once per
    /// [`TCP_REHINT_S`]. An earlier repeat is put off ([`T_DUE`]), not
    /// skipped: a closed or reset session is not exported, so a snapshot
    /// taken meanwhile has removed the first hint at the backup. The clock wrap (about 18.6 h) at worst puts a
    /// hint off by the same time.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: CP-10 - the backup learns every established TCP
    ///   session of the slice (POAM-028)
    /// - NIST 800-53: SC-5 - per session one record, then at most one per
    ///   `TCP_REHINT_S`, so `max_sessions_per_subscriber` bounds what one
    ///   subscriber can queue; bounded ring
    #[cold]
    #[inline(never)]
    fn hint(&self, repl: Option<&ReplProducer>, k4: Key4, remote: (u32, u16), s: &mut Session, now: u64) {
        let (Some(tx), Some(c)) = (repl, self.cluster.as_deref()) else { return };
        if !c.session_hints || k4.proto != proto::TCP || remote.0 == 0 || remote.1 == 0 || k4.port == 0 {
            return;
        }
        let Some(slice) = self.pool.index(k4.addr).and_then(|i| self.pool.slice_of_idx(i)) else { return };
        // 0 means "never hinted"; reading 0 as 1 costs one unit at a wrap.
        let now_s = udp_mark_s(now).max(1);
        if s.mark_s != 0 && now_s.wrapping_sub(s.mark_s) < TCP_REHINT_S {
            s.uf = T_DUE;
            return;
        }
        s.uf = 0;
        s.mark_s = now_s;
        tx.push(ReplRecord::SessHint {
            slice,
            proto: proto::TCP,
            v4: k4.addr,
            port4: k4.port,
            raddr: remote.0,
            rport: remote.1,
        });
    }

    /// [`Session::uf`] of a new session created by a packet from `side`
    /// (`U_V6` or `U_V4`): pending for UDP with `session_hints =
    /// "tcp_udp"`, 0 otherwise (one byte test, no cluster load).
    #[inline(always)]
    fn udp_init(&self, p: u8, side: u8) -> u8 {
        if self.udp_hint_init != 0 && p == proto::UDP { self.udp_hint_init | side } else { 0 }
    }

    /// Hint step of a live session with [`Session::uf`] != 0 (UDP with
    /// `session_hints = "tcp_udp"`, or a TCP session with a hint put off),
    /// under the caller's `bib4` shard.
    /// Returns whether the packet may refresh the session (always true
    /// today; kept so the call sites stay one short-circuit). A hinted
    /// session costs one 16-bit compare per packet.
    #[inline]
    fn udp_note(
        &self,
        repl: Option<&ReplProducer>,
        k4: Key4,
        remote: (u32, u16),
        s: &mut Session,
        side: Side,
        now: u64,
    ) -> bool {
        if s.uf == U_LIVE && udp_mark_s(now).wrapping_sub(s.mark_s) < self.udp_rehint_s {
            return true;
        }
        self.udp_note_cold(repl, k4, remote, s, side, now)
    }

    /// Eligibility, restore confirmation and re-hint of [`Self::udp_note`]
    /// (cold: the first packets of a flow, then once per `udp_secs`).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: CP-10, SC-5(2) - aged bidirectional UDP flows (QUIC,
    ///   RTP, VPN) are replicated so they survive a takeover (POAM-028)
    /// - NIST 800-53: SC-5 - a hint is sent once a flow carried traffic both
    ///   ways and is `udp_hint_after_secs` old (one-shot DNS exchanges never
    ///   qualify), re-sent at most once per `udp_secs`, never per packet,
    ///   and within the producer's `udp_hints_per_sec` bucket (an empty
    ///   bucket defers to the session's next packet)
    /// - NIST 800-53: SC-7(5) - a restored session admits its remote, but
    ///   only an IPv4-side packet confirms it (exported, mirrored)
    /// - RFC 4787 REQ-6, RFC 6146 §3.5.1 - IPv6-side packets refresh a
    ///   restored session as any other, so outbound-only traffic keeps the
    ///   mapping
    #[cold]
    #[inline(never)]
    fn udp_note_cold(
        &self,
        repl: Option<&ReplProducer>,
        k4: Key4,
        remote: (u32, u16),
        s: &mut Session,
        side: Side,
        now: u64,
    ) -> bool {
        if s.uf == T_DUE {
            if s.tcp == Some(TcpState::Established) {
                self.hint(repl, k4, remote, s, now);
            }
            return true;
        }
        let now_s = udp_mark_s(now);
        if s.uf & U_RESTORED != 0 {
            // An IPv6-side packet refreshes it as it would have created it
            // (RFC 4787 REQ-6): the mapping stays put while the subscriber
            // keeps sending, but the session stays unconfirmed (not
            // exported, not mirrored) until the IPv4 side speaks.
            if side == Side::V4 {
                // Confirmed: an ordinary, already hinted session from now on.
                s.uf = U_LIVE;
                s.mark_s = now_s;
            }
            return true;
        }
        if s.uf & U_PEND != 0 {
            s.uf |= if side == Side::V6 { U_V6 } else { U_V4 };
            if s.uf & (U_V6 | U_V4) != U_V6 | U_V4 || now_s.wrapping_sub(s.mark_s) < self.udp_after_s {
                return true;
            }
        }
        if self.udp_hint(repl, k4, remote, now) {
            s.uf = U_LIVE;
            s.mark_s = now_s;
        }
        true
    }

    /// The sweeper's re-hint of a hinted, mirrored UDP session (its packets
    /// bypass the slow path, so [`Self::udp_note`] never sees them).
    #[cold]
    #[inline(never)]
    fn udp_rehint_mirrored(
        &self,
        repl: Option<&ReplProducer>,
        k4: Key4,
        remote: (u32, u16),
        s: &mut Session,
        now: u64,
    ) {
        let now_s = udp_mark_s(now);
        if now_s.wrapping_sub(s.mark_s) >= self.udp_rehint_s && self.udp_hint(repl, k4, remote, now) {
            s.mark_s = now_s;
        }
    }

    /// Queues one UDP session hint through `repl`'s bucket. Returns false
    /// only when the bucket deferred it (retry on a later packet); true
    /// when it was queued, lost on a full ring (counted, slice resynced) or
    /// cannot be expressed (no ring, no slice, a zero field), so the
    /// session stops retrying.
    fn udp_hint(&self, repl: Option<&ReplProducer>, k4: Key4, remote: (u32, u16), now: u64) -> bool {
        let Some(tx) = repl else { return true };
        // Token first: an empty bucket costs no slice lookup (PERF-001).
        if !tx.udp_hint_ready(now) {
            return false;
        }
        if remote.0 == 0 || remote.1 == 0 || k4.port == 0 || k4.proto != proto::UDP {
            return true;
        }
        let Some(slice) = self.pool.index(k4.addr).and_then(|i| self.pool.slice_of_idx(i)) else { return true };
        let rec = ReplRecord::SessHint {
            slice,
            proto: proto::UDP,
            v4: k4.addr,
            port4: k4.port,
            raddr: remote.0,
            rport: remote.1,
        };
        tx.push_udp_hint(rec, now)
    }

    /// Whether this node replicates and restores UDP session hints
    /// (`session_hints = "tcp_udp"`).
    pub fn udp_hints(&self) -> bool {
        self.cluster.as_ref().is_some_and(|c| c.udp_hints)
    }

    /// Strict TCP state creation for slice `s` (see `ClusterCtx`).
    pub(super) fn set_strict_tcp(&self, s: SliceId, on: bool) {
        if let Some(f) = self.cluster.as_ref().and_then(|c| c.strict_tcp.get(usize::from(s))) {
            f.store(on, Ordering::Relaxed);
        }
    }

    /// Whether slice `s` refuses un-hinted TCP pickup (status, tests).
    pub fn strict_tcp(&self, s: SliceId) -> bool {
        self.cluster.as_ref().and_then(|c| c.strict_tcp.get(usize::from(s))).is_some_and(|f| f.load(Ordering::Relaxed))
    }

    /// Whether this node replicates and restores session hints.
    pub fn session_hints(&self) -> bool {
        self.cluster.as_ref().is_some_and(|c| c.session_hints)
    }

    /// The destination policy for the remote of a restored session
    /// (SC-7): exactly the engine's outbound check ([`dst_forbidden_v4`],
    /// the same function), plus one restore-only rule. A remote inside the
    /// cluster pool is a hairpin peer. The outbound path accepts it (an
    /// own-node hairpin loops back in-process, a cross-node one goes on the
    /// wire), but its replies only arrive through the hairpin loop or, from
    /// another node, with `cross_node_hairpin`. So a pool remote is restored
    /// only with `cross_node_hairpin`. Own-node hairpin sessions are never
    /// restored: the remote's slice may be owned elsewhere after the
    /// takeover, and they are re-created by the next outbound SYN
    /// (RFC-05 residual, POAM-028).
    pub(super) fn restore_dest_ok(&self, remote: (u32, u16)) -> bool {
        // SEC-006: without a cluster config there is no adoption and so no
        // restore; refusing (fail closed) is correct, and the restore path
        // is never reached from the legacy engine.
        let Some(c) = self.cluster.as_deref() else { return false };
        let d = &c.restore_dst;
        let a = remote.0;
        let in_pool = d.cluster_pool.iter().any(|p| p.contains(a));
        !(a == 0
            || remote.1 == 0
            || dst_forbidden_v4(a, d.deny_non_global, &d.cluster_pool)
            || (in_pool && !d.cross_node_hairpin))
    }

    /// Removes an expired session that the sweeper has not reached yet
    /// (RFC 6146 §3.5.4: a session ends when its lifetime expires).
    fn drop_expired(&self, k4: Key4, bib: &mut Bib, remote: (u32, u16)) {
        if let Some(s) = bib.sessions.remove(&remote) {
            if s.slot != NO_SLOT {
                self.mirror_retire(k4, bib.k6, remote, s.slot);
            }
            forget_remote(&mut bib.remotes, remote.0);
            self.sessions.fetch_sub(1, Ordering::Relaxed);
            bib.sub_sessions.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Outbound (v6→v4) session update/creation. `Err(NoBinding)` means the
    /// BIB vanished concurrently; the caller retries once.
    #[inline]
    pub fn outbound(&self, k4: Key4, remote: (u32, u16), flags: u8, counters: &Counters) -> Result<(), DropReason> {
        self.outbound_with(k4, remote, flags, SessionOpts::default(), counters)
    }

    /// [`State::outbound`] that also mirrors the session when `mirror` (the
    /// engine found the flow eligible: UDP, remote outside the cluster
    /// pool) and a mirror is attached (`opts.mirror`). With `opts.repl`
    /// (HA) a TCP session that becomes ESTABLISHED queues its session hint.
    #[inline]
    pub fn outbound_with(
        &self,
        k4: Key4,
        remote: (u32, u16),
        flags: u8,
        opts: SessionOpts<'_>,
        counters: &Counters,
    ) -> Result<(), DropReason> {
        self.outbound_core(k4, remote, flags, opts.mirror, opts.repl, counters)
    }

    /// [`State::outbound_with`] without a replication ring (the unsliced
    /// engine): `mirror` by value as before session hints, and the hint
    /// path folds away in this copy (PERF-001).
    #[inline]
    pub fn outbound_mirror(
        &self,
        k4: Key4,
        remote: (u32, u16),
        flags: u8,
        mirror: bool,
        counters: &Counters,
    ) -> Result<(), DropReason> {
        self.outbound_core(k4, remote, flags, mirror, None, counters)
    }

    // PERF-001: `#[inline]`, not `inline(always)`. Forced, the body was
    // inlined twice into `Nat64::outbound_v6` (first try and the
    // NoBinding retry), and LLVM then outlined `refresh` and the shard
    // `lock_due` as calls; main keeps one out-of-line copy with both
    // inlined, which this restores.
    #[inline]
    fn outbound_core(
        &self,
        k4: Key4,
        remote: (u32, u16),
        flags: u8,
        mirror: bool,
        repl: Option<&ReplProducer>,
        counters: &Counters,
    ) -> Result<(), DropReason> {
        let now = self.clock.now_ms();
        // Declared before the guard so an emptied held-SYN array is freed
        // after `bib4` is released (PERF-006).
        let mut spill: HeldSlots = None;
        let (mut g, due) = self.bib4.lock_due(&k4);
        hold_probe!();
        let bib = g.get_mut(&k4).ok_or(DropReason::NoBinding)?;
        if let Some(s) = bib.sessions.get_mut(&remote) {
            if self.live(s, now) {
                if (s.uf == 0 || self.udp_note(repl, k4, remote, s, Side::V6, now))
                    && self.refresh(k4.proto, s, Side::V6, flags, now, due)
                {
                    self.hint(repl, k4, remote, s, now);
                }
                if mirror && s.slot == NO_SLOT && s.uf & (U_PEND | U_RESTORED) == 0 {
                    self.mirror_install(k4, bib, remote, true);
                }
                return Ok(());
            }
            self.drop_expired(k4, bib, remote);
        }
        let (tcp, life) = if k4.proto == proto::TCP {
            match tcp::initial(Side::V6, flags) {
                // COMPLIANCE MAPPING:
                // - RFC 6146 §3.5.2.2 - V4 INIT + V6 SYN: ESTABLISHED, lifetime
                //   at least TCP_EST; the stored V4 SYN is discarded
                Some(_) if bib.held.is_some() && self.take_held(bib, remote, now, counters, &mut spill) => {
                    let (est, _) = tcp::step(TcpState::V4Init, Side::V6, flags);
                    (Some(est), self.timeout(k4.proto, Some(est)))
                }
                Some(t) => (Some(t), self.timeout(k4.proto, Some(t))),
                // A picked-up session starts on the transitory timer.
                None => (Some(self.pickup(k4, bib, flags, now)?), self.to.tcp_trans),
            }
        } else {
            (None, self.timeout(k4.proto, None))
        };
        self.admit_session(bib)?;
        let uf = self.udp_init(k4.proto, U_V6);
        let mut s = Session::with_hint(now + life, tcp, uf, if uf == 0 { 0 } else { udp_mark_s(now) });
        // Simultaneous open completes at creation.
        if tcp == Some(TcpState::Established) {
            self.hint(repl, k4, remote, &mut s, now);
        }
        bib.insert_session(remote, s);
        lower_due(due, now + life);
        counters.inc(Counter::SessionCreated);
        // Q3: with UDP hints a flow mirrors only once it has hinted.
        if mirror && uf == 0 {
            self.mirror_install(k4, bib, remote, false);
        }
        Ok(())
    }

    /// A non-SYN outbound TCP segment without a session: only an adopted
    /// BIB inside its pickup window may create one (transitory until the
    /// IPv4 side answers), so a long-lived connection survives a takeover.
    /// Not after an in-sync adoption with session hints: there every
    /// ESTABLISHED session of the old owner was restored, so an ACK-only
    /// segment of any other flow is refused as RFC 6146 requires. Two
    /// exceptions stay allowed under strict mode: a FIN (a flow that was
    /// closing on the old owner, FIN RCV or TRANS, was not exported; it
    /// gets PickupFin, V6 FIN RCV on the transitory timer until the IPv4
    /// side speaks, RFC-03 / SEC-004), and any segment on
    /// a BIB adopted hint-incomplete ([`ADOPT_LOOSE`]).
    ///
    /// COMPLIANCE MAPPING:
    /// - RFC 6146 §3.5.2.2 - documented deviation: only a SYN creates TCP
    ///   state, except on a BIB adopted from a failed slice owner during
    ///   `cluster.ha.tcp_adopt_secs` (outbound only; RST never creates),
    ///   and only when the adoption was not in sync or not hinted, the
    ///   segment carries FIN, or the BIB's hint set was incomplete
    /// - NIST 800-53: CP-10 - flow continuity across failover
    // POAM: POAM-028 (Partial) RFC 6146 §3.5.2.2 deviation: after an
    // adoption that was not in sync or not hinted (hints off on either
    // node, or a hint lost), a non-SYN outbound TCP segment on an adopted
    // BIB creates a session during the pickup window; after a strict one,
    // only a FIN segment, or any segment on a BIB whose hints were
    // incomplete (evicted, or older than TCP_EST). It runs on the
    // transitory timer (state Pickup, or PickupFin for a FIN, SEC-004) and becomes
    // ESTABLISHED only on a packet from the IPv4 side (RFC-002). UDP is
    // hinted only with `session_hints = "tcp_udp"` (opt-in): otherwise
    // inbound-first UDP/QUIC under ADF still stalls after takeover.
    #[cold]
    #[inline(never)]
    fn pickup(&self, k4: Key4, bib: &Bib, flags: u8, now: u64) -> Result<TcpState, DropReason> {
        let lenient = flags & tcp::FIN != 0 || bib.adopt_until_ms & ADOPT_LOOSE != 0;
        if bib.adopt_until_ms > now
            && flags & tcp::RST == 0
            && (lenient
                || !self
                    .pool
                    .index(k4.addr)
                    .and_then(|i| self.pool.slice_of_idx(i))
                    .is_some_and(|s| self.strict_tcp(s)))
        {
            Ok(tcp::pickup(flags))
        } else {
            Err(DropReason::TcpNoState)
        }
    }

    /// Inbound (v4→v6) lookup with filtering (RFC 6146 §3.5.1.2, RFC 4787 §5).
    /// Returns the IPv6 transport address.
    pub fn inbound(&self, k4: Key4, remote: (u32, u16), flags: u8, counters: &Counters) -> Result<Key6, DropReason> {
        self.inbound_or_hold(k4, remote, flags, None, counters)?.ok_or(DropReason::Filtered)
    }

    /// [`State::inbound_or_hold`] that also mirrors the session when
    /// `mirror` (the engine found the packet eligible: UDP, no hairpin,
    /// remote outside the cluster pool) and a mirror is attached.
    #[inline]
    pub fn inbound_with(
        &self,
        k4: Key4,
        remote: (u32, u16),
        flags: u8,
        syn: Option<SynMeta>,
        opts: SessionOpts<'_>,
        counters: &Counters,
    ) -> Result<Option<Key6>, DropReason> {
        self.inbound_inner(k4, remote, flags, syn, opts, counters)
    }

    /// [`State::inbound`] that may hold a refused SYN: with `syn` (an
    /// unfragmented TCP SYN without ACK/RST) a packet the filter refuses
    /// on a bound port is held for simultaneous open and `Ok(None)` is
    /// returned (consumed, not forwarded). One `bib4` shard lock either way.
    #[inline]
    pub fn inbound_or_hold(
        &self,
        k4: Key4,
        remote: (u32, u16),
        flags: u8,
        syn: Option<SynMeta>,
        counters: &Counters,
    ) -> Result<Option<Key6>, DropReason> {
        self.inbound_inner(k4, remote, flags, syn, SessionOpts::default(), counters)
    }

    #[inline(always)]
    fn inbound_inner(
        &self,
        k4: Key4,
        remote: (u32, u16),
        flags: u8,
        syn: Option<SynMeta>,
        opts: SessionOpts<'_>,
        counters: &Counters,
    ) -> Result<Option<Key6>, DropReason> {
        let SessionOpts { mirror, repl } = opts;
        let now = self.clock.now_ms();
        let (mut g, due) = self.bib4.lock_due(&k4);
        hold_probe!();
        let bib = g.get_mut(&k4).ok_or(DropReason::NoBinding)?;
        if let Some(s) = bib.sessions.get_mut(&remote) {
            if self.live(s, now) {
                if (s.uf == 0 || self.udp_note(repl, k4, remote, s, Side::V4, now))
                    && self.refresh(k4.proto, s, Side::V4, flags, now, due)
                {
                    self.hint(repl, k4, remote, s, now);
                }
                if mirror && s.slot == NO_SLOT && s.uf & (U_PEND | U_RESTORED) == 0 {
                    self.mirror_install(k4, bib, remote, true);
                }
                return Ok(Some(bib.k6));
            }
            // RFC-102: an expired, not yet swept session (and not used by
            // the fast path either) neither passes the filter nor is
            // revived.
            self.drop_expired(k4, bib, remote);
        }
        // COMPLIANCE MAPPING:
        // - NIST 800-53: SC-7, SC-7(5) - deny unsolicited inbound by default
        // - RFC 4787 REQ-8 / RFC 6146 §3.5.1.2 - address-dependent filtering
        let allowed = match self.filtering {
            Filtering::EndpointIndependent => true,
            Filtering::AddressDependent => bib.has_remote(remote.0),
            Filtering::AddressPortDependent => false,
        };
        if !allowed {
            // RFC 6146 §3.5.2.2: a refused SYN on a bound port is stored
            // for simultaneous open (POAM-008 closed); anything else, and a
            // SYN over the caps, stays a silent drop.
            return match syn {
                Some(m) => self.hold_syn(k4, bib, remote, m, due, counters).map(|()| None),
                None => Err(DropReason::Filtered),
            };
        }
        let tcp = if k4.proto == proto::TCP {
            Some(tcp::initial(Side::V4, flags).ok_or(DropReason::TcpNoState)?)
        } else {
            None
        };
        self.admit_session(bib)?;
        let expires = now + self.timeout(k4.proto, tcp);
        let uf = self.udp_init(k4.proto, U_V4);
        bib.insert_session(remote, Session::with_hint(expires, tcp, uf, if uf == 0 { 0 } else { udp_mark_s(now) }));
        lower_due(due, expires);
        counters.inc(Counter::SessionCreated);
        if mirror && uf == 0 {
            self.mirror_install(k4, bib, remote, false);
        }
        Ok(Some(bib.k6))
    }

    /// Holds a refused inbound SYN in `bib` (cold: only unsolicited SYNs
    /// to bound ports under ADF/APDF get here). A retransmission for a
    /// remote already held is consumed without extending its deadline.
    ///
    /// COMPLIANCE MAPPING:
    /// - RFC 6146 §3.5.2.2 - V4 SYN stored for TCP_INCOMING_SYN; no BIB,
    ///   port, session or audit record is created
    /// - NIST 800-53: SC-5 - per-BIB slots and the node-wide cap bound the
    ///   state; over a cap the SYN is dropped (`held_syn_limit`), as before
    /// - NIST 800-53: SC-7(5) - the SYN is not forwarded and does not open
    ///   the filter for its source
    #[cold]
    #[inline(never)]
    fn hold_syn(
        &self,
        k4: Key4,
        bib: &mut Bib,
        remote: (u32, u16),
        m: SynMeta,
        due: &AtomicU64,
        counters: &Counters,
    ) -> Result<(), DropReason> {
        let Some(h) = self.held.as_deref() else { return Err(DropReason::Filtered) };
        let now = self.clock.now_ms();
        let slot = HeldSlot {
            remote: remote.0,
            rport: remote.1,
            ttl: m.ttl,
            tos: m.tos,
            seq: m.seq,
            ident: m.ident,
            len: m.len,
            df: m.df,
            expires_ms: now + h.life_ms,
        };
        // COMPLIANCE MAPPING:
        // - NIST 800-53: SC-5 - at most one slot per remote IPv4 address per
        //   BIB (SEC-001), so one remote cannot fill a BIB from many ports
        let Bib { held, sessions, .. } = bib;
        if let Some(slots) = held.as_deref_mut() {
            let used = &mut slots[..h.per_bib];
            if let Some(s) = used.iter_mut().find(|s| s.used() && s.remote == remote.0) {
                if s.expires_ms > now {
                    // A retransmission is consumed; another port is refused.
                    if s.rport == remote.1 {
                        counters.inc(Counter::TcpSynHeldDup);
                        return Ok(());
                    }
                    return Err(DropReason::HeldSynLimit);
                }
                // NIST-005: an expired, unswept slot of this remote is
                // reused in place (already counted against the cap). The
                // old SYN ended unmatched: RFC-005, its expiry ICMP is
                // queued now, as the sweeper would have.
                if h.icmp_enabled() && !sessions.contains_key(&(s.remote, s.rport)) {
                    h.push_expiry(expiry_of(k4, s));
                }
                *s = slot;
                h.expired.fetch_add(1, Ordering::Relaxed);
                lower_due(due, slot.expires_ms);
                counters.inc(Counter::TcpSynHeld);
                return Ok(());
            }
            if !used.iter().any(|s| !s.used()) {
                return Err(DropReason::HeldSynLimit);
            }
        }
        if !h.acquire() {
            return Err(DropReason::HeldSynLimit);
        }
        // Allocated on the BIB's first live hold (cold, only after the cap
        // admitted the slot) and freed outside the guard when its last slot
        // clears, so arrays never outnumber held slots.
        let slots = held.get_or_insert_with(|| {
            h.arrays.fetch_add(1, Ordering::Relaxed);
            Box::new([HeldSlot::default(); SLOTS])
        });
        if let Some(free) = slots[..h.per_bib].iter_mut().find(|s| !s.used()) {
            *free = slot;
        }
        lower_due(due, slot.expires_ms);
        counters.inc(Counter::TcpSynHeld);
        Ok(())
    }

    /// Clears the live held SYN from `remote`, if any (the subscriber's own
    /// SYN arrived in time). An expired, unswept slot never matches.
    #[cold]
    #[inline(never)]
    fn take_held(
        &self,
        bib: &mut Bib,
        remote: (u32, u16),
        now: u64,
        counters: &Counters,
        spill: &mut HeldSlots,
    ) -> bool {
        let Some(h) = self.held.as_deref() else { return false };
        let Some(slots) = bib.held.as_deref_mut() else { return false };
        let Some(s) = slots.iter_mut().find(|s| s.expires_ms > now && s.remote == remote.0 && s.rport == remote.1)
        else {
            return false;
        };
        *s = HeldSlot::default();
        if slots.iter().all(|s| !s.used()) {
            *spill = h.take_array(&mut bib.held);
        }
        h.release(1);
        counters.inc(Counter::TcpSynHeldMatched);
        true
    }

    /// Clears `bib`'s held slots that expired by `now` (and, with `all`,
    /// the live ones too, silently). Only an expired slot queues an expiry
    /// ICMP (when enabled, `icmp`, and the remote has no session) and
    /// counts as expired (RFC-001). Returns the earliest remaining
    /// deadline. An emptied slot array is moved into `spill` for the
    /// caller to drop after the shard guard (PERF-006).
    ///
    /// COMPLIANCE MAPPING:
    /// - RFC 6146 §3.5.2.2 - V4 INIT lifetime expiry: the STE is deleted and
    ///   (with `nat64.held_syn_unreachable`) ICMP Port Unreachable is sent
    ///   for the stored SYN
    /// - RFC 5382 REQ-4 - no ICMP for a SYN held less than 6 s
    /// - NIST 800-53: SC-10 - held state ends with its lifetime
    fn expire_held(&self, k4: Key4, bib: &mut Bib, now: u64, all: bool, icmp: bool, spill: &mut HeldSlots) -> u64 {
        let Some(h) = self.held.as_deref() else { return u64::MAX };
        let Bib { held, sessions, .. } = bib;
        let Some(slots) = held.as_deref_mut() else { return u64::MAX };
        let mut next = u64::MAX;
        let mut gone = 0;
        let mut expired = 0;
        for s in slots.iter_mut().filter(|s| s.used()) {
            if s.expires_ms > now {
                if all {
                    *s = HeldSlot::default();
                    gone += 1;
                } else {
                    next = next.min(s.expires_ms);
                }
                continue;
            }
            if icmp && h.icmp_enabled() && !sessions.contains_key(&(s.remote, s.rport)) {
                h.push_expiry(expiry_of(k4, s));
            }
            *s = HeldSlot::default();
            gone += 1;
            expired += 1;
        }
        if next == u64::MAX {
            *spill = h.take_array(held);
        }
        h.release(gone);
        if expired > 0 {
            h.expired.fetch_add(expired, Ordering::Relaxed);
        }
        next
    }

    /// Live held SYNs on this node (gauge `plat_held_syns`).
    pub fn held_syn_count(&self) -> u64 {
        self.held.as_deref().map_or(0, |h| h.count.load(Ordering::Relaxed))
    }

    /// Allocated held-SYN slot arrays (never above `nat64.max_held_syns`).
    pub fn held_syn_arrays(&self) -> u64 {
        self.held.as_deref().map_or(0, |h| h.arrays.load(Ordering::Relaxed))
    }

    /// Held SYNs cleared without a match (cumulative).
    pub fn held_syn_expired_total(&self) -> u64 {
        self.held.as_deref().map_or(0, |h| h.expired.load(Ordering::Relaxed))
    }

    /// Expiry ICMPs dropped on a full ring (cumulative).
    pub fn held_syn_icmp_lost_total(&self) -> u64 {
        self.held.as_deref().map_or(0, |h| h.icmp_lost.load(Ordering::Relaxed))
    }

    /// Takes up to `out.len()` expired held SYNs to answer with ICMP Port
    /// Unreachable (only with `nat64.held_syn_unreachable`). Never blocks.
    pub fn drain_held_expiry(&self, out: &mut [HeldSynExpiry]) -> usize {
        self.held.as_deref().map_or(0, |h| h.drain(out))
    }

    /// The expiry ICMP is configured (workers drain the ring).
    #[inline]
    pub fn held_icmp_enabled(&self) -> bool {
        self.held.as_deref().is_some_and(HeldCtx::icmp_enabled)
    }

    /// Read-only form of the [`State::inbound`] filter decision: would a
    /// packet from `remote` to BIB `k4` be admitted? Nothing is created or
    /// refreshed (one `bib4` shard lock). `Err(NoBinding)` without a BIB,
    /// `Err(Filtered)` when filtering refuses the remote. Gates locally
    /// generated errors and reassembly for inbound packets.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-7 - no ICMP or reassembly for packets the filter
    ///   would drop (NIST-002, NIST-004, SEC-001, SEC-005)
    /// - RFC 4787 REQ-8 / RFC 6146 §3.5.1.2 - same rule as `inbound`
    pub fn filter_inbound(&self, k4: Key4, remote: (u32, u16)) -> Result<Key6, DropReason> {
        let now = self.clock.now_ms();
        let mut g = self.bib4.lock(&k4);
        let bib = g.get_mut(&k4).ok_or(DropReason::NoBinding)?;
        // A fast-path-only flow is live through the seen read-back (plan §5).
        if bib.sessions.get_mut(&remote).is_some_and(|s| self.live(s, now)) {
            return Ok(bib.k6);
        }
        let allowed = match self.filtering {
            Filtering::EndpointIndependent => true,
            Filtering::AddressDependent => bib.has_remote(remote.0),
            Filtering::AddressPortDependent => false,
        };
        if allowed { Ok(bib.k6) } else { Err(DropReason::Filtered) }
    }

    /// Read-only BIB lookup by pool address (for quoted packets in ICMP errors).
    pub fn lookup4(&self, k4: Key4) -> Option<Key6> {
        self.bib4.lock(&k4).get(&k4).map(|b| b.k6)
    }

    pub fn lookup6(&self, k6: Key6) -> Option<Key4> {
        self.bib6.lock(&k6).get(&k6).map(|m| m.k4)
    }

    /// BIB lookup by pool address that also requires a live session with
    /// `remote` (one `bib4` shard lock). `remote = None` checks the BIB only.
    /// Used to validate packets quoted in ICMP errors (RFC 6146 §3.5.3):
    /// `Err(NoBinding)` without a BIB, `Err(Filtered)` without the session.
    pub fn lookup4_session(&self, k4: Key4, remote: Option<(u32, u16)>) -> Result<Key6, DropReason> {
        let now = self.clock.now_ms();
        let mut g = self.bib4.lock(&k4);
        let bib = g.get_mut(&k4).ok_or(DropReason::NoBinding)?;
        match remote {
            None => Ok(bib.k6),
            // The seen read-back keeps PMTUD working for fast-path-only
            // flows (ICMPv4 Frag Needed is validated here, plan §5).
            Some(r) => {
                if bib.sessions.get_mut(&r).is_some_and(|s| self.live(s, now)) {
                    Ok(bib.k6)
                } else {
                    Err(DropReason::Filtered)
                }
            }
        }
    }

    /// Does BIB `k4` hold a live session with `remote`?
    pub fn has_session(&self, k4: Key4, remote: (u32, u16)) -> bool {
        self.lookup4_session(k4, Some(remote)).is_ok()
    }

    /// One full sweeper cycle: expire sessions and remove empty BIBs shard
    /// by shard, then release lingering empty blocks. Starts a new cycle
    /// (any cycle left unfinished by [`State::sweep_budget`] is abandoned
    /// and restarted) and has no time budget.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-10 (Network Disconnect) - idle sessions removed
    /// - RFC 6146 §3.5.4 - session and BIB lifetime
    pub fn sweep(&self) -> SweepStats {
        self.sweep_with(None)
    }

    /// [`State::sweep`] that also replicates BIB deletions, block releases
    /// and subscriber removals through `repl` (the sweeper's own ring).
    pub fn sweep_with(&self, repl: Option<&ReplProducer>) -> SweepStats {
        self.sweep_run(repl, None)
    }

    /// One sweeper pass of at most about `budget`: resumes the current
    /// cycle where the previous pass stopped and stops at the end of the
    /// cycle or after the first shard that ends past the budget
    /// (`SweepStats::complete == false`; the next pass resumes there).
    /// Every pass makes progress (at least one shard).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-5 - bounded sweeper work per pass and per lock
    ///   hold (POAM-012)
    /// - NIST 800-53: SC-10 - an entry is reclaimed by the first cycle
    ///   that starts after it is due; a cycle that fits the budget is one
    ///   pass, so reclamation lags expiry by at most one sweep interval
    ///   plus the pass (a resumed cycle is counted in
    ///   [`State::sweep_resumed_total`]). Data-plane lookups never use an
    ///   expired session (RFC-102), so the lag holds resources, not access.
    pub fn sweep_budget(&self, repl: Option<&ReplProducer>, budget: Duration) -> SweepStats {
        self.sweep_run(repl, Some(Instant::now() + budget))
    }

    /// Work units the sweeper processes per shard lock hold (see
    /// [`SWEEP_ENTRY_COST`]; also the keys copied per hold; default
    /// [`SWEEP_CHUNK`]; at least 1). For tuning and tests.
    pub fn set_sweep_chunk(&self, n: usize) {
        self.sweep_chunk.store(n.max(1), Ordering::Relaxed);
    }

    /// Sweeper passes that ran out of budget before the end of their cycle
    /// (cumulative).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SI-4, SC-10 - a sweeper that cannot keep up within
    ///   one interval is visible (`plat_sweep_resumed_total`)
    pub fn sweep_resumed_total(&self) -> u64 {
        self.sweep_resumed.load(Ordering::Relaxed)
    }

    /// The sweeper pass. Lock order: each `bib4` shard alone (chunks), then
    /// dead BIBs `bib6 → bib4` (released) and `subs` for the port; then
    /// each `subs` shard alone (`→ aggs`).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-5 - a shard whose due hint is in the future is
    ///   skipped without taking its lock; a visited shard is walked in
    ///   chunks of `sweep_chunk` work units, releasing the lock between
    ///   chunks, so a worker waits at most one chunk (POAM-012 closed)
    /// - NIST 800-53: SC-10 - see [`State::sweep_budget`]
    fn sweep_run(&self, repl: Option<&ReplProducer>, deadline: Option<Instant>) -> SweepStats {
        let mut guard = self.sweep_cur.lock();
        let cur = &mut *guard;
        if deadline.is_none() {
            cur.unit = 0;
        }
        let now = self.clock.now_ms();
        let mut st = SweepStats::default();
        self.pool.promote(now);
        let chunk = self.sweep_chunk.load(Ordering::Relaxed).max(1);
        let (n4, ns) = (self.bib4.shard_count(), self.subs.shard_count());
        let mut first = true;
        while cur.unit < n4 + ns {
            if !first && deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
            first = false;
            if cur.unit < n4 {
                self.sweep_bib_shard(cur.unit, now, chunk, cur, &mut st, repl);
            } else {
                self.sweep_sub_shard(cur.unit - n4, now, chunk, cur, &mut st, repl);
            }
            cur.unit += 1;
        }
        st.complete = cur.unit >= n4 + ns;
        if st.complete {
            cur.unit = 0;
        } else {
            self.sweep_resumed.fetch_add(1, Ordering::Relaxed);
        }
        // PERF-302: skip the shared-line RMW on the common no-deferral pass.
        if st.releases_deferred != 0 {
            self.releases_deferred.fetch_add(st.releases_deferred, Ordering::Relaxed);
        }
        st
    }

    /// Sweeps `bib4` shard `i` if its due hint has passed.
    ///
    /// The first hold walks the table in place, in table order, and resets
    /// the hint to "never" (a BIB or session inserted later lowers it
    /// again). A shard that does not fit one hold continues from a key
    /// snapshot of the rest ([`snapshot_keys`]), processed by key, one
    /// bounded hold at a time. Every visited BIB that stays lowers the hint
    /// to its own next due time, so nothing is lost from the hint across
    /// lock releases. Dead BIBs are removed after the walk (`bib6 → bib4`).
    fn sweep_bib_shard(
        &self,
        i: usize,
        now: u64,
        chunk: usize,
        cur: &mut SweepCursor,
        st: &mut SweepStats,
        repl: Option<&ReplProducer>,
    ) {
        let Some(due) = self.bib4.due_index(i) else { return };
        if due.load(Ordering::Relaxed) > now {
            st.shards_skipped += 1;
            return;
        }
        st.shards_visited += 1;
        let n4 = self.bib4.shard_count();
        let SweepCursor { keys4, dead, start: starts, spill, .. } = cur;
        starts.resize(n4 + self.subs.shard_count(), 0);
        keys4.clear();
        let rest = {
            let mut g = self.bib4.lock_index(i);
            let mut h = Hold::start(chunk);
            due.store(u64::MAX, Ordering::Relaxed);
            let start = starts.get(i).copied().filter(|&p| p < g.len()).unwrap_or(0);
            let mut next = u64::MAX;
            let mut n = 0;
            let mut more = false;
            for (k4, bib) in g.iter_mut().skip(start) {
                if h.full() {
                    more = true;
                    break;
                }
                n += 1;
                h.add(SWEEP_ENTRY_COST + bib.sessions.len());
                let r0 = st.mirror_retired;
                next = next.min(self.sweep_bib(*k4, bib, (now, repl), st, dead, spill));
                h.charge(SWEEP_RETIRE_COST * (st.mirror_retired - r0) as usize);
            }
            lower_due(due, next);
            let removals = self.bib4.removals_index(i).unwrap_or(0);
            let rest = (more || start > 0).then(|| Resume::after(&g, removals, start, n));
            st.note_hold(h.t);
            #[cfg(feature = "hold-probe")]
            crate::probe::record(crate::probe::Holder::Sweeper, h.t.elapsed().as_nanos() as u64);
            drop(g);
            spill.clear();
            rest
        };
        if let Some(from) = rest {
            let stop = snapshot_keys(&self.bib4, i, chunk, now, from, keys4, st);
            if let Some(slot) = starts.get_mut(i) {
                *slot = stop.unwrap_or(from.start);
            }
            let mut pos = 0;
            while pos < keys4.len() {
                let mut g = self.bib4.lock_index(i);
                let mut h = Hold::start(chunk);
                let mut next = u64::MAX;
                while !h.full()
                    && let Some(k4) = keys4.get(pos)
                {
                    pos += 1;
                    let Some(bib) = g.get_mut(k4) else { continue };
                    h.add(SWEEP_ENTRY_COST + bib.sessions.len());
                    let r0 = st.mirror_retired;
                    next = next.min(self.sweep_bib(*k4, bib, (now, repl), st, dead, spill));
                    h.charge(SWEEP_RETIRE_COST * (st.mirror_retired - r0) as usize);
                }
                lower_due(due, next);
                st.note_hold(h.t);
                #[cfg(feature = "hold-probe")]
                crate::probe::record(crate::probe::Holder::Sweeper, h.t.elapsed().as_nanos() as u64);
                drop(g);
                spill.clear();
            }
        }
        self.remove_dead(dead, st, repl);
    }

    /// Expires `bib`'s sessions and marks it empty or dead. Returns the
    /// next time it needs the sweeper (`u64::MAX`: never, or queued in
    /// `dead`).
    /// An emptied held-SYN array is pushed to `spill` (dropped by the
    /// caller after the shard guard; the Vec keeps its capacity).
    /// `at = (now, the sweeper's ring)` (re-hints of mirrored UDP flows).
    fn sweep_bib(
        &self,
        k4: Key4,
        bib: &mut Bib,
        at: (u64, Option<&ReplProducer>),
        st: &mut SweepStats,
        dead: &mut Vec<(Key4, Key6)>,
        spill: &mut Vec<HeldBox>,
    ) -> u64 {
        let (now, repl) = at;
        let held_next = if bib.held.is_some() {
            let mut one = None;
            let next = self.expire_held(k4, bib, now, false, true, &mut one);
            spill.extend(one);
            next
        } else {
            u64::MAX
        };
        self.sweep_bib_sessions(k4, bib, now, st, dead, repl).min(held_next)
    }

    /// The session part of [`State::sweep_bib`]. Held SYNs do not keep a
    /// BIB alive (no port-block pinning by unsolicited SYNs).
    fn sweep_bib_sessions(
        &self,
        k4: Key4,
        bib: &mut Bib,
        now: u64,
        st: &mut SweepStats,
        dead: &mut Vec<(Key4, Key6)>,
        repl: Option<&ReplProducer>,
    ) -> u64 {
        let before = bib.sessions.len();
        let mut next = u64::MAX;
        let Bib { sessions, remotes, k6, .. } = bib;
        let k6 = *k6;
        let mut retired = 0;
        sessions.retain(|&remote, s| {
            // A mirrored session is revalidated or retired inside this hold
            // (plan §5); without a mirror `slot` is always NO_SLOT.
            let keep = self.live(s, now);
            if keep {
                // A mirrored UDP flow is not seen by the slow path: its
                // re-hint comes from here, after the seen read-back.
                if s.uf == U_LIVE && s.slot != NO_SLOT {
                    self.udp_rehint_mirrored(repl, k4, remote, s, now);
                }
                next = next.min(s.expires_ms);
            } else {
                forget_remote(remotes, remote.0);
                if s.slot != NO_SLOT {
                    self.mirror_retire(k4, k6, remote, s.slot);
                    retired += 1;
                }
            }
            keep
        });
        st.mirror_retired += retired;
        let gone = (before - bib.sessions.len()) as u64;
        if gone > 0 {
            self.sessions.fetch_sub(gone, Ordering::Relaxed);
            bib.sub_sessions.fetch_sub(gone as u32, Ordering::Relaxed);
            st.sessions_expired += gone;
        }
        if !bib.sessions.is_empty() {
            return next;
        }
        match bib.empty_since {
            None => {
                bib.empty_since = Some(now);
                (now + BIB_GRACE_MS).max(bib.adopt_until_ms)
            }
            // A session inserted before the removal lowers the hint again.
            // An imported BIB of a slice still being adopted is kept, as
            // its blocks are (`sweep_sub`).
            Some(t) if now.saturating_sub(t) >= BIB_GRACE_MS && bib.adopt_until_ms <= now => {
                if self.pool.index(k4.addr).is_some_and(|i| self.adopting_idx(i)) {
                    return now + ADOPTING_RECHECK_MS;
                }
                dead.push((k4, bib.k6));
                u64::MAX
            }
            Some(t) => (t + BIB_GRACE_MS).max(bib.adopt_until_ms),
        }
    }

    /// Removes the BIBs in `dead` that are still empty (`bib6 → bib4`,
    /// released) and returns their ports (`subs`).
    fn remove_dead(&self, dead: &mut Vec<(Key4, Key6)>, st: &mut SweepStats, repl: Option<&ReplProducer>) {
        for (k4, k6) in dead.drain(..) {
            let removed = {
                let mut g6 = self.bib6.lock(&k6);
                let mut g4 = self.bib4.lock(&k4);
                let still_dead = g4.get(&k4).is_some_and(|b| b.sessions.is_empty() && b.empty_since.is_some());
                if still_dead {
                    g6.remove(&k6);
                    self.bib4.note_removal(&k4);
                    g4.remove(&k4)
                } else {
                    None
                }
            };
            if let Some(mut bib) = removed {
                // Held SYNs end with their BIB (outside the shard locks):
                // ICMP, if enabled, only for those past their lifetime.
                if bib.held.is_some() {
                    let mut spill = None;
                    self.expire_held(k4, &mut bib, self.clock.now_ms(), true, true, &mut spill);
                }
                if self.audit_mode == AuditMode::Session {
                    let wall = Clock::wall_us();
                    self.audit.emit(Event::BibDelete {
                        ts_us: wall,
                        proto: k6.proto,
                        v6: k6.addr,
                        v6_port: k6.port,
                        v4: k4.addr,
                        v4_port: k4.port,
                        held_secs: (wall.saturating_sub(bib.created_wall_us) / 1_000_000) as u32,
                    });
                }
                self.free_port(bib.sub, k4);
                self.repl(
                    repl,
                    ReplRecord::BibDelete {
                        slice: self.slice_of_addr(k4.addr),
                        proto: k4.proto,
                        v4: k4.addr,
                        port4: k4.port,
                    },
                );
                st.bibs_removed += 1;
            }
        }
    }

    /// Sweeps `subs` shard `i` if its due hint has passed (same in-place
    /// first hold and snapshot fallback as [`State::sweep_bib_shard`]).
    fn sweep_sub_shard(
        &self,
        i: usize,
        now: u64,
        chunk: usize,
        cur: &mut SweepCursor,
        st: &mut SweepStats,
        repl: Option<&ReplProducer>,
    ) {
        let Some(due) = self.subs.due_index(i) else { return };
        if due.load(Ordering::Relaxed) > now {
            st.shards_skipped += 1;
            return;
        }
        st.shards_visited += 1;
        let slot = self.bib4.shard_count() + i;
        let SweepCursor { subs: keys, gone, start: starts, .. } = cur;
        starts.resize(slot - i + self.subs.shard_count(), 0);
        keys.clear();
        let rest = {
            let mut g = self.subs.lock_index(i);
            let mut h = Hold::start(chunk);
            due.store(u64::MAX, Ordering::Relaxed);
            let start = starts.get(slot).copied().filter(|&p| p < g.len()).unwrap_or(0);
            let mut next = u64::MAX;
            let mut n = 0;
            let mut more = false;
            gone.clear();
            for (sub, s) in g.iter_mut().skip(start) {
                if h.full() {
                    more = true;
                    break;
                }
                n += 1;
                h.add(SWEEP_ENTRY_COST + s.blocks.len());
                let (keep, d) = self.sweep_sub(*sub, s, now, st, repl);
                if keep {
                    next = next.min(d);
                } else {
                    gone.push(*sub);
                }
            }
            // Removing visited entries (all at or after `start`) only moves
            // the unvisited ones down by as many positions.
            n -= gone.len();
            for sub in gone.drain(..) {
                g.remove(&sub);
                self.subs.note_removal_index(i);
                self.sub_gone(sub, repl);
            }
            lower_due(due, next);
            let removals = self.subs.removals_index(i).unwrap_or(0);
            let rest = (more || start > 0).then(|| Resume::after(&g, removals, start, n));
            st.note_hold(h.t);
            rest
        };
        let Some(from) = rest else { return };
        let stop = snapshot_keys(&self.subs, i, chunk, now, from, keys, st);
        if let Some(s) = starts.get_mut(slot) {
            *s = stop.unwrap_or(from.start);
        }
        let mut pos = 0;
        while pos < keys.len() {
            let mut g = self.subs.lock_index(i);
            let mut h = Hold::start(chunk);
            let mut next = u64::MAX;
            while !h.full()
                && let Some(&sub) = keys.get(pos)
            {
                pos += 1;
                let Some(s) = g.get_mut(&sub) else { continue };
                h.add(SWEEP_ENTRY_COST + s.blocks.len());
                let (keep, d) = self.sweep_sub(sub, s, now, st, repl);
                if keep {
                    next = next.min(d);
                } else {
                    g.remove(&sub);
                    self.subs.note_removal_index(i);
                    self.sub_gone(sub, repl);
                }
            }
            lower_due(due, next);
            st.note_hold(h.t);
        }
    }

    /// Accounting for a subscriber entry the sweeper removed (its `subs`
    /// shard held; `aggs` is a leaf).
    fn sub_gone(&self, sub: u128, repl: Option<&ReplProducer>) {
        self.sub_count.fetch_sub(1, Ordering::Relaxed);
        self.agg_release(sub);
        self.repl(repl, ReplRecord::SubGone { sub });
    }

    /// Releases `s`'s lingering empty blocks. Returns whether the
    /// subscriber stays and when it next needs the sweeper.
    fn sweep_sub(
        &self,
        sub: u128,
        s: &mut Subscriber,
        now: u64,
        st: &mut SweepStats,
        repl: Option<&ReplProducer>,
    ) -> (bool, u64) {
        let mut next = u64::MAX;
        s.blocks.retain_mut(|b| {
            let Some(t) = b.empty_since.filter(|_| b.in_use == 0) else { return true };
            if now.saturating_sub(t) < BLOCK_LINGER_MS {
                next = next.min(t + BLOCK_LINGER_MS);
                return true;
            }
            // COMPLIANCE MAPPING:
            // - NIST 800-53: AU-12, SC-24 - an imported block of a slice
            //   still being adopted is kept: its adopt record may not be
            //   queued yet (the log phase can wait for audit room), so a
            //   release now would precede it; the adoption or its abandon
            //   owns the block until the slice is Active. In mode
            //   `forward` a fenced slice's block is kept too: the release
            //   (or the regain) owns it, and a subscriber removed here
            //   would look new and get a second home.
            if self.adopting_idx(b.r.addr_idx) || self.fenced_forward(b.r.addr_idx) {
                next = next.min(now + ADOPTING_RECHECK_MS);
                return true;
            }
            let wall = Clock::wall_us();
            let lo = self.pool.port_lo(b.r);
            // COMPLIANCE MAPPING:
            // - NIST 800-53: AU-12, AU-10 - a block returns to the pool
            //   only after its release record is queued; otherwise it
            //   stays with this subscriber and is retried next pass,
            //   so attribution windows never overlap in the queued
            //   record stream. A record lost after queuing (file
            //   down, crash in the flush window) shows as a sequence
            //   gap and `audit_output_failure` (AU-5).
            // - NIST 800-53: AU-5, SI-4 - `try_emit`: a deferred
            //   release is retried; a full queue is never counted as
            //   lost (NIST-201), and a disconnected sink (logger
            //   stopped) counts the abandoned record exactly once
            //   per quarantined block (NIST-401).
            let outcome = self.audit.try_emit(Event::PortBlockRelease {
                ts_us: wall,
                sub,
                sub_len: self.sub_len,
                v4: self.pool.addr(b.r.addr_idx),
                port_lo: lo,
                port_hi: lo + (self.pool.block_size() - 1),
                held_secs: (wall.saturating_sub(b.wall_us) / 1_000_000) as u32,
                reason: None,
            });
            match outcome {
                TryEmit::Queued => {}
                TryEmit::Full => {
                    st.releases_deferred += 1;
                    next = now;
                    return true;
                }
                TryEmit::Disconnected => {
                    if !b.loss_counted {
                        b.loss_counted = true;
                        self.audit.count_lost();
                    }
                    st.releases_deferred += 1;
                    next = now;
                    return true;
                }
            }
            self.pool.release(b.r, now);
            if let Some(slice) = self.pool.slice_of_idx(b.r.addr_idx) {
                let block = self.wire_block(b.r);
                self.repl(repl, ReplRecord::BlockRelease { slice, sub, block });
            }
            st.blocks_released += 1;
            false
        });
        let keep = !s.blocks.is_empty() || s.sessions.load(Ordering::Relaxed) > 0;
        if keep && s.blocks.is_empty() {
            // Sessions still counted without a block: look again next pass.
            next = now;
        }
        (keep, next)
    }

    /// Port-block releases deferred since start because the release record
    /// could not be queued (cumulative over sweeper passes).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SI-4, AU-5 - makes a quarantine that drains the pool
    ///   visible as such (SEC-302)
    pub fn releases_deferred_total(&self) -> u64 {
        self.releases_deferred.load(Ordering::Relaxed)
    }
}

/// Resume point of [`State::export_slice`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportCursor {
    /// 0: port blocks (`subs`), 1: BIBs (`bib4`).
    phase: u8,
    shard: usize,
}

/// Context of a takeover, for the audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdoptMeta {
    pub epoch: u64,
    pub prev_owner: Option<MemberId>,
    pub reason: AcquireReason,
}

/// Result of [`State::adopt_slice`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AdoptStats {
    pub blocks_adopted: u32,
    pub bibs_adopted: u64,
    /// Held back for `takeover_quarantine_secs` (reserved but unseen,
    /// unknown with an incomplete shadow, or over a subscriber limit).
    pub blocks_held: u32,
    /// Finishing the previous owner's cool-down.
    pub blocks_cooling: u32,
    /// Replicated records that did not fit the slice or conflicted.
    pub rejected: u32,
    /// Stale local state of the slice released first.
    pub stale: ReleaseStats,
    /// Hinted TCP sessions restored as `Pickup` (metrics only, no audit
    /// field: `plat_cluster_sessions_restored_total`).
    pub sessions_restored: u64,
    /// Hinted sessions not restored, by reason.
    pub sessions_refused: RestoreRefused,
    /// Hinted UDP sessions restored (`session_hints = "tcp_udp"`, metrics
    /// only: `plat_cluster_sessions_restored_total{proto="udp"}`).
    pub udp_sessions_restored: u64,
    /// Hinted UDP sessions not restored, by reason (`aged`: older than
    /// `2 × udp_secs + 10 s`).
    pub udp_sessions_refused: RestoreRefused,
}

/// Why a hinted session was not restored
/// (`plat_cluster_session_restore_refused_total{reason}`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RestoreRefused {
    pub session_limit: u64,
    pub subscriber_limit: u64,
    /// The remote fails the outbound destination policy.
    pub policy: u64,
    /// The BIB already had a session with the remote.
    pub duplicate: u64,
    /// The hint was learned more than TCP_EST ago (SEC-001): not restored,
    /// and pickup stays allowed on its BIB.
    pub aged: u64,
}

impl RestoreRefused {
    pub fn total(&self) -> u64 {
        self.session_limit + self.subscriber_limit + self.policy + self.duplicate + self.aged
    }
}

/// Why [`State::adopt_slice`] did not activate the slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdoptError {
    /// Legacy (unsliced) engine.
    NotSliced,
    /// Slice id out of range.
    BadSlice,
    /// The slice is already Active.
    Active,
    /// `refuse_new_bindings` and the audit queue cannot take every acquire
    /// and adopt record: the slice stays Adopting; retry later.
    AuditUnavailable,
    /// The slice left `Adopting` under the cursor, or the cursor is being
    /// abandoned: abandon it ([`State::adopt_abandon`]).
    Interrupted,
    /// A [`Release`] of the slice is in progress: adopt after it is done.
    Releasing,
}

/// [`State::try_set_slice_state`] refused to set the slice Active: a
/// [`Release`] of it is in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SliceReleasing(pub SliceId);

/// Result of [`State::release_slice`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseStats {
    pub bibs_removed: u64,
    pub sessions_removed: u64,
    pub blocks_released: u64,
    pub subscribers_removed: u64,
}

/// Cluster control API (HA). Called by platd's control and replicator
/// threads, never by workers. Every method is a no-op (or empty) on a
/// legacy engine.
impl State {
    pub fn is_cluster(&self) -> bool {
        self.cluster.is_some()
    }

    pub fn slice_map(&self) -> Option<&SliceMap> {
        self.cluster.as_ref().map(|c| &c.slices)
    }

    pub fn directory(&self) -> Option<&Arc<Directory>> {
        self.cluster.as_ref().map(|c| &c.directory)
    }

    pub fn slice_state(&self, s: SliceId) -> Option<SliceState> {
        self.pool.slice_state(s)
    }

    /// The owner of every slice in the view just adopted (`owners[s]`;
    /// missing or `None`: unknown). Steering mode `forward` resolves every
    /// home through it. Call it once per adopted view, before the first
    /// [`State::release_step`] and [`State::adopt_begin`] of that view.
    /// O(slices), one slice mutex at a time, any mode.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: CP-10, SC-5(2) - one update re-targets every
    ///   subscriber of a moved slice
    pub fn set_slice_owners(&self, owners: &[Option<MemberId>]) {
        let Some(c) = self.cluster.as_deref() else { return };
        for (i, o) in c.owners.iter().enumerate() {
            let owner = owners.get(i).copied().flatten();
            o.store(owner.unwrap_or(NO_OWNER), Ordering::Relaxed);
            self.pool.set_slice_own(i as SliceId, owner == Some(c.self_id));
        }
        c.owners_at_ms.store(self.clock.now_ms(), Ordering::Relaxed);
    }

    /// Sets a slice's ownership state directly (e.g. re-activating a slice
    /// regained with an unbroken view chain). Use [`State::adopt_slice`]
    /// for a takeover and [`State::fence_slice`] to stop serving. Returns
    /// the previous state; `Err` (nothing changed) when `st` is Active and
    /// a [`Release`] of the slice is in progress.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-24 - a slice being released is never set Active
    pub fn try_set_slice_state(&self, s: SliceId, st: SliceState) -> Result<Option<SliceState>, SliceReleasing> {
        if st == SliceState::Active && self.slice_releasing(s) {
            return Err(SliceReleasing(s));
        }
        Ok(self.pool.set_slice_state(s, st))
    }

    /// [`State::try_set_slice_state`]; a refusal is a caller bug (debug
    /// assertion) and returns the current state.
    pub fn set_slice_state(&self, s: SliceId, st: SliceState) -> Option<SliceState> {
        self.try_set_slice_state(s, st).unwrap_or_else(|e| {
            debug_assert!(false, "slice {} set Active while releasing", e.0);
            self.pool.slice_state(s)
        })
    }

    /// Stops translating and allocating for slice `s` at once; state is
    /// kept. Returns the previous state.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-24 - lease lost: fail in a known state
    pub fn fence_slice(&self, s: SliceId) -> Option<SliceState> {
        self.pool.set_slice_state(s, SliceState::Fenced)
    }

    fn block_ref(&self, s: SliceId, w: WireBlock) -> Option<BlockRef> {
        let idx = self.pool.index(w.addr)?;
        (self.pool.slice_of_idx(idx) == Some(s) && w.block < self.pool.blocks_per_addr())
            .then_some(BlockRef { addr_idx: idx, block: w.block })
    }

    /// Pool index `idx` is in a slice being adopted (sweeper only).
    fn adopting_idx(&self, idx: u32) -> bool {
        self.pool.slice_of_idx(idx).and_then(|s| self.pool.slice_state(s)) == Some(SliceState::Adopting)
    }

    /// Pool index `idx` is in a fenced slice in mode `forward` (sweeper only).
    fn fenced_forward(&self, idx: u32) -> bool {
        self.forwards()
            && self.pool.slice_of_idx(idx).and_then(|s| self.pool.slice_state(s)) == Some(SliceState::Fenced)
    }

    fn in_slice(&self, s: SliceId, a: u32) -> bool {
        self.pool.index(a).and_then(|i| self.pool.slice_of_idx(i)) == Some(s)
    }

    /// Local subscribers with the slice of their first block in an Active
    /// slice, from subscriber shard `shard` on, until `out` holds at least
    /// `max` entries. Returns the next shard to walk (`None`: done). Off
    /// the packet path: the replicator re-announces homes in chunks after
    /// a peer link comes up or a slice is acquired (B-9).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: AU-10, SC-7 - peers relearn every home after a
    ///   restart or takeover, so a mis-steered subscriber is refused
    ///   (`missteered`) instead of being given a second home
    pub fn local_homes(&self, shard: usize, max: usize, out: &mut Vec<(u128, SliceId)>) -> Option<usize> {
        let mut i = shard;
        while i < self.subs.shard_count() {
            {
                let g = self.subs.lock_index(i);
                for (sub, sx) in g.iter() {
                    let first = sx.blocks.iter().find(|b| self.pool.idx_active(b.r.addr_idx));
                    if let Some(slice) = first.and_then(|b| self.pool.slice_of_idx(b.r.addr_idx)) {
                        out.push((*sub, slice));
                    }
                }
            }
            i += 1;
            if out.len() >= max {
                break;
            }
        }
        (i < self.subs.shard_count()).then_some(i)
    }

    /// Blocks to reserve with the backup (top-up to `reserve_ahead_blocks`);
    /// the replicator sends them as `Reserve` and calls
    /// [`State::reserve_acked`] on the backup's `Ack`.
    pub fn reserve_topup(&self, s: SliceId) -> Vec<WireBlock> {
        self.pool.reserve_take(s).into_iter().map(|r| self.wire_block(r)).collect()
    }

    pub fn reserve_acked(&self, s: SliceId, blocks: &[WireBlock]) -> usize {
        let refs: Vec<BlockRef> = blocks.iter().filter_map(|w| self.block_ref(s, *w)).collect();
        self.pool.reserve_confirm(s, &refs)
    }

    /// Drops every reservation of `s` (backup changed or lost).
    pub fn reserve_reset(&self, s: SliceId) {
        self.pool.reserve_reset(s)
    }

    pub fn reserve_deficit(&self, s: SliceId) -> usize {
        self.pool.reserve_deficit(s)
    }

    /// While `on`, slice `s` hands out only reserved blocks (set while an
    /// in-sync backup exists; clear when none does).
    pub fn set_reserve_required(&self, s: SliceId, on: bool) {
        self.pool.set_reserve_required(s, on)
    }

    /// Snapshot of slice `s` for a backup: port blocks, then BIBs, each TCP
    /// BIB followed by up to [`crate::repl::MAX_HINTS`] `Sess` records of its
    /// ESTABLISHED sessions when session hints are on (FIN states and
    /// `Pickup` are not exported, so an unconfirmed or closing flow is not
    /// revived on a third node); with `"tcp_udp"` each UDP BIB is followed
    /// by up to [`crate::repl::MAX_HINTS`] of its hinted live sessions
    /// (not one-shot flows, not unconfirmed restores). Walks
    /// whole shards (one lock at a time) until at least `budget` records
    /// are collected; returns the cursor to resume from, or `None` when
    /// done. Concurrent changes reach the backup through the rings, which
    /// it applies idempotently after the snapshot.
    pub fn export_slice(
        &self,
        s: SliceId,
        cursor: ExportCursor,
        budget: usize,
    ) -> (Vec<SnapRecord>, Option<ExportCursor>) {
        let mut out = Vec::new();
        let mut cur = cursor;
        let Some(c) = self.cluster.as_deref() else { return (out, None) };
        let hints = c.session_hints;
        let udp_hints = c.udp_hints;
        let now = self.clock.now_ms();
        loop {
            if out.len() >= budget.max(1) {
                return (out, Some(cur));
            }
            match cur.phase {
                0 if cur.shard >= self.subs.shard_count() => cur = ExportCursor { phase: 1, shard: 0 },
                0 => {
                    let g = self.subs.lock_index(cur.shard);
                    for (sub, sx) in g.iter() {
                        for b in sx.blocks.iter().filter(|b| self.pool.slice_of_idx(b.r.addr_idx) == Some(s)) {
                            let block = self.wire_block(b.r);
                            out.push(SnapRecord::Block { sub: *sub, block, alloc_wall_us: b.wall_us });
                        }
                    }
                    cur.shard += 1;
                }
                1 if cur.shard < self.bib4.shard_count() => {
                    let g = self.bib4.lock_index(cur.shard);
                    for (k4, b) in g.iter().filter(|(k4, _)| self.in_slice(s, k4.addr)) {
                        out.push(SnapRecord::Bib(WireBib {
                            sub: b.sub,
                            proto: k4.proto,
                            v6: b.k6.addr,
                            port6: b.k6.port,
                            v4: k4.addr,
                            port4: k4.port,
                            created_wall_us: b.created_wall_us,
                        }));
                        export_bib_hints(k4, b, hints, udp_hints, now, &mut out);
                    }
                    cur.shard += 1;
                }
                _ => return (out, None),
            }
        }
    }

    /// Gives up slice `s` in one call (tests, bench; platd steps a
    /// [`Release`] instead, see `release.rs`): fences it, removes its BIBs
    /// and sessions, and releases its port blocks (each with a
    /// `nat_port_block_release` record, `plat.release_reason = reason`),
    /// then frees the slice's blocks for whichever node owns it next and
    /// leaves it Inactive. A slice being adopted or already being released
    /// is not touched.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: AU-12, AU-10 - a handover ends every block's
    ///   attribution interval on this node with a release record
    ///   (POAM-009 closed for handover)
    pub fn release_slice(&self, s: SliceId, reason: Option<BlockReleaseReason>) -> ReleaseStats {
        match self.release_begin(s, reason) {
            Some(mut r) => self.release_all(&mut r),
            None => ReleaseStats::default(),
        }
    }

    /// Takes over slice `s` from replicated state in one call (tests,
    /// bench; platd steps an [`Adoption`] instead, see `adopt.rs`): imports
    /// the blocks and BIBs (no sessions) into the not-yet-Active slice,
    /// holds back blocks whose fate is unknown, queues
    /// `cluster_slice_acquire` and one `nat_port_block_adopt` per adopted
    /// block, and only then sets the slice Active. A call refused with
    /// `AuditUnavailable` keeps its cursor; the next call for `s` resumes
    /// it (its `input` is then not used).
    ///
    /// Blocks reserved with the backup but never seen allocated, blocks
    /// over a subscriber limit, and (with `hold_unknown`) every block not
    /// adopted are held for `takeover_quarantine_secs`; blocks the previous
    /// owner released recently finish their cool-down. Imported BIBs are
    /// kept without sessions until `adopt_until_ms` (TCP: the pickup
    /// window; UDP/ICMP: one idle timeout).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: AU-12, AU-5 - takeover is logged before use: the slice
    ///   is not Active until every record is queued; under
    ///   `refuse_new_bindings` an audit queue without room for all of them
    ///   leaves the slice Adopting (`AdoptError::AuditUnavailable`, retry)
    /// - NIST 800-53: AU-10, CP-10 - attribution continuity: the same
    ///   subscriber keeps the same blocks and mappings
    /// - RFC 6146 §3.5.1.1 - endpoint-independent mapping kept across takeover
    /// - RFC 6888 REQ-8, RFC 7422 - no block of unknown attribution is
    ///   reused before the hold-back ends
    pub fn adopt_slice(&self, s: SliceId, input: &AdoptInput, meta: AdoptMeta) -> Result<AdoptStats, AdoptError> {
        let Some(c) = &self.cluster else { return Err(AdoptError::NotSliced) };
        let stashed = c.adopt_stash.lock().remove(&s);
        let mut a = match stashed {
            Some(mut a) if self.pool.slice_state(s) == Some(SliceState::Adopting) => {
                a.rebase(meta);
                a
            }
            _ => self.adopt_begin(s, AdoptSource::Input(input.clone()), meta)?,
        };
        loop {
            match self.adopt_run(&mut a, &mut Budget::new(None, ADOPT_STEP_MAX_ITEMS)) {
                Ok(Step::More) => {}
                Ok(Step::Done(st)) => return Ok(st),
                Err(AdoptError::AuditUnavailable) => {
                    c.adopt_stash.lock().insert(s, a);
                    return Err(AdoptError::AuditUnavailable);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Queues one adoption record. Under `refuse_new_bindings` a full
    /// queue is retryable (`try_emit`, not counted as lost) and refuses the
    /// adoption; otherwise the record is emitted (lost and counted when
    /// full) and adoption goes on.
    fn adopt_emit(&self, ev: Event) -> bool {
        if !self.refuse_on_overflow {
            self.audit.emit(ev);
            return true;
        }
        match self.audit.try_emit(ev) {
            TryEmit::Queued => true,
            TryEmit::Full => false,
            TryEmit::Disconnected => {
                self.audit.count_lost();
                false
            }
        }
    }
}

/// Appends the `Sess` records exported after one BIB in a slice snapshot:
/// up to [`crate::repl::MAX_HINTS`] ESTABLISHED TCP sessions (hints on), or
/// up to as many hinted live UDP sessions (`"tcp_udp"`; one-shot and
/// unconfirmed restored flows are not exported).
fn export_bib_hints(k4: &Key4, b: &Bib, hints: bool, udp_hints: bool, now: u64, out: &mut Vec<SnapRecord>) {
    if k4.port == 0 {
        return;
    }
    let tcp = hints && k4.proto == proto::TCP;
    let udp = udp_hints && k4.proto == proto::UDP;
    if !tcp && !udp {
        return;
    }
    let pick = b.sessions.iter().filter(|(r, x)| {
        r.0 != 0
            && r.1 != 0
            && if tcp {
                x.tcp == Some(TcpState::Established)
            } else {
                x.uf == U_LIVE && (x.expires_ms > now || x.slot != NO_SLOT)
            }
    });
    for (r, _) in pick.take(crate::repl::MAX_HINTS) {
        out.push(SnapRecord::Sess(WireHint { proto: k4.proto, v4: k4.addr, port4: k4.port, raddr: r.0, rport: r.1 }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// POAM-012: a key snapshot resumes by position across holds and stops
    /// (shard due again now, stop position returned) when an entry was
    /// removed or the table rebuilt between holds, since an unread key may
    /// then sit behind the position.
    #[test]
    fn snapshot_keys_resume_and_shape_change() {
        let t: Sharded<u32, ()> = Sharded::new(1);
        let mut g = t.lock_index(0);
        for k in 0..100 {
            g.insert(k, ());
        }
        let from = Resume::after(&g, t.removals_index(0).unwrap(), 0, 10);
        drop(g);
        let mut st = SweepStats::default();
        let mut out = Vec::new();
        let due = t.due_index(0).unwrap();
        due.store(u64::MAX, Ordering::Relaxed);
        // Pieces of 8 keys, from position 10: the other 90 keys.
        assert_eq!(snapshot_keys(&t, 0, 1, 5, from, &mut out, &mut st), None);
        assert_eq!(out.len(), 90);
        assert!(st.holds >= 90 / 8);
        assert_eq!(due.load(Ordering::Relaxed), u64::MAX);
        let mut all: Vec<u32> = t.lock_index(0).keys().take(10).copied().collect();
        all.extend(&out);
        all.sort_unstable();
        assert_eq!(all, (0..100).collect::<Vec<_>>());
        // An entry removed since the caller's hold: stop, due now.
        let mut g = t.lock_index(0);
        g.remove(&0);
        t.note_removal_index(0);
        drop(g);
        assert_eq!(snapshot_keys(&t, 0, 1, 5, from, &mut out, &mut st), Some(10));
        assert!(out.is_empty());
        assert_eq!(due.load(Ordering::Relaxed), 5);
    }

    /// SEC-002: a removal followed by an insert leaves the length and
    /// capacity unchanged but may still move an unread key behind the
    /// position; the removal generation catches it.
    #[test]
    fn snapshot_keys_detects_remove_then_insert() {
        let t: Sharded<u32, ()> = Sharded::new(1);
        let mut g = t.lock_index(0);
        for k in 0..100 {
            g.insert(k, ());
        }
        let from = Resume::after(&g, t.removals_index(0).unwrap(), 0, 10);
        let first = *g.keys().next().unwrap();
        g.remove(&first);
        t.note_removal_index(0);
        g.insert(1000, ());
        assert_eq!(g.len(), from.len);
        // Same shape as far as length and capacity can tell.
        let from = Resume { cap: g.capacity(), ..from };
        drop(g);
        let (mut st, mut out) = (SweepStats::default(), Vec::new());
        t.due_index(0).unwrap().store(u64::MAX, Ordering::Relaxed);
        assert_eq!(snapshot_keys(&t, 0, 1, 5, from, &mut out, &mut st), Some(10));
        assert_eq!(t.due_index(0).unwrap().load(Ordering::Relaxed), 5);
    }

    /// PERF-2: a walk starting mid-table wraps around and copies every key
    /// not visited in place, including keys shifted by concurrent inserts.
    #[test]
    fn snapshot_keys_wraps_from_start() {
        let t: Sharded<u32, ()> = Sharded::new(1);
        let mut g = t.lock_index(0);
        for k in 0..100 {
            g.insert(k, ());
        }
        // In place: positions 40..50.
        let visited: Vec<u32> = g.keys().skip(40).take(10).copied().collect();
        let from = Resume::after(&g, t.removals_index(0).unwrap(), 40, 10);
        drop(g);
        let (mut st, mut out) = (SweepStats::default(), Vec::new());
        assert_eq!(snapshot_keys(&t, 0, 1, 5, from, &mut out, &mut st), None);
        out.extend(&visited);
        out.sort_unstable();
        out.dedup();
        assert_eq!(out, (0..100).collect::<Vec<_>>());
    }

    /// PERF-2: with every key snapshot broken by churn, the in-place first
    /// hold resumes where the interrupted walk stopped, so every BIB of a
    /// shard is reached within as many cycles as the shard has BIBs (chunk
    /// 1: at least one BIB per cycle); without the cursor the tail of a
    /// shard is never reached.
    #[test]
    fn churn_cannot_starve_a_shard_tail() {
        let t = include_str!("../../../config/platd.example.toml")
            .replace("192.0.2.0/24", "192.0.2.0/30")
            .replace("table_shards = 1024", "table_shards = 1")
            .replace("allow_non_global_destinations = false", "allow_non_global_destinations = true");
        let cfg = Config::from_toml(&t).unwrap();
        let clock = Clock::new();
        let (sink, _rx) = AuditSink::bounded(1 << 16);
        let st = State::new(&cfg, vec![0xc000_0200, 0xc000_0201], sink, clock.clone());
        st.set_sweep_chunk(1);
        let c = Counters::default();
        for s in 0..4u128 {
            for p in 0..250u16 {
                let k6 = Key6 {
                    proto: proto::UDP,
                    addr: 0x2001_0db8_0100_0000_0000_0000_0000_0001 | (s << 64),
                    port: 1000 + p,
                };
                let m = st.bib_for(k6, true, &c, &None).unwrap();
                st.outbound(m.k4, (0xc633_6407, 53), 0, &c).unwrap();
            }
        }
        let largest = (0..st.bib4.shard_count()).map(|i| st.bib4.lock_index(i).len()).max().unwrap();
        clock.advance(Duration::from_secs(301));
        CHURN.set(true);
        let mut cycles = 0;
        while st.session_count() > 0 && cycles <= largest {
            st.sweep();
            cycles += 1;
        }
        CHURN.set(false);
        assert_eq!(st.session_count(), 0, "{cycles} cycles, largest shard {largest}");
        assert!(cycles > 2, "churn broke the snapshots");
    }
}
