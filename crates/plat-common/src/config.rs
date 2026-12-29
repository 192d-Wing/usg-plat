//! Daemon configuration (TOML), with validation at load time.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: CM-6 (Configuration Settings) - secure defaults, every
//!   value range-checked before the data plane starts.
//! - NIST 800-53: CM-7 (Least Functionality) - plaintext management only on
//!   loopback; any other address requires `[management.tls]` (mutual TLS).
//! - NIST 800-53: SC-8, SC-13, IA-5(2) - TLS settings (`[tls]`,
//!   `[audit.syslog.tls]`, `[management.tls]`) are statically validated
//!   here; certificate/key files are loaded and permission-checked by
//!   `plat-tls` in `check-config` and at start.
//! - NIST 800-53: SC-5 (Denial-of-Service Protection) - every table has a
//!   limit: subscribers (`nat64.max_subscribers`), port blocks per subscriber,
//!   sessions (global and per subscriber), pool size, audit queue. BIB
//!   entries are bounded by the ports those limits allow.
//! - NIST 800-53: SC-10 (Network Disconnect) - idle timers have RFC minimums.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::net::{HttpUrl, Ipv4Cidr, Ipv6Cidr, is_dns_name};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("parsing config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
}

/// Upper bound on pool size (bounded memory for per-address block lists).
pub const MAX_POOL_ADDRS: u64 = 1 << 18;

/// Largest accepted idle timeout (24 h; RFC 6146 TCP_EST default is ~2 h).
pub const MAX_TIMEOUT_SECS: u32 = 86_400;
/// Largest accepted sweeper interval.
pub const MAX_SWEEP_INTERVAL_MS: u64 = 60_000;
/// Smallest accepted audit file rotation size.
pub const MIN_FILE_BYTES: u64 = 1 << 20;

/// IPv4 space that can never be a pool address (network, length): "this
/// network", loopback, link-local, multicast, reserved/broadcast.
const NEVER_TRANSLATABLE_V4: [(u32, u8); 5] =
    [(0x0000_0000, 8), (0x7f00_0000, 8), (0xa9fe_0000, 16), (0xe000_0000, 4), (0xf000_0000, 4)];

/// RFC 6890 Global=False IPv4 blocks beyond [`NEVER_TRANSLATABLE_V4`]
/// (mirrors `plat_xlat::rfc6052::is_non_global_v4`). 192.0.0.0/24 is
/// handled separately because .9 and .10 are global.
const NON_GLOBAL_V4: [(u32, u8); 8] = [
    (0x0a00_0000, 8),
    (0x6440_0000, 10),
    (0xac10_0000, 12),
    (0xc000_0200, 24),
    (0xc0a8_0000, 16),
    (0xc612_0000, 15),
    (0xc633_6400, 24),
    (0xcb00_7100, 24),
];

/// The RFC 6052 Well-Known Prefix 64:ff9b::/96.
const WKP: u128 = 0x0064_ff9b_0000_0000_0000_0000_0000_0000;

/// True if `p` holds any RFC 6890 non-global address.
fn has_non_global4(p: &Ipv4Cidr) -> bool {
    if NEVER_TRANSLATABLE_V4.iter().chain(&NON_GLOBAL_V4).any(|&(net, len)| overlaps4(p, net, len)) {
        return true;
    }
    // 192.0.0.0/24 is non-global except the PCP/TURN anycast /32s.
    overlaps4(p, 0xc000_0000, 24)
        && !(p.prefix_len() == 32 && (p.network() == 0xc000_0009 || p.network() == 0xc000_000a))
}

fn overlaps4(p: &Ipv4Cidr, net: u32, len: u8) -> bool {
    let common = p.prefix_len().min(len);
    let m = if common == 0 { 0 } else { u32::MAX << (32 - common) };
    p.network() & m == net & m
}

/// True if the two prefixes share any address.
fn overlaps6(a: &Ipv6Cidr, b: &Ipv6Cidr) -> bool {
    let m = Ipv6Cidr::mask_of(a.prefix_len().min(b.prefix_len()));
    a.network() & m == b.network() & m
}

fn invalid<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError::Invalid(msg.into()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub node: NodeConfig,
    #[serde(default)]
    pub cluster: ClusterConfig,
    pub translation: TranslationConfig,
    pub nat64: Nat64Config,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub dataplane: DataplaneConfig,
    pub audit: AuditConfig,
    #[serde(default)]
    pub management: ManagementConfig,
    /// Process-wide TLS policy (FIPS, key exchange, revocation).
    #[serde(default)]
    pub tls: TlsConfig,
    /// XDP fast path for established UDP sessions (POAM-016 Phase 1);
    /// absent or `enabled = false`: today's TUN-only data plane.
    #[serde(default)]
    pub xdp: XdpConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Cluster node index, `0 .. cluster.node_count`.
    #[serde(default)]
    pub id: u16,
    /// Name written to every audit record (`observer.name`).
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    /// Number of PLAT nodes sharing `nat64.pool`. Each node owns a disjoint,
    /// contiguous slice of the pool so return traffic is routed to the owner
    /// without any cross-node state.
    pub node_count: u16,
    /// Explicit override of the pool slice this node owns.
    #[serde(default)]
    pub owned_pool: Vec<Ipv4Cidr>,
    /// `contiguous` (default, legacy) or `slices` (required for HA).
    #[serde(default = "d_partition")]
    pub partition: Partition,
    /// Slice size for `partition = "slices"` (16..=32).
    #[serde(default = "d_slice_len")]
    pub slice_prefix_len: u8,
    /// Full member list; required for HA. `node_count` must equal its length.
    #[serde(default)]
    pub members: Vec<ClusterMember>,
    #[serde(default)]
    pub ha: Option<HaConfig>,
    #[serde(default)]
    pub steering: SteeringConfig,
}

fn d_partition() -> Partition {
    Partition::Contiguous
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            node_count: 1,
            owned_pool: Vec::new(),
            partition: Partition::Contiguous,
            slice_prefix_len: d_slice_len(),
            members: Vec::new(),
            ha: None,
            steering: SteeringConfig::default(),
        }
    }
}

impl ClusterConfig {
    /// True if `[cluster.ha]` is present and `enabled = true`.
    pub fn ha_enabled(&self) -> bool {
        self.ha.as_ref().is_some_and(|h| h.enabled)
    }

    /// The HA settings when HA is enabled.
    pub fn ha_active(&self) -> Option<&HaConfig> {
        self.ha.as_ref().filter(|h| h.enabled)
    }

    /// Steering mode in effect: the configured one, else `drop` with HA and
    /// `count` (legacy) without.
    pub fn steering_mode(&self) -> SteeringMode {
        self.steering.mode.unwrap_or(if self.ha_enabled() { SteeringMode::Drop } else { SteeringMode::Count })
    }

    /// Steering prefix of member `id`, or `None` when it has none or HA is
    /// off (without HA the setting is accepted but has no effect).
    pub fn steer_prefix_of(&self, id: u16) -> Option<Ipv6Cidr> {
        self.steer_prefixes().find(|&(m, _)| m == id).map(|(_, p)| p)
    }

    /// `(member id, steering prefix)` of every member that has one, in list
    /// order; empty when HA is off. Independent of `steering.mode`: a member
    /// accepts steered packets as soon as it has a prefix, so nodes can
    /// change to `forward` one at a time.
    pub fn steer_prefixes(&self) -> impl Iterator<Item = (u16, Ipv6Cidr)> + '_ {
        let members = if self.ha_enabled() { self.members.as_slice() } else { &[] };
        members.iter().filter_map(|m| m.steer_prefix.map(|p| (m.id, p)))
    }

    /// Automatic failover in effect. Off without HA. With HA: the configured
    /// value, else on when a quorum can be formed without the failed node
    /// (three or more members, or two members plus a witness).
    pub fn auto_failover(&self) -> bool {
        match self.ha_active() {
            None => false,
            Some(h) => h.auto_failover.unwrap_or_else(|| self.quorum_tolerates_loss()),
        }
    }

    /// True if a majority of voters (members plus witness) survives the loss
    /// of one member.
    pub fn quorum_tolerates_loss(&self) -> bool {
        let witness = self.ha.as_ref().is_some_and(|h| h.witness.is_some());
        let voters = self.members.len() + usize::from(witness);
        voters >= 3
    }

    /// Number of slices `pool` splits into at `slice_prefix_len` (0 if a pool
    /// entry is narrower than a slice).
    pub fn slice_count(&self, pool: &[Ipv4Cidr]) -> u64 {
        pool.iter()
            .map(|p| {
                if p.prefix_len() > self.slice_prefix_len {
                    0
                } else {
                    1u64 << (self.slice_prefix_len - p.prefix_len())
                }
            })
            .sum()
    }
}

/// How `nat64.pool` is divided among the nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Partition {
    /// Legacy: each node owns one contiguous share (or `owned_pool`).
    Contiguous,
    /// Aligned slices of `slice_prefix_len`, assigned by rendezvous hashing
    /// over the live members (required for HA).
    Slices,
}

impl Partition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Contiguous => "contiguous",
            Self::Slices => "slices",
        }
    }
}

fn d_slice_len() -> u8 {
    28
}

/// Largest accepted slice count (`nat64.pool` split at `slice_prefix_len`).
pub const MAX_SLICES: u64 = 4096;
/// Largest accepted `[[cluster.members]]` list.
pub const MAX_CLUSTER_MEMBERS: usize = 64;

/// One cluster member (all nodes carry the same list).
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: IA-3 (Device Identification and Authentication) - the peer
///   certificate must match `identity`, and the claimed `id` must match it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterMember {
    /// Node id, `0 .. members.len()`; equals that node's `node.id`.
    pub id: u16,
    /// That node's `node.name`.
    pub name: String,
    /// Address the member's peer listener is reached at (source IP of its
    /// connections is pinned to it).
    pub peer_addr: SocketAddr,
    /// Typed certificate identity (`cn:`, `dns:`, `uri:`, `sha256:`).
    pub identity: String,
    /// Rendezvous weight, 1..=100.
    #[serde(default = "d_weight")]
    pub weight: u16,
    /// Steering prefix, always a /96 routed to this member over the cluster
    /// network. A node that receives a packet of a subscriber homed on this
    /// member replaces the NAT64 prefix of the destination with it. Required
    /// on every member with `steering.mode = "forward"`; valid with any
    /// other mode, so it can be rolled out first. Not in the config digest.
    ///
    /// COMPLIANCE MAPPING:
    /// - RFC 6052 §2.2 - /96 form, u-octet zero
    #[serde(default)]
    pub steer_prefix: Option<Ipv6Cidr>,
}

fn d_weight() -> u16 {
    1
}

/// Tie-breaking voter for two-node clusters (`platd witness`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessConfig {
    pub addr: SocketAddr,
    /// Typed certificate identity; distinct from every member identity.
    pub identity: String,
}

/// Cluster high availability: replication, leases and failover. Absent or
/// `enabled = false`: no replication and no peer listener.
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: CP-7, CP-10 (alternate processing within the cluster)
/// - NIST 800-53: SC-5 - rings, queues and frames are bounded
/// - NIST 800-53: SC-24 - leases with a drift margin; minority self-fences
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Peer listener. Not a wildcard address unless `allow_wildcard`.
    pub listen: SocketAddr,
    #[serde(default)]
    pub allow_wildcard: bool,
    #[serde(default)]
    pub witness: Option<WitnessConfig>,
    /// Unset: on when a quorum survives one member loss (see
    /// [`ClusterConfig::auto_failover`]). `true` is rejected without one.
    #[serde(default)]
    pub auto_failover: Option<bool>,
    #[serde(default = "d_lease")]
    pub lease_ms: u64,
    #[serde(default = "d_heartbeat")]
    pub heartbeat_ms: u64,
    /// Clock-rate drift margin applied to leases (plus 200 ms).
    #[serde(default = "d_drift")]
    pub drift_margin_pct: u8,
    /// TCP pickup window on adopted BIBs after takeover, and the lifetime
    /// of a restored (hinted) session until its IPv4 side speaks. 0
    /// disables the window; only valid with `session_hints = "off"`.
    #[serde(default = "d_tcp_adopt")]
    pub tcp_adopt_secs: u32,
    /// Session hints replicated to backups so ESTABLISHED TCP sessions
    /// survive a takeover. Per node, not in the config digest.
    #[serde(default)]
    pub session_hints: SessionHints,
    /// `session_hints = "tcp_udp"`: a UDP session is hinted once it has
    /// carried traffic both ways and a packet arrives at least this many
    /// seconds after its creation (one-shot flows such as DNS never hint).
    #[serde(default = "d_udp_hint_after")]
    pub udp_hint_after_secs: u32,
    /// `session_hints = "tcp_udp"`: UDP hints (initial and refresh) per
    /// second per producer (worker or sweeper); burst one second.
    #[serde(default = "d_udp_hints_rate")]
    pub udp_hints_per_sec: u32,
    /// Hold-back for reserved-but-unlogged blocks after takeover.
    #[serde(default = "d_quarantine")]
    pub takeover_quarantine_secs: u32,
    #[serde(default = "d_reserve")]
    pub reserve_ahead_blocks: u16,
    /// Automatic failback delay (0 = manual failback).
    #[serde(default = "d_failback")]
    pub failback_delay_secs: u32,
    #[serde(default = "d_handovers")]
    pub max_concurrent_handovers: u16,
    /// Per-worker replication ring entries (power of two).
    #[serde(default = "d_ring")]
    pub repl_ring_entries: u32,
    #[serde(default = "d_peer_queue")]
    pub peer_queue_bytes: u64,
    #[serde(default = "d_frame")]
    pub max_frame_bytes: u32,
    /// Persistent epoch/vote state (absolute; 0700, checked at start).
    #[serde(default = "d_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "d_hook_timeout")]
    pub hook_timeout_ms: u64,
    /// Bound on the coordinated handover at shutdown.
    #[serde(default = "d_shutdown_handover")]
    pub shutdown_handover_ms: u64,
    #[serde(default)]
    pub hooks: HooksConfig,
    pub tls: ClusterTlsConfig,
}

fn d_lease() -> u64 {
    3000
}
fn d_heartbeat() -> u64 {
    500
}
fn d_drift() -> u8 {
    10
}
fn d_tcp_adopt() -> u32 {
    300
}
fn d_udp_hint_after() -> u32 {
    2
}
fn d_udp_hints_rate() -> u32 {
    2000
}
fn d_quarantine() -> u32 {
    600
}
fn d_reserve() -> u16 {
    8
}
fn d_failback() -> u32 {
    60
}
fn d_handovers() -> u16 {
    4
}
fn d_ring() -> u32 {
    65_536
}
fn d_peer_queue() -> u64 {
    64 << 20
}
fn d_frame() -> u32 {
    1 << 20
}
fn d_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/plat/cluster")
}
fn d_hook_timeout() -> u64 {
    5000
}
fn d_shutdown_handover() -> u64 {
    10_000
}

/// Largest accepted `cluster.ha.repl_ring_entries`.
pub const MAX_REPL_RING_ENTRIES: u32 = 1 << 20;
/// Largest accepted `cluster.ha.peer_queue_bytes`.
pub const MAX_PEER_QUEUE_BYTES: u64 = 1 << 30;
/// Largest accepted `cluster.ha.max_frame_bytes`.
pub const MAX_FRAME_BYTES: u32 = 16 << 20;

/// Out-of-process route hooks, run as `<hook> <slice-cidr> <epoch> <reason>`.
/// Ownership and mode are checked at start like key files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksConfig {
    pub announce: Option<PathBuf>,
    pub withdraw: Option<PathBuf>,
}

/// Mutual TLS for the peer channel: one identity for the server and client
/// roles, one CA, client certificate always required. FIPS policy from `[tls]`.
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: SC-8, SC-8(1), SC-13, IA-3, IA-5(2)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterTlsConfig {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub ca_file: PathBuf,
    /// Replaces `[tls.revocation]` for peer chains.
    #[serde(default)]
    pub revocation: Option<RevocationConfig>,
}

/// `cluster.ha.session_hints`: which sessions the slice primary replicates
/// as hints to its backups (POAM-028).
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: CP-10 (System Recovery and Reconstitution) - established
///   TCP sessions are restored on adoption
/// - NIST 800-53: CM-6 (Configuration Settings) - closed set of values
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionHints {
    /// No hints: adoption keeps the un-hinted TCP pickup window.
    Off,
    /// ESTABLISHED TCP sessions (default). UDP is not covered (POAM-028).
    #[default]
    Tcp,
    /// ESTABLISHED TCP sessions plus aged bidirectional UDP sessions
    /// (`udp_hint_after_secs`, rate `udp_hints_per_sec`).
    TcpUdp,
}

impl HaConfig {
    /// Whether this node sends and restores TCP session hints.
    pub fn hints_on(&self) -> bool {
        self.session_hints != SessionHints::Off
    }

    /// Whether this node also sends and restores UDP session hints.
    pub fn udp_hints_on(&self) -> bool {
        self.session_hints == SessionHints::TcpUdp
    }
}

/// What to do with traffic of a subscriber homed on another node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SteeringMode {
    /// Count and allocate locally (legacy; subscriber becomes dual-homed).
    Count,
    /// Count and drop (`missteered`).
    Drop,
    /// Forward to the owner through its `steer_prefix`. Needs HA, a
    /// `steer_prefix` on every member, `translation.cluster_interfaces` and
    /// `nat64.paired_pooling = true`.
    Forward,
}

impl SteeringMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::Drop => "drop",
            Self::Forward => "forward",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteeringConfig {
    /// Unset: `drop` with HA, `count` without.
    #[serde(default)]
    pub mode: Option<SteeringMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranslationConfig {
    /// RFC 6052 prefix; length one of 32, 40, 48, 56, 64, 96.
    pub nat64_prefix: Ipv6Cidr,
    /// IPv6 source prefixes allowed to use the translator (CLAT/customer space).
    pub client_prefixes: Vec<Ipv6Cidr>,
    /// Largest IPv6 packet this node sends: IPv4 packets whose translation
    /// is longer are fragmented or answered with Fragmentation Needed. With
    /// `steering.mode = "forward"` it also limits the packets sent on to
    /// another member (longer ones get Packet Too Big), so it must not
    /// exceed the MTU of the path between the members.
    #[serde(default = "default_mtu")]
    pub ipv6_mtu: u16,
    #[serde(default = "default_mtu")]
    pub ipv4_mtu: u16,
    /// RFC 7915 §4 "lowest-ipv6-mtu": IPv4 packets with DF=0 whose IPv6
    /// translation is larger than this are fragmented to fit. Default 1280
    /// (the IPv6 minimum MTU); raise only if the IPv6 path MTU is known.
    #[serde(default = "d_lowest_ipv6_mtu")]
    pub lowest_ipv6_mtu: u16,
    /// Locally generated ICMP errors (Packet Too Big / Fragmentation Needed)
    /// per second per worker; 0 disables generation.
    #[serde(default = "d_icmp_rate")]
    pub icmp_errors_per_sec: u32,
    /// RFC 7915 §4.1/§5.1: copy TOS / Traffic Class (default) or zero it.
    #[serde(default = "d_true")]
    pub copy_tos: bool,
    /// Translate ICMPv4 errors whose source is non-global IPv4 space (e.g. a
    /// router with an RFC 1918 address) while using the Well-Known Prefix.
    /// RFC 6052 §3.1 forbids this, so the default is `false`; enabling it is
    /// a documented deviation that keeps traceroute/PMTUD hops visible.
    #[serde(default)]
    pub wkp_non_global_icmp_errors: bool,
    /// Let subscribers reach non-global IPv4 destinations (RFC 6890
    /// Global=False: RFC 1918, 100.64/10, 198.18/15, documentation ranges,
    /// ...) through a network-specific prefix. Default `false`: denied
    /// under every prefix. The Well-Known Prefix always denies them (RFC
    /// 6052 §3.1), and never-translatable space is always denied.
    ///
    /// While denied, non-global IPv4 *sources* of inbound data packets are
    /// refused too (ICMP errors from non-global routers are still
    /// translated under a network-specific prefix). The cluster's own
    /// `nat64.pool` is exempt in both directions, so a non-global pool still
    /// hairpins (RFC 6146 §3.8); the WKP cannot be combined with a
    /// non-global pool.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-7, SC-7(5) - deny by default at the boundary
    #[serde(default)]
    pub allow_non_global_destinations: bool,
    /// ICMPv6/ICMPv4 Time Exceeded for packets arriving with Hop Limit/TTL
    /// ≤ 1 (RFC 7915 §4.1/§5.1).
    #[serde(default = "d_true")]
    pub send_time_exceeded: bool,
    /// ICMPv6 Destination Unreachable (Address Unreachable) to a subscriber
    /// when no mapping can be created (RFC 6146 §3.5.1.1).
    #[serde(default = "d_true")]
    pub send_unreachable: bool,
    /// ICMPv4 Host Unreachable / Communication Administratively Prohibited
    /// to IPv4 remotes for inbound UDP/ICMP with no binding or refused by
    /// filtering (RFC 6146 §3.5.2.2 SHOULD). Default `false`: a documented
    /// deviation that keeps the pool from acting as a scanning oracle or
    /// reflector (SC-5, SC-7).
    #[serde(default)]
    pub send_inbound_unreachable: bool,
    /// ICMPv6 Parameter Problem for an active Routing header (RFC 7915 §5.1).
    #[serde(default = "d_true")]
    pub send_param_problem: bool,
    /// ICMPv4 Source Route Failed for an unexpired LSRR/SSRR option
    /// (RFC 7915 §4.1, RFC 1812 §5.2.4.1), only for packets the filter
    /// would admit. Default `false`: source-routed packets are almost always
    /// hostile, so they are dropped silently (SC-5, SC-7).
    #[serde(default)]
    pub send_source_route_failed: bool,
    /// Source address of locally generated ICMPv6 errors (Time Exceeded,
    /// Destination Unreachable, Packet Too Big, Parameter Problem). Unset:
    /// the synthesized destination of the packet the error is about, so a
    /// traceroute hop shows the IPv4 destination's mapped address. Must not
    /// be inside a client prefix, the NAT64 prefix or a member's
    /// `steer_prefix`.
    ///
    /// COMPLIANCE MAPPING:
    /// - RFC 4443 §2.2 - errors sourced from an address of the translator
    #[serde(default)]
    pub icmp_source_v6: Option<std::net::Ipv6Addr>,
    /// Accept wire IPv4 packets whose source is inside another cluster
    /// node's pool slice (cross-node hairpinning, RFC 6146 §3.8). Default
    /// `false`: any source inside `nat64.pool` arriving on the wire is
    /// spoofed (own-node hairpins never touch the wire) and refused as
    /// `src_not_allowed`. When `true`, `cluster_interfaces` must name the
    /// cluster-internal interfaces; `plat-tun-setup.sh` then drops pool
    /// sources arriving on any other interface, and platd refuses to start
    /// unless that guard is in the installed forward policy.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-7, SC-7(5), AC-4 - pool sources accepted only from
    ///   the cluster-internal network (POAM-024)
    #[serde(default)]
    pub cross_node_hairpin: bool,
    /// Cluster-internal interfaces (at most 16): the only ones on which
    /// pool-sourced IPv4 (`cross_node_hairpin`) and steered IPv6
    /// (`cluster.members.steer_prefix`) from peer nodes may arrive. Required
    /// with `cross_node_hairpin` or `steering.mode = "forward"`; refused
    /// when neither `cross_node_hairpin` nor a `steer_prefix` is set.
    #[serde(default)]
    pub cluster_interfaces: Vec<String>,
    #[serde(default)]
    pub fragments: FragmentsConfig,
}

/// Policy for fragmented IPv4 UDP datagrams with a zero checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpZeroChecksum {
    /// Reassemble, compute the checksum, translate (RFC 7915 §4.5).
    Reassemble,
    /// Drop (RFC 7915 §4.5 allows it; `fragment` drop reason).
    Drop,
}

/// Per-worker fragment handling limits (`[translation.fragments]`).
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: SC-5 - every fragment structure is preallocated at
///   worker start and bounded by these limits
/// - RFC 6146 §3.4 - FRAGMENT_MIN (2 s) is the lowest accepted timeout
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FragmentsConfig {
    /// Fragment-table entries per worker (rounded up to a power of two).
    #[serde(default = "d_frag_entries")]
    pub max_entries: u32,
    #[serde(default = "d_frag_timeout")]
    pub timeout_ms: u32,
    #[serde(default = "d_frag_per_dgram")]
    pub max_fragments_per_datagram: u16,
    /// Out-of-order buffer slots (non-first fragments seen before their
    /// first fragment); 0 disables buffering.
    #[serde(default = "d_frag_buffered")]
    pub max_buffered_fragments: u16,
    #[serde(default = "d_frag_slot")]
    pub buffer_slot_bytes: u16,
    /// Concurrent reassemblies (fragmented ICMP and zero-checksum UDP); 0
    /// drops those classes as `fragment`.
    #[serde(default = "d_reasm_slots")]
    pub reassembly_slots: u16,
    #[serde(default = "d_reasm_bytes")]
    pub max_reassembly_bytes: u32,
    #[serde(default = "d_udp_zero")]
    pub udp_zero_checksum: UdpZeroChecksum,
}

impl Default for FragmentsConfig {
    fn default() -> Self {
        Self {
            max_entries: d_frag_entries(),
            timeout_ms: d_frag_timeout(),
            max_fragments_per_datagram: d_frag_per_dgram(),
            max_buffered_fragments: d_frag_buffered(),
            buffer_slot_bytes: d_frag_slot(),
            reassembly_slots: d_reasm_slots(),
            max_reassembly_bytes: d_reasm_bytes(),
            udp_zero_checksum: d_udp_zero(),
        }
    }
}

/// Upper bound on one fragment-table entry, used for the memory estimate
/// (the table asserts its entry fits).
pub const FRAG_ENTRY_BYTES: u64 = 160;
/// Bytes in front of and around each reassembly slot (headroom and the
/// largest IPv4 header).
pub const REASM_SLOT_OVERHEAD: u64 = 128;
/// Ceiling on fragment memory per worker (SC-5).
pub const MAX_FRAG_BYTES_PER_WORKER: u64 = 64 << 20;

impl FragmentsConfig {
    /// Entries after power-of-two rounding.
    pub fn entries(&self) -> u32 {
        self.max_entries.next_power_of_two()
    }

    /// Preallocated fragment memory per worker, in bytes.
    pub fn memory_per_worker(&self) -> u64 {
        u64::from(self.entries()) * FRAG_ENTRY_BYTES
            + u64::from(self.max_buffered_fragments) * u64::from(self.buffer_slot_bytes)
            + u64::from(self.reassembly_slots) * (u64::from(self.max_reassembly_bytes) + REASM_SLOT_OVERHEAD)
    }
}

fn d_frag_entries() -> u32 {
    4096
}
fn d_frag_timeout() -> u32 {
    2000
}
fn d_frag_per_dgram() -> u16 {
    64
}
fn d_frag_buffered() -> u16 {
    64
}
fn d_frag_slot() -> u16 {
    1536
}
fn d_reasm_slots() -> u16 {
    4
}
fn d_reasm_bytes() -> u32 {
    65535
}
fn d_udp_zero() -> UdpZeroChecksum {
    UdpZeroChecksum::Reassemble
}

fn default_mtu() -> u16 {
    1500
}
fn d_lowest_ipv6_mtu() -> u16 {
    1280
}
fn d_icmp_rate() -> u32 {
    100
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Filtering {
    /// RFC 4787 EIF: any IPv4 host may reach an existing binding.
    EndpointIndependent,
    /// RFC 4787 ADF (RFC 6146 default): only addresses the client contacted.
    AddressDependent,
    /// RFC 4787 APDF: only exact address+port the client contacted.
    AddressPortDependent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nat64Config {
    pub pool: Vec<Ipv4Cidr>,
    #[serde(default = "d_port_min")]
    pub port_min: u16,
    #[serde(default = "d_port_max")]
    pub port_max: u16,
    /// Ports per bulk allocation (RFC 6888 / RFC 7422 port block).
    #[serde(default = "d_block")]
    pub port_block_size: u16,
    #[serde(default = "d_max_blocks")]
    pub max_blocks_per_subscriber: u16,
    /// IPv6 prefix length that identifies one subscriber (CLAT).
    #[serde(default = "d_sub_len")]
    pub subscriber_prefix_len: u8,
    /// RFC 4787 REQ-2: keep every block of a subscriber on one IPv4 address.
    /// Required (`true`) with `steering.mode = "forward"`. In the config
    /// digest: a cluster changes it on all members together, before the
    /// first one uses `forward`.
    #[serde(default = "d_true")]
    pub paired_pooling: bool,
    #[serde(default = "d_filtering")]
    pub filtering: Filtering,
    #[serde(default = "d_max_sessions")]
    pub max_sessions: u64,
    #[serde(default = "d_max_sessions_sub")]
    pub max_sessions_per_subscriber: u32,
    /// Upper bound on distinct subscribers (subscriber-table entries).
    #[serde(default = "d_max_subs")]
    pub max_subscribers: u32,
    /// IPv6 prefix length that groups subscribers into one aggregate
    /// (e.g. one customer's delegated /48 or /56). 32..=`subscriber_prefix_len`;
    /// equal to `subscriber_prefix_len` makes every aggregate one subscriber
    /// (limit off).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-5 - one short client prefix cannot fill the
    ///   subscriber table (POAM-013)
    /// - RFC 6888 REQ-4 - per-subscriber (aggregate) limits
    #[serde(default = "d_agg_len")]
    pub aggregate_prefix_len: u8,
    /// Upper bound on subscribers inside one aggregate (1..=2^24; a value
    /// above `max_subscribers` leaves only the global bound).
    #[serde(default = "d_max_per_agg")]
    pub max_subscribers_per_aggregate: u32,
    /// Lock shards per table; rounded up to a power of two.
    #[serde(default = "d_shards")]
    pub table_shards: u32,
    /// Minimum time a released port block is held back before it can be
    /// allocated again (120..=3600 s).
    ///
    /// COMPLIANCE MAPPING:
    /// - RFC 6888 REQ-8 - no reallocation for at least 120 s; attribution windows never abut
    ///   (POAM-010)
    #[serde(default = "d_cooldown")]
    pub block_cooldown_secs: u32,
    /// Hold an unsolicited inbound TCP SYN to a bound port refused by
    /// address(-port)-dependent filtering for `held_syn_secs`, so a TCP
    /// simultaneous open completes when the subscriber's own SYN follows.
    /// No effect under endpoint-independent filtering (already admitted).
    ///
    /// COMPLIANCE MAPPING:
    /// - RFC 6146 §3.5.2.2 - V4 SYN stored in V4 INIT (closes POAM-008)
    #[serde(default = "d_true")]
    pub tcp_simultaneous_open: bool,
    /// Node-wide cap on held inbound SYNs (0 disables holding).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-5 - bounded attacker-creatable state
    #[serde(default = "d_max_held_syns")]
    pub max_held_syns: u32,
    /// Held SYNs per BIB (1..=8).
    #[serde(default = "d_max_held_syns_per_bib")]
    pub max_held_syns_per_bib: u8,
    /// TCP_INCOMING_SYN (RFC 6146 §4, RFC 5382): 6..=60 s.
    #[serde(default = "d_held_syn_secs")]
    pub held_syn_secs: u32,
    /// Answer an unmatched held SYN with ICMPv4 Port Unreachable (3/3) when
    /// it expires (RFC 6146 §3.5.2.2). Off by default: documented deviation,
    /// no delayed reflection and no binding-activity oracle.
    #[serde(default)]
    pub held_syn_unreachable: bool,
}

/// Upper bound accepted for `nat64.max_held_syns`.
pub const MAX_HELD_SYNS: u32 = 1 << 20;
/// Upper bound accepted for `nat64.max_held_syns_per_bib`.
pub const MAX_HELD_SYNS_PER_BIB: u8 = 8;
/// Bytes of one held-SYN slot (asserted in `plat_nat64::held`).
pub const HELD_SYN_SLOT_BYTES: u64 = 32;
/// Bytes of one expiry ICMP ring entry (asserted in `plat_nat64::held`).
pub const HELD_SYN_EXPIRY_BYTES: u64 = 24;
/// Allocation overhead of one per-BIB slot array (allocator).
pub const HELD_SYN_BOX_BYTES: u64 = 16;
/// Upper bound of the expiry ICMP ring.
pub const HELD_SYN_RING_MAX: u32 = 4096;

fn d_max_held_syns() -> u32 {
    16_384
}
fn d_max_held_syns_per_bib() -> u8 {
    4
}
fn d_held_syn_secs() -> u32 {
    6
}

fn d_cooldown() -> u32 {
    120
}

fn d_port_min() -> u16 {
    1024
}
fn d_port_max() -> u16 {
    65535
}
fn d_block() -> u16 {
    512
}
fn d_max_blocks() -> u16 {
    4
}
fn d_sub_len() -> u8 {
    64
}
fn d_true() -> bool {
    true
}
fn d_filtering() -> Filtering {
    Filtering::AddressDependent
}
fn d_max_sessions() -> u64 {
    4_000_000
}
fn d_max_sessions_sub() -> u32 {
    4000
}
fn d_max_subs() -> u32 {
    1_000_000
}
/// A /56 is the usual residential delegation: with /64 subscribers it
/// holds exactly 256, so the default never limits a /56 customer and caps a
/// /48 (65 536 possible subscribers) at 256.
fn d_agg_len() -> u8 {
    56
}
fn d_max_per_agg() -> u32 {
    256
}
/// Upper bound accepted for `nat64.max_subscribers`.
pub const MAX_SUBSCRIBERS: u32 = 1 << 24;

/// Port-block capacity of a node's share of the pool, for `check-config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolCapacity {
    pub blocks_per_addr: u64,
    pub total_blocks: u64,
    /// Subscribers served when every subscriber holds one block.
    pub subscribers_at_one_block: u64,
    /// Subscribers served when every subscriber holds
    /// `max_blocks_per_subscriber` blocks.
    pub subscribers_at_max_blocks: u64,
}

impl Nat64Config {
    /// Holding is in effect: enabled, a non-zero cap, and a filtering mode
    /// that refuses unsolicited inbound (ADF/APDF).
    pub fn holds_syns(&self) -> bool {
        self.tcp_simultaneous_open && self.max_held_syns > 0 && self.filtering != Filtering::EndpointIndependent
    }

    /// Capacity of the held-SYN expiry ICMP ring (0 when the ICMP is off).
    pub fn held_syn_ring(&self) -> u32 {
        if self.holds_syns() && self.held_syn_unreachable { self.max_held_syns.min(HELD_SYN_RING_MAX) } else { 0 }
    }

    /// Worst-case held-SYN memory: every held SYN alone on its BIB (one
    /// slot array each), plus the expiry ring.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-5 - bounded, reported by `check-config`
    pub fn held_syn_memory(&self) -> u64 {
        if !self.holds_syns() {
            return 0;
        }
        // A BIB's slot array is fixed at `MAX_HELD_SYNS_PER_BIB` slots (a
        // thin pointer on the BIB); `max_held_syns_per_bib` caps the use.
        let per_box = HELD_SYN_SLOT_BYTES * u64::from(MAX_HELD_SYNS_PER_BIB) + HELD_SYN_BOX_BYTES;
        u64::from(self.max_held_syns)
            .saturating_mul(per_box)
            .saturating_add(u64::from(self.held_syn_ring()).saturating_mul(HELD_SYN_EXPIRY_BYTES))
    }

    /// Blocks per pool address (same arithmetic as `plat_nat64::pool`).
    pub fn blocks_per_addr(&self) -> u64 {
        self.blocks_per_addr_with(self.port_block_size)
    }

    fn blocks_per_addr_with(&self, block_size: u16) -> u64 {
        let range = (u32::from(self.port_max) + 1).saturating_sub(u32::from(self.port_min));
        u64::from((range / u32::from(block_size.max(1))).min(u32::from(u16::MAX)))
    }

    /// Capacity of `owned_addrs` pool addresses (this node's share).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: CM-6, SC-5 - lets the operator check that the pool can
    ///   serve `max_subscribers` before `pool_exhausted` appears in service
    /// - RFC 6888 REQ-4, RFC 7422 - port-block sizing
    pub fn capacity(&self, owned_addrs: u64) -> PoolCapacity {
        self.capacity_with(self.port_block_size, self.max_blocks_per_subscriber, owned_addrs)
    }

    /// Capacity the same pool and port range would have with another block
    /// layout, for the `check-config` sizing hint (e.g. 128 x 16 instead of
    /// 512 x 4: same maximum ports per subscriber, 4x the one-block
    /// subscribers). Pure arithmetic; the layout is not validated.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: CM-6, SC-5 (planning support only, no enforcement;
    ///   SC-5 is enforced by the pool limits and `State::admit_session`) -
    ///   capacity planning guidance
    /// - RFC 6888 REQ-4, RFC 7422 - port-block sizing
    pub fn capacity_with(&self, block_size: u16, max_blocks: u16, owned_addrs: u64) -> PoolCapacity {
        let per_addr = self.blocks_per_addr_with(block_size);
        let total = owned_addrs.saturating_mul(per_addr);
        PoolCapacity {
            blocks_per_addr: per_addr,
            total_blocks: total,
            subscribers_at_one_block: total,
            subscribers_at_max_blocks: total / u64::from(max_blocks.max(1)),
        }
    }
}
fn d_shards() -> u32 {
    1024
}

/// Idle timers. Minimums follow RFC 6146 §4.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    pub udp_secs: u32,
    pub tcp_established_secs: u32,
    pub tcp_transitory_secs: u32,
    pub icmp_secs: u32,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self { udp_secs: 300, tcp_established_secs: 7440, tcp_transitory_secs: 240, icmp_secs: 60 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataplaneConfig {
    pub interface: String,
    /// Worker threads; 0 = one per available CPU.
    pub workers: usize,
    pub pin_cpus: bool,
    pub sweep_interval_ms: u64,
}

impl Default for DataplaneConfig {
    fn default() -> Self {
        Self { interface: "plat0".into(), workers: 0, pin_cpus: true, sweep_interval_ms: 1000 }
    }
}

/// Most interfaces in `[xdp]` (plan §4.5).
pub const XDP_MAX_INTERFACES: usize = 32;
/// Floor of `xdp.max_sessions`.
pub const XDP_MIN_SESSIONS: u32 = 4096;

/// `xdp.mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum XdpMode {
    /// Driver XDP.
    #[default]
    Native,
    /// SKB-mode XDP (testing only; needs `allow_generic`).
    Generic,
}

impl XdpMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Generic => "generic",
        }
    }
}

/// `xdp.interfaces[].role` (decision Q3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum XdpRole {
    /// IPv6 → IPv4 only.
    Access,
    /// IPv4 → IPv6 only.
    Upstream,
    Both,
}

impl XdpRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Upstream => "upstream",
            Self::Both => "both",
        }
    }
}

/// One `[[xdp.interfaces]]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XdpInterface {
    pub name: String,
    pub role: XdpRole,
}

/// `[xdp]` (plan §4.5): the XDP fast path for established UDP sessions.
/// Off by default. The pin directory is fixed (`/run/plat/bpf`), not
/// configurable (CM-7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XdpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: XdpMode,
    #[serde(default)]
    pub allow_generic: bool,
    /// Fast-path capacity (`OUT6` / `IN4` entries), 4096..=`nat64.max_sessions`.
    #[serde(default = "d_xdp_sessions")]
    pub max_sessions: u32,
    /// `CONTROL.deadline` refresh, 50..=1000.
    #[serde(default = "d_xdp_heartbeat")]
    pub heartbeat_ms: u32,
    /// Dead-man deadline: >= 4 x `heartbeat_ms`; with HA at most the lease
    /// self-fence time.
    #[serde(default = "d_xdp_deadline")]
    pub deadline_ms: u32,
    #[serde(default)]
    pub interfaces: Vec<XdpInterface>,
}

fn d_xdp_sessions() -> u32 {
    1 << 20
}
fn d_xdp_heartbeat() -> u32 {
    250
}
fn d_xdp_deadline() -> u32 {
    1000
}

impl Default for XdpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: XdpMode::Native,
            allow_generic: false,
            max_sessions: d_xdp_sessions(),
            heartbeat_ms: d_xdp_heartbeat(),
            deadline_ms: d_xdp_deadline(),
            interfaces: Vec::new(),
        }
    }
}

impl XdpConfig {
    /// `xdp.mode` as recorded on `service_start` (`off` while disabled).
    pub const fn mode_str(&self) -> &'static str {
        if self.enabled { self.mode.as_str() } else { "off" }
    }

    /// Interface names joined by spaces (`PLAT_XDP_IFACES`, `service_start`).
    pub fn interface_names(&self) -> String {
        self.interfaces.iter().map(|i| i.name.as_str()).collect::<Vec<_>>().join(" ")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditMode {
    /// One record per port-block allocate/release (RFC 6888 §4 / RFC 7422).
    PortBlock,
    /// Port-block records plus one record per BIB create/delete.
    Session,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverflowPolicy {
    /// Keep forwarding; count lost records and raise an alert record.
    DropAndAlert,
    /// Refuse new bindings while attribution records cannot be queued.
    RefuseNewBindings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    Json,
    Cef,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyslogTransport {
    Udp,
    Tcp,
    /// RFC 5425 syslog over TLS 1.3 with octet-counted framing; requires
    /// `[audit.syslog.tls]`.
    Tls,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default = "d_audit_mode")]
    pub mode: AuditMode,
    #[serde(default = "d_queue")]
    pub queue_capacity: usize,
    #[serde(default = "d_overflow")]
    pub on_overflow: OverflowPolicy,
    #[serde(default = "d_batch")]
    pub batch_max: usize,
    #[serde(default = "d_flush")]
    pub flush_interval_ms: u64,
    /// Interval for drop/counter summary records (0 disables).
    #[serde(default = "d_summary")]
    pub summary_interval_secs: u64,
    pub file: Option<AuditFileConfig>,
    #[serde(default)]
    pub syslog: Vec<SyslogConfig>,
}

fn d_audit_mode() -> AuditMode {
    AuditMode::PortBlock
}
fn d_queue() -> usize {
    1 << 20
}
fn d_overflow() -> OverflowPolicy {
    OverflowPolicy::RefuseNewBindings
}
fn d_batch() -> usize {
    4096
}
fn d_flush() -> u64 {
    100
}
fn d_summary() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "RawAuditFileConfig")]
pub struct AuditFileConfig {
    pub path: PathBuf,
    pub max_bytes: u64,
    /// Rotated files kept next to the live file (`<path>.<µs>`); the oldest
    /// are deleted beyond this. 0 keeps every file (archive externally).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: AU-4 (Audit Log Storage Capacity), AU-11 (Retention)
    pub max_files: u32,
    /// Free space (bytes) the log volume must keep. Below it the pipeline
    /// is degraded (new bindings refused under `refuse_new_bindings`,
    /// `/healthz` 503) and an `audit_storage_threshold` record is written,
    /// while records keep being written. If free space cannot be determined
    /// (`statvfs` fails), the check fails closed the same way (state
    /// `unknown`). When omitted it defaults to
    /// [`default_min_free_bytes`]; an explicit 0 is refused by validation
    /// (the warning cannot be switched off).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: AU-5(1) (Storage Capacity Warning), AU-4, CM-6
    pub min_free_bytes: u64,
}

/// On-disk form of [`AuditFileConfig`]: `min_free_bytes` stays optional so
/// its default can depend on `max_bytes`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuditFileConfig {
    path: PathBuf,
    #[serde(default = "d_max_bytes")]
    max_bytes: u64,
    #[serde(default)]
    max_files: u32,
    #[serde(default)]
    min_free_bytes: Option<u64>,
}

impl From<RawAuditFileConfig> for AuditFileConfig {
    fn from(r: RawAuditFileConfig) -> Self {
        let min_free_bytes = r.min_free_bytes.unwrap_or_else(|| default_min_free_bytes(r.max_bytes));
        Self { path: r.path, max_bytes: r.max_bytes, max_files: r.max_files, min_free_bytes }
    }
}

fn d_max_bytes() -> u64 {
    1 << 30
}

/// Default `audit.file.min_free_bytes`: max(2 × `max_bytes`, 1 GiB), so one
/// full rotation still fits after the warning fires (saturating).
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: AU-5(1) (Storage Capacity Warning) - on by default
pub fn default_min_free_bytes(max_bytes: u64) -> u64 {
    max_bytes.saturating_mul(2).max(1 << 30)
}

/// Largest accepted `audit.file.max_files`.
pub const MAX_AUDIT_FILES: u32 = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogConfig {
    pub address: SocketAddr,
    #[serde(default = "d_transport")]
    pub transport: SyslogTransport,
    #[serde(default = "d_format")]
    pub format: LogFormat,
    #[serde(default = "d_app")]
    pub app_name: String,
    /// Required when `transport = "tls"`, rejected otherwise.
    #[serde(default)]
    pub tls: Option<SyslogTlsConfig>,
}

/// TLS client settings for one syslog collector (RFC 5425).
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: SC-8 (Transmission Confidentiality and Integrity), AU-9(2)
/// - NIST 800-53: IA-3 (Device Identification and Authentication) - the
///   collector certificate is verified against `ca_file` and `server_name`;
///   the optional client certificate authenticates this node to it.
/// - RFC 5425 §5.2 - subject name matching against `server_name`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogTlsConfig {
    /// DNS name or IP address the collector certificate must carry (SAN).
    pub server_name: String,
    /// Trust anchors for the collector chain (PEM). System roots are never used.
    pub ca_file: PathBuf,
    /// Client certificate chain (PEM) for mutual TLS; both or neither with `key_file`.
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// Replaces `[tls.revocation]` for this collector. Gets its own caches
    /// and no background refresher (fetch on demand only).
    pub revocation: Option<RevocationConfig>,
}

fn d_transport() -> SyslogTransport {
    SyslogTransport::Udp
}
fn d_format() -> LogFormat {
    LogFormat::Json
}
fn d_app() -> String {
    "platd".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagementConfig {
    /// Read-only metrics/health listener. Without `tls` it must be a
    /// loopback address (plaintext); with `tls` it may be any address and
    /// is mutual TLS only (no plaintext listener alongside it).
    pub listen: Option<SocketAddr>,
    #[serde(default)]
    pub tls: Option<ManagementTlsConfig>,
}

impl Default for ManagementConfig {
    fn default() -> Self {
        Self { listen: Some(SocketAddr::from(([127, 0, 0, 1], 9464))), tls: None }
    }
}

/// Mutual-TLS management listener.
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: AC-17, AC-17(2) (Remote Access, protection by encryption)
/// - NIST 800-53: IA-3, IA-5(2)(b)(1) - client certificate REQUIRED, chained to
///   `client_ca_file`; AC-3 - identity must be in `allowed_clients`
/// - NIST 800-53: SC-5 - `max_connections`, `max_connections_per_ip`,
///   `handshake_timeout_ms`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagementTlsConfig {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub client_ca_file: PathBuf,
    /// Exact, typed identities allowed to connect: `cn:<subject CN>`,
    /// `dns:<DNS SAN>`, `uri:<URI SAN>` or `sha256:<hex DER fingerprint>`.
    /// No wildcards; untyped entries are a configuration error.
    pub allowed_clients: Vec<String>,
    #[serde(default = "d_mgmt_conns")]
    pub max_connections: u32,
    /// Concurrent connections from one source IP (1..=64; the effective
    /// limit is the smaller of this and `max_connections`).
    #[serde(default = "d_mgmt_conns_per_ip")]
    pub max_connections_per_ip: u32,
    #[serde(default = "d_mgmt_handshake")]
    pub handshake_timeout_ms: u64,
}

fn d_mgmt_conns() -> u32 {
    4
}
fn d_mgmt_conns_per_ip() -> u32 {
    2
}
fn d_mgmt_handshake() -> u64 {
    5000
}

/// Largest accepted `management.tls.allowed_clients` list.
pub const MAX_ALLOWED_CLIENTS: usize = 256;
/// Longest accepted `allowed_clients` entry (bytes).
pub const MAX_ALLOWED_CLIENT_LEN: usize = 255;

/// Process-wide TLS policy.
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: SC-13 (Cryptographic Protection) - `require_fips`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Offer X25519MLKEM768 first (then P-256, P-384). `false`: P-256/P-384 only.
    #[serde(default = "d_true")]
    pub pq_hybrid: bool,
    /// Refuse to start unless the FIPS module is active (default `true`).
    /// `false` is an explicit operator override, recorded in `service_start`.
    #[serde(default = "d_true")]
    pub require_fips: bool,
    #[serde(default)]
    pub revocation: RevocationConfig,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self { pq_hybrid: true, require_fips: true, revocation: RevocationConfig::default() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationMode {
    /// No conclusive status: reject the chain.
    HardFail,
    /// No status obtainable at all: accept and audit (`source = none`).
    /// Stale data still rejects.
    SoftFail,
    /// Not checked (`status = not_checked`; `check-config` warns).
    Off,
}

impl RevocationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HardFail => "hard_fail",
            Self::SoftFail => "soft_fail",
            Self::Off => "off",
        }
    }
}

/// Certificate revocation checking for every non-root certificate of
/// management client chains and syslog collector chains.
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: IA-5(2)(b)(1) (PKI-Based Authentication - path and
///   status validation); IA-5(2)(b)(2) - `cache_dir`, cache sizes
/// - RFC 6960 (OCSP), RFC 5280 §5, §6.3 (CRL)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationConfig {
    #[serde(default = "d_rev_mode")]
    pub mode: RevocationMode,
    #[serde(default = "d_skew")]
    pub clock_skew_secs: u32,
    /// Time budget for the whole chain, per handshake.
    #[serde(default = "d_budget")]
    pub budget_ms: u64,
    /// Optional on-disk CRL cache (absolute, 0700, owned by the service user).
    pub cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub ocsp: OcspConfig,
    #[serde(default)]
    pub crl: CrlConfig,
    /// OCSP/CRL name resolution (process-wide; only under `[tls.revocation]`).
    #[serde(default)]
    pub resolver: Option<DnsResolverConfig>,
}

impl Default for RevocationConfig {
    fn default() -> Self {
        Self {
            mode: d_rev_mode(),
            clock_skew_secs: d_skew(),
            budget_ms: d_budget(),
            cache_dir: None,
            ocsp: OcspConfig::default(),
            crl: CrlConfig::default(),
            resolver: None,
        }
    }
}

/// Most `tls.revocation.resolver.nameservers` entries.
pub const MAX_RESOLVER_NAMESERVERS: usize = 3;

/// `[tls.revocation.resolver]`: DNS for OCSP/CRL fetches (hickory, plain
/// UDP/TCP). Absent or without `nameservers`: `/etc/resolv.conf`, re-read
/// when it changes. nsswitch is not consulted (POAM-045).
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: CM-6, CM-7 - validated, no permissive default; SC-5 -
///   bounded per-server timeout
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsResolverConfig {
    /// IP literals, optionally with a port (`192.0.2.53`, `192.0.2.53:5353`,
    /// `[2001:db8::53]:53`); at most 3. Empty: resolv.conf.
    #[serde(default)]
    pub nameservers: Vec<String>,
    /// Per-server query timeout, 200..=5000 ms.
    #[serde(default = "d_resolver_timeout")]
    pub timeout_ms: u64,
    /// Consult `/etc/hosts` before DNS.
    #[serde(default = "d_true")]
    pub use_hosts_file: bool,
}

impl Default for DnsResolverConfig {
    fn default() -> Self {
        Self { nameservers: Vec::new(), timeout_ms: d_resolver_timeout(), use_hosts_file: true }
    }
}

fn d_resolver_timeout() -> u64 {
    2000
}

fn parse_nameserver(s: &str) -> Option<SocketAddr> {
    s.parse::<SocketAddr>().ok().or_else(|| s.parse::<std::net::IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
}

impl DnsResolverConfig {
    /// Parsed nameservers (entries are checked by [`Self::validate`]).
    pub fn nameserver_addrs(&self) -> Vec<SocketAddr> {
        self.nameservers.iter().filter_map(|s| parse_nameserver(s)).collect()
    }

    pub fn validate(&self, at: &str) -> Result<(), ConfigError> {
        if self.nameservers.len() > MAX_RESOLVER_NAMESERVERS {
            return invalid(format!("{at}.nameservers: at most {MAX_RESOLVER_NAMESERVERS} entries"));
        }
        for n in &self.nameservers {
            match parse_nameserver(n) {
                Some(a) if a.port() != 0 && !a.ip().is_unspecified() => {}
                _ => {
                    return invalid(format!(
                        "{at}.nameservers entry {n:?}: must be an IP address with an optional non-zero port"
                    ));
                }
            }
        }
        if !(200..=5000).contains(&self.timeout_ms) {
            return invalid(format!("{at}.timeout_ms must be 200..=5000"));
        }
        Ok(())
    }
}

fn d_rev_mode() -> RevocationMode {
    RevocationMode::HardFail
}
fn d_skew() -> u32 {
    300
}
fn d_budget() -> u64 {
    4000
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OcspMethod {
    Post,
    Get,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OcspCertIdHash {
    Sha256,
    /// RFC 5019 lightweight responders.
    Sha1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcspConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Leaf only; overrides the leaf's AIA responder.
    pub responder_url: Option<String>,
    #[serde(default = "d_true")]
    pub use_aia: bool,
    #[serde(default = "d_ocsp_method")]
    pub method: OcspMethod,
    #[serde(default = "d_ocsp_hash")]
    pub cert_id_hash: OcspCertIdHash,
    #[serde(default = "d_true")]
    pub nonce: bool,
    #[serde(default)]
    pub require_nonce: bool,
    #[serde(default = "d_ocsp_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "d_ocsp_max_age")]
    pub max_age_secs: u32,
    #[serde(default = "d_ocsp_entries")]
    pub cache_entries: u32,
}

impl Default for OcspConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            responder_url: None,
            use_aia: true,
            method: d_ocsp_method(),
            cert_id_hash: d_ocsp_hash(),
            nonce: true,
            require_nonce: false,
            timeout_ms: d_ocsp_timeout(),
            max_age_secs: d_ocsp_max_age(),
            cache_entries: d_ocsp_entries(),
        }
    }
}

fn d_ocsp_method() -> OcspMethod {
    OcspMethod::Post
}
fn d_ocsp_hash() -> OcspCertIdHash {
    OcspCertIdHash::Sha256
}
fn d_ocsp_timeout() -> u64 {
    2000
}
fn d_ocsp_max_age() -> u32 {
    3600
}
fn d_ocsp_entries() -> u32 {
    1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrlConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Use `http://` fullName URIs from CRL Distribution Points.
    #[serde(default = "d_true")]
    pub use_cdp: bool,
    #[serde(default)]
    pub urls: Vec<String>,
    /// Absolute paths, DER or PEM.
    #[serde(default)]
    pub files: Vec<PathBuf>,
    #[serde(default = "d_crl_timeout")]
    pub timeout_ms: u64,
    /// Per CRL.
    #[serde(default = "d_crl_max_bytes")]
    pub max_bytes: u64,
    /// Estimated memory of all parsed CRLs.
    #[serde(default = "d_crl_cache_bytes")]
    pub cache_bytes: u64,
    #[serde(default = "d_crl_max")]
    pub max_crls: u32,
    #[serde(default = "d_crl_margin")]
    pub refresh_margin_secs: u32,
}

impl Default for CrlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            use_cdp: true,
            urls: Vec::new(),
            files: Vec::new(),
            timeout_ms: d_crl_timeout(),
            max_bytes: d_crl_max_bytes(),
            cache_bytes: d_crl_cache_bytes(),
            max_crls: d_crl_max(),
            refresh_margin_secs: d_crl_margin(),
        }
    }
}

fn d_crl_timeout() -> u64 {
    5000
}
fn d_crl_max_bytes() -> u64 {
    10 << 20
}
fn d_crl_cache_bytes() -> u64 {
    64 << 20
}
fn d_crl_max() -> u32 {
    64
}
fn d_crl_margin() -> u32 {
    3600
}

/// Largest accepted `crl.max_bytes` (one CRL).
pub const MAX_CRL_BYTES: u64 = 64 << 20;
/// Largest accepted `crl.cache_bytes`.
pub const MAX_CRL_CACHE_BYTES: u64 = 1 << 30;

fn check_abs(what: &str, p: &Path) -> Result<(), ConfigError> {
    if p.is_absolute() { Ok(()) } else { invalid(format!("{what} must be an absolute path")) }
}

fn check_url(what: &str, u: &str) -> Result<(), ConfigError> {
    HttpUrl::parse(u).map(|_| ()).map_err(|e| ConfigError::Invalid(format!("{what} {u:?}: {e}")))
}

impl RevocationConfig {
    /// Static checks; `cache_dir` ownership/mode and CRL files are checked
    /// by `plat-tls` at start.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-5 - every cache and fetch is bounded
    pub fn validate(&self, at: &str) -> Result<(), ConfigError> {
        let (o, c) = (&self.ocsp, &self.crl);
        if self.mode != RevocationMode::Off && !o.enabled && !c.enabled {
            return invalid(format!(
                "{at}: ocsp.enabled and crl.enabled are both false; set mode = \"off\" explicitly"
            ));
        }
        if self.clock_skew_secs > 3600 {
            return invalid(format!("{at}.clock_skew_secs must be 0..=3600"));
        }
        if !(500..=20_000).contains(&self.budget_ms) {
            return invalid(format!("{at}.budget_ms must be 500..=20000"));
        }
        if let Some(d) = &self.cache_dir {
            check_abs(&format!("{at}.cache_dir"), d)?;
        }
        if !(200..=10_000).contains(&o.timeout_ms) {
            return invalid(format!("{at}.ocsp.timeout_ms must be 200..=10000"));
        }
        if o.enabled && self.budget_ms < o.timeout_ms {
            return invalid(format!("{at}.budget_ms must be >= ocsp.timeout_ms"));
        }
        if !(60..=604_800).contains(&o.max_age_secs) {
            return invalid(format!("{at}.ocsp.max_age_secs must be 60..=604800"));
        }
        if !(1..=65_536).contains(&o.cache_entries) {
            return invalid(format!("{at}.ocsp.cache_entries must be 1..=65536"));
        }
        if let Some(u) = &o.responder_url {
            check_url(&format!("{at}.ocsp.responder_url"), u)?;
        }
        if o.require_nonce && !o.nonce {
            return invalid(format!("{at}.ocsp.require_nonce needs ocsp.nonce = true"));
        }
        if !(500..=30_000).contains(&c.timeout_ms) {
            return invalid(format!("{at}.crl.timeout_ms must be 500..=30000"));
        }
        if !(1024..=MAX_CRL_BYTES).contains(&c.max_bytes) {
            return invalid(format!("{at}.crl.max_bytes must be 1024..={MAX_CRL_BYTES}"));
        }
        if c.cache_bytes < c.max_bytes || c.cache_bytes > MAX_CRL_CACHE_BYTES {
            return invalid(format!("{at}.crl.cache_bytes must be max_bytes..={MAX_CRL_CACHE_BYTES}"));
        }
        if !(1..=1024).contains(&c.max_crls) {
            return invalid(format!("{at}.crl.max_crls must be 1..=1024"));
        }
        if c.refresh_margin_secs > 604_800 {
            return invalid(format!("{at}.crl.refresh_margin_secs must be 0..=604800"));
        }
        // SC-5: configured sources must fit in the cache they feed.
        if c.urls.len() + c.files.len() > c.max_crls as usize {
            return invalid(format!("{at}.crl: urls + files must not exceed max_crls"));
        }
        for u in &c.urls {
            check_url(&format!("{at}.crl.urls entry"), u)?;
        }
        for f in &c.files {
            check_abs(&format!("{at}.crl.files entry"), f)?;
        }
        if let Some(r) = &self.resolver {
            // One process-wide resolver: overrides cannot change it.
            if at != "tls.revocation" {
                return invalid(format!("{at}.resolver: only [tls.revocation.resolver] is allowed (process-wide)"));
            }
            r.validate(&format!("{at}.resolver"))?;
        }
        Ok(())
    }
}

/// Allow-list entry: printable ASCII or UTF-8 without control characters,
/// no wildcard (matching is exact).
fn check_identity(at: &str, e: &str) -> Result<(), ConfigError> {
    if e.is_empty() || e.len() > MAX_ALLOWED_CLIENT_LEN {
        return invalid(format!("{at} entries must be 1..={MAX_ALLOWED_CLIENT_LEN} bytes"));
    }
    if e.chars().any(char::is_control) || e.trim() != e {
        return invalid(format!("{at} entry {e:?} has control characters or surrounding spaces"));
    }
    if e.contains('*') {
        return invalid(format!("{at} entry {e:?}: wildcards are not supported (exact match)"));
    }
    // Typed entries only: a bare value could match a CN where a SAN was
    // meant (or the reverse).
    let Some((kind, value)) = e.split_once(':') else {
        return invalid(format!("{at} entry {e:?} must be typed: cn:, dns:, uri: or sha256:"));
    };
    if value.is_empty() {
        return invalid(format!("{at} entry {e:?} has an empty value"));
    }
    match kind {
        "cn" | "dns" | "uri" => Ok(()),
        "sha256" if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(()),
        "sha256" => invalid(format!("{at} entry {e:?}: sha256: needs 64 hex digits (certificate DER fingerprint)")),
        _ => invalid(format!("{at} entry {e:?} must be typed: cn:, dns:, uri: or sha256:")),
    }
}

fn check_node_name(at: &str, name: &str) -> Result<(), ConfigError> {
    if name.is_empty() || name.len() > 64 {
        return invalid(format!("{at} must be 1..=64 characters"));
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) {
        return invalid(format!("{at} may only contain [A-Za-z0-9-_.]"));
    }
    Ok(())
}

/// A peer address: concrete IP and non-zero port.
fn check_peer_addr(at: &str, a: SocketAddr) -> Result<(), ConfigError> {
    if a.ip().is_unspecified() || a.ip().is_multicast() || a.port() == 0 {
        return invalid(format!("{at} {a} must be a unicast address with a non-zero port"));
    }
    Ok(())
}

fn check_allowed_client(e: &str) -> Result<(), ConfigError> {
    check_identity("management.tls.allowed_clients", e)
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Io(path.into(), e))?;
        Self::from_toml(&text)
    }

    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let cfg: Config = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let t = &self.translation;
        let n = &self.nat64;

        check_node_name("node.name", &self.node.name)?;
        if self.cluster.node_count == 0 || self.node.id >= self.cluster.node_count {
            return invalid("node.id must be < cluster.node_count");
        }

        // RFC 6052 §2.2 prefix lengths; bits 64..71 must be zero.
        if ![32, 40, 48, 56, 64, 96].contains(&t.nat64_prefix.prefix_len()) {
            return invalid("translation.nat64_prefix length must be 32/40/48/56/64/96");
        }
        if (t.nat64_prefix.network() >> 56) & 0xff != 0 {
            return invalid("translation.nat64_prefix bits 64-71 (u-octet) must be zero");
        }
        if t.client_prefixes.is_empty() {
            return invalid("translation.client_prefixes must list at least one prefix (SC-7)");
        }
        if t.ipv6_mtu < 1280 || t.ipv4_mtu < 576 {
            return invalid("translation MTUs must be >= 1280 (IPv6) and >= 576 (IPv4)");
        }
        if t.lowest_ipv6_mtu < 1280 || t.lowest_ipv6_mtu > t.ipv6_mtu {
            return invalid("translation.lowest_ipv6_mtu must be 1280..=ipv6_mtu");
        }
        if t.icmp_errors_per_sec > 100_000 {
            return invalid("translation.icmp_errors_per_sec must be <= 100000");
        }
        // SC-5: a quarter of the bucket is reserved for PMTU errors
        // (see the engine token bucket); below 4 it would round to zero.
        if (1..4).contains(&t.icmp_errors_per_sec) {
            return invalid("translation.icmp_errors_per_sec must be 0 (off) or >= 4");
        }
        // SC-7: a client prefix is a subscriber aggregate, never "everything",
        // and must not overlap the NAT64 prefix (which would let synthesized
        // addresses act as clients).
        for c in &t.client_prefixes {
            if c.prefix_len() < 16 {
                return invalid(format!("translation.client_prefixes entry {c} is shorter than /16"));
            }
            if overlaps6(c, &t.nat64_prefix) {
                return invalid(format!("translation.client_prefixes entry {c} overlaps nat64_prefix"));
            }
        }

        if let Some(a) = t.icmp_source_v6 {
            let v = u128::from(a);
            if a.is_unspecified() || a.is_loopback() || a.is_multicast() {
                return invalid("translation.icmp_source_v6 must be a unicast address");
            }
            // COMPLIANCE MAPPING:
            // - NIST 800-53: SC-7 (Boundary Protection)
            // - RFC 4291 §2.5.5.2/§2.5.6 - link-local and IPv4-mapped
            //   addresses are not valid sources on the wire
            if a.is_unicast_link_local() || a.to_ipv4_mapped().is_some() {
                return invalid("translation.icmp_source_v6 must not be link-local or IPv4-mapped");
            }
            if t.nat64_prefix.contains(v) || t.client_prefixes.iter().any(|c| c.contains(v)) {
                return invalid("translation.icmp_source_v6 must be outside nat64_prefix and client_prefixes");
            }
        }

        // COMPLIANCE MAPPING:
        // - NIST 800-53: SC-7(5), AC-4 - cross-node hairpin needs a named
        //   cluster-internal ingress for the host pool-source guard (POAM-024)
        if t.cross_node_hairpin && t.cluster_interfaces.is_empty() {
            return invalid("translation.cross_node_hairpin requires translation.cluster_interfaces");
        }
        let steers = self.cluster.members.iter().any(|m| m.steer_prefix.is_some());
        if !t.cross_node_hairpin && !steers && !t.cluster_interfaces.is_empty() {
            return invalid(
                "translation.cluster_interfaces is only valid with cross_node_hairpin = true \
                 or a cluster.members.steer_prefix",
            );
        }
        if t.cluster_interfaces.len() > 16 {
            return invalid("translation.cluster_interfaces must list at most 16 interfaces");
        }
        for i in &t.cluster_interfaces {
            if i.is_empty() || i.len() > 15 || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) {
                return invalid(format!("translation.cluster_interfaces entry {i:?} is not a valid interface name"));
            }
        }
        if n.pool.is_empty() {
            return invalid("nat64.pool must not be empty");
        }
        for p in &n.pool {
            if NEVER_TRANSLATABLE_V4.iter().any(|&(net, len)| overlaps4(p, net, len)) {
                return invalid(format!("nat64.pool {p} intersects never-translatable IPv4 space"));
            }
        }
        // COMPLIANCE MAPPING:
        // - RFC 6052 §3.1 - the WKP must not represent non-global IPv4
        //   space, so a non-global pool cannot be used with it (hairpinning
        //   would need exactly that representation; RFC-201).
        if t.nat64_prefix.prefix_len() == 96
            && t.nat64_prefix.network() == WKP
            && let Some(p) = n.pool.iter().find(|p| has_non_global4(p))
        {
            return invalid(format!(
                "nat64.pool {p} holds non-global IPv4 space, which the Well-Known Prefix must not represent \
                 (RFC 6052 §3.1); use a network-specific prefix"
            ));
        }
        let pool_size: u64 = n.pool.iter().map(|p| p.size()).sum();
        if pool_size > MAX_POOL_ADDRS {
            return invalid(format!("nat64.pool has {pool_size} addresses; maximum is {MAX_POOL_ADDRS}"));
        }
        for c in &self.cluster.owned_pool {
            if !n.pool.iter().any(|p| p.prefix_len() <= c.prefix_len() && p.contains(c.network())) {
                return invalid(format!("cluster.owned_pool {c} is not inside nat64.pool"));
            }
        }
        if n.port_min < 1024 || n.port_min > n.port_max {
            return invalid("nat64.port_min must be >= 1024 and <= port_max");
        }
        let range = u32::from(n.port_max) - u32::from(n.port_min) + 1;
        if n.port_block_size < 64 || u32::from(n.port_block_size) > range {
            return invalid("nat64.port_block_size must be in 64..=port range");
        }
        if n.max_blocks_per_subscriber == 0 {
            return invalid("nat64.max_blocks_per_subscriber must be > 0");
        }
        if !(32..=128).contains(&n.subscriber_prefix_len) {
            return invalid("nat64.subscriber_prefix_len must be 32..=128");
        }
        if n.max_sessions == 0 || n.max_sessions_per_subscriber == 0 {
            return invalid("nat64 session limits must be > 0");
        }
        if n.max_subscribers == 0 || n.max_subscribers > MAX_SUBSCRIBERS {
            return invalid(format!("nat64.max_subscribers must be 1..={MAX_SUBSCRIBERS}"));
        }
        if !(32..=n.subscriber_prefix_len).contains(&n.aggregate_prefix_len) {
            return invalid("nat64.aggregate_prefix_len must be 32..=subscriber_prefix_len");
        }
        if n.max_subscribers_per_aggregate == 0 || n.max_subscribers_per_aggregate > MAX_SUBSCRIBERS {
            return invalid(format!("nat64.max_subscribers_per_aggregate must be 1..={MAX_SUBSCRIBERS}"));
        }
        if n.table_shards == 0 || n.table_shards > 1 << 16 {
            return invalid("nat64.table_shards must be 1..=65536");
        }

        let to = &self.timeouts;
        if to.udp_secs < 120 || to.tcp_established_secs < 7440 || to.tcp_transitory_secs < 240 {
            return invalid("timeouts below RFC 6146 minimums (udp 120, tcp_est 7440, tcp_trans 240)");
        }
        // RFC 6146 §4: ICMP query timeout minimum 60 s.
        if to.icmp_secs < 60 {
            return invalid("timeouts.icmp_secs must be >= 60 (RFC 6146)");
        }
        // SC-5: upper bounds keep idle state from being held indefinitely.
        if to.udp_secs > MAX_TIMEOUT_SECS
            || to.tcp_established_secs > MAX_TIMEOUT_SECS
            || to.tcp_transitory_secs > MAX_TIMEOUT_SECS
            || to.icmp_secs > MAX_TIMEOUT_SECS
        {
            return invalid(format!("timeouts must be <= {MAX_TIMEOUT_SECS} s"));
        }

        self.validate_fragments()?;

        let a = &self.audit;
        if !(1024..=1 << 26).contains(&a.queue_capacity) {
            return invalid("audit.queue_capacity must be 1024..=67108864");
        }
        if a.batch_max == 0 || a.flush_interval_ms == 0 {
            return invalid("audit.batch_max and flush_interval_ms must be > 0");
        }
        if a.file.is_none() && a.syslog.is_empty() {
            return invalid("audit requires at least one destination (file or syslog) (AU-12)");
        }
        // COMPLIANCE MAPPING:
        // - NIST 800-53: AU-5, AU-9 - fail-closed is driven by the local file
        //   (syslog delivery is best-effort), so refuse_new_bindings without
        //   a file would never refuse anything.
        if a.on_overflow == OverflowPolicy::RefuseNewBindings && a.file.is_none() {
            return invalid("audit.on_overflow = \"refuse_new_bindings\" requires [audit.file] (AU-5)");
        }
        if a.file.as_ref().is_some_and(|f| f.max_bytes < MIN_FILE_BYTES) {
            return invalid("audit.file.max_bytes must be >= 1048576");
        }
        if a.file.as_ref().is_some_and(|f| f.max_files > MAX_AUDIT_FILES) {
            return invalid(format!("audit.file.max_files must be 0 (keep all) or 1..={MAX_AUDIT_FILES}"));
        }
        if a.file.as_ref().is_some_and(|f| f.min_free_bytes < MIN_FILE_BYTES) {
            // AU-5(1): the storage-capacity warning cannot be disabled.
            return invalid("audit.file.min_free_bytes must be >= 1048576 (0 is refused; omit it for the default)");
        }
        // RFC 5424 §6.2.5 APP-NAME: 1*48PRINTUSASCII.
        for sl in &a.syslog {
            if sl.app_name.is_empty()
                || sl.app_name.len() > 48
                || !sl.app_name.bytes().all(|b| (b'!'..=b'~').contains(&b))
            {
                return invalid("audit.syslog.app_name must be 1..=48 printable US-ASCII characters, no spaces");
            }
        }

        for sl in &a.syslog {
            match (sl.transport, &sl.tls) {
                (SyslogTransport::Tls, None) => {
                    return invalid(format!(
                        "audit.syslog {}: transport = \"tls\" requires [audit.syslog.tls]",
                        sl.address
                    ));
                }
                (SyslogTransport::Udp | SyslogTransport::Tcp, Some(_)) => {
                    return invalid(format!(
                        "audit.syslog {}: [audit.syslog.tls] is only valid with transport = \"tls\"",
                        sl.address
                    ));
                }
                (SyslogTransport::Tls, Some(t)) => {
                    // RFC 5425 §5.2: the collector is identified by name.
                    if !is_dns_name(&t.server_name) && t.server_name.parse::<std::net::IpAddr>().is_err() {
                        return invalid(format!(
                            "audit.syslog.tls.server_name {:?} must be a DNS name or IP address",
                            t.server_name
                        ));
                    }
                    check_abs("audit.syslog.tls.ca_file", &t.ca_file)?;
                    match (&t.cert_file, &t.key_file) {
                        (Some(c), Some(k)) => {
                            check_abs("audit.syslog.tls.cert_file", c)?;
                            check_abs("audit.syslog.tls.key_file", k)?;
                        }
                        (None, None) => {}
                        _ => return invalid("audit.syslog.tls.cert_file and key_file must be set together"),
                    }
                    if let Some(r) = &t.revocation {
                        r.validate("audit.syslog.tls.revocation")?;
                    }
                }
                _ => {}
            }
        }

        self.tls.revocation.validate("tls.revocation")?;

        // COMPLIANCE MAPPING:
        // - NIST 800-53: AC-17, SC-8, CM-7 - plaintext management only on
        //   loopback; any other address only with mutual TLS. With
        //   [management.tls] the single listener is mTLS (no plaintext
        //   listener alongside it).
        let m = &self.management;
        match (&m.listen, &m.tls) {
            (Some(l), None) if !l.ip().is_loopback() => {
                return invalid("management.listen must be a loopback address unless [management.tls] is configured");
            }
            (None, Some(_)) => return invalid("[management.tls] requires management.listen"),
            (Some(_), Some(t)) => {
                check_abs("management.tls.cert_file", &t.cert_file)?;
                check_abs("management.tls.key_file", &t.key_file)?;
                check_abs("management.tls.client_ca_file", &t.client_ca_file)?;
                if t.allowed_clients.is_empty() || t.allowed_clients.len() > MAX_ALLOWED_CLIENTS {
                    return invalid(format!(
                        "management.tls.allowed_clients must list 1..={MAX_ALLOWED_CLIENTS} identities"
                    ));
                }
                for e in &t.allowed_clients {
                    check_allowed_client(e)?;
                }
                if !(1..=64).contains(&t.max_connections) {
                    return invalid("management.tls.max_connections must be 1..=64");
                }
                if !(1..=64).contains(&t.max_connections_per_ip) {
                    return invalid("management.tls.max_connections_per_ip must be 1..=64");
                }
                if !(500..=30_000).contains(&t.handshake_timeout_ms) {
                    return invalid("management.tls.handshake_timeout_ms must be 500..=30000");
                }
                let r = &self.tls.revocation;
                if r.mode != RevocationMode::Off && t.handshake_timeout_ms < r.budget_ms + 1000 {
                    return invalid("management.tls.handshake_timeout_ms must be >= tls.revocation.budget_ms + 1000");
                }
            }
            _ => {}
        }
        if self.dataplane.sweep_interval_ms == 0 || self.dataplane.sweep_interval_ms > MAX_SWEEP_INTERVAL_MS {
            return invalid(format!("dataplane.sweep_interval_ms must be 1..={MAX_SWEEP_INTERVAL_MS}"));
        }
        if !(120..=3600).contains(&n.block_cooldown_secs) {
            return invalid("nat64.block_cooldown_secs must be 120..=3600 (RFC 6888 REQ-8)");
        }
        // COMPLIANCE MAPPING:
        // - NIST 800-53: SC-5, CM-6 - bounded held-SYN state
        // - RFC 6146 §4 - TCP_INCOMING_SYN is at least 6 s
        if n.max_held_syns > MAX_HELD_SYNS {
            return invalid(format!("nat64.max_held_syns must be 0..={MAX_HELD_SYNS}"));
        }
        if !(1..=MAX_HELD_SYNS_PER_BIB).contains(&n.max_held_syns_per_bib) {
            return invalid(format!("nat64.max_held_syns_per_bib must be 1..={MAX_HELD_SYNS_PER_BIB}"));
        }
        if !(6..=60).contains(&n.held_syn_secs) {
            return invalid("nat64.held_syn_secs must be 6..=60 (RFC 6146 §4 TCP_INCOMING_SYN)");
        }
        if n.held_syn_unreachable && !n.tcp_simultaneous_open {
            return invalid("nat64.held_syn_unreachable requires nat64.tcp_simultaneous_open = true");
        }
        self.validate_cluster()?;
        self.validate_xdp()
    }

    /// `[xdp]` (POAM-016 Phase 1, plan §4.5). Nothing is checked while it
    /// is off, so an old or minimal config parses and validates unchanged.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: CM-6, CM-7 - off by default; generic (SKB) mode only
    ///   with `allow_generic`; bounded interface list with roles
    /// - NIST 800-53: SC-5 - fast-path capacity 4096..=`nat64.max_sessions`
    /// - NIST 800-53: SC-24 - dead-man deadline at least 4 heartbeats and,
    ///   with HA, no later than the lease self-fence instant
    fn validate_xdp(&self) -> Result<(), ConfigError> {
        let x = &self.xdp;
        if !x.enabled {
            return Ok(());
        }
        if x.interfaces.is_empty() || x.interfaces.len() > XDP_MAX_INTERFACES {
            return invalid(format!("xdp.interfaces: 1..={XDP_MAX_INTERFACES} entries required"));
        }
        for (i, f) in x.interfaces.iter().enumerate() {
            if f.name.is_empty()
                || f.name.len() > 15
                || !f.name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            {
                return invalid(format!("xdp.interfaces[{i}].name must be 1..=15 chars [A-Za-z0-9_.-]"));
            }
            if f.name == self.dataplane.interface {
                return invalid(format!("xdp.interfaces[{i}].name must not be the TUN (dataplane.interface)"));
            }
            if x.interfaces.iter().take(i).any(|g| g.name == f.name) {
                return invalid(format!("xdp.interfaces[{i}].name {} is listed twice", f.name));
            }
        }
        if x.mode == XdpMode::Generic && !x.allow_generic {
            return invalid("xdp.mode = \"generic\" needs xdp.allow_generic = true (testing only)");
        }
        let cap = u32::try_from(self.nat64.max_sessions).unwrap_or(u32::MAX);
        if x.max_sessions < XDP_MIN_SESSIONS || x.max_sessions > cap {
            return invalid(format!("xdp.max_sessions must be {XDP_MIN_SESSIONS}..=nat64.max_sessions ({cap})"));
        }
        if !(50..=1000).contains(&x.heartbeat_ms) {
            return invalid("xdp.heartbeat_ms must be 50..=1000");
        }
        if u64::from(x.deadline_ms) < 4 * u64::from(x.heartbeat_ms) {
            return invalid("xdp.deadline_ms must be >= 4 x xdp.heartbeat_ms");
        }
        if let Some(ha) = self.cluster.ha_active() {
            let cap = ha.lease_ms.saturating_mul(100 - u64::from(ha.drift_margin_pct.min(100))) / 100;
            if u64::from(x.deadline_ms) > cap {
                return invalid(format!(
                    "xdp.deadline_ms must be <= cluster.ha.lease_ms x (1 - drift_margin_pct/100) = {cap}"
                ));
            }
        }
        Ok(())
    }

    /// `[translation.fragments]` ranges and the timeout ordering.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: SC-5, CM-6 - bounded, validated fragment limits
    /// - RFC 6146 §3.4 - fragment timeout at least FRAGMENT_MIN (2 s) and
    ///   below the UDP/ICMP session timeouts, so a cached first-fragment
    ///   mapping never outlives an idle session
    fn validate_fragments(&self) -> Result<(), ConfigError> {
        let f = &self.translation.fragments;
        if !(64..=65536).contains(&f.max_entries) {
            return invalid("translation.fragments.max_entries must be 64..=65536");
        }
        if !(2000..=60_000).contains(&f.timeout_ms) {
            return invalid("translation.fragments.timeout_ms must be 2000..=60000 (RFC 6146 FRAGMENT_MIN)");
        }
        let min_session_ms = u64::from(self.timeouts.udp_secs.min(self.timeouts.icmp_secs)) * 1000;
        if u64::from(f.timeout_ms) >= min_session_ms {
            return invalid("translation.fragments.timeout_ms must be below timeouts.udp_secs and icmp_secs");
        }
        if !(2..=128).contains(&f.max_fragments_per_datagram) {
            return invalid("translation.fragments.max_fragments_per_datagram must be 2..=128");
        }
        if f.max_buffered_fragments > 1024 {
            return invalid("translation.fragments.max_buffered_fragments must be 0..=1024");
        }
        if !(1280..=9216).contains(&f.buffer_slot_bytes) {
            return invalid("translation.fragments.buffer_slot_bytes must be 1280..=9216");
        }
        if f.reassembly_slots > 64 {
            return invalid("translation.fragments.reassembly_slots must be 0..=64");
        }
        if !(1280..=65535).contains(&f.max_reassembly_bytes) {
            return invalid("translation.fragments.max_reassembly_bytes must be 1280..=65535");
        }
        let mem = f.memory_per_worker();
        if mem > MAX_FRAG_BYTES_PER_WORKER {
            return invalid(format!(
                "translation.fragments needs {mem} bytes per worker; maximum is {MAX_FRAG_BYTES_PER_WORKER}"
            ));
        }
        Ok(())
    }

    /// One member's steering prefix (uniqueness is checked by the caller).
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: CM-6 (Configuration Settings)
    /// - NIST 800-53: SC-7 - disjoint from the NAT64 prefix (a destination is
    ///   either steered or not) and from every client prefix (a steering
    ///   address is never a client)
    /// - NIST 800-53: CP-10, SC-7 - contains no address the cluster itself
    ///   uses: the owner's host routes the whole prefix into the TUN, which
    ///   would cut off its peer channel
    /// - RFC 6052 §2.2 - /96, bits 64-71 zero
    /// - RFC 6052 §3.1 - the Well-Known Prefix must not stand for non-global
    ///   IPv4 addresses, which a steered packet may carry. This project also
    ///   refuses it because it cannot be specific to one member
    /// - RFC 4443 §2.2 - ICMPv6 errors to clients never come from a steering
    ///   address
    fn check_steer_prefix(&self, p: &Ipv6Cidr) -> Result<(), ConfigError> {
        let t = &self.translation;
        let at = "cluster.members.steer_prefix";
        if p.prefix_len() != 96 {
            return invalid(format!("{at} {p} must be a /96"));
        }
        if (p.network() >> 56) & 0xff != 0 {
            return invalid(format!("{at} {p} bits 64-71 (u-octet) must be zero"));
        }
        let a = std::net::Ipv6Addr::from(p.network());
        if a.is_unspecified() || a.is_multicast() || a.is_unicast_link_local() || a.to_ipv4_mapped().is_some() {
            return invalid(format!("{at} {p} must be a routable unicast prefix"));
        }
        if p.network() == WKP {
            return invalid(format!("{at} {p} must not be the Well-Known Prefix"));
        }
        if overlaps6(p, &t.nat64_prefix) {
            return invalid(format!("{at} {p} overlaps translation.nat64_prefix"));
        }
        if let Some(c) = t.client_prefixes.iter().find(|c| overlaps6(p, c)) {
            return invalid(format!("{at} {p} overlaps translation.client_prefixes entry {c}"));
        }
        let has = |a: std::net::IpAddr| matches!(a, std::net::IpAddr::V6(a) if p.contains(u128::from(a)));
        if let Some(m) = self.cluster.members.iter().find(|m| has(m.peer_addr.ip())) {
            return invalid(format!("{at} {p} contains the peer_addr {} of member id {}", m.peer_addr, m.id));
        }
        if let Some(h) = &self.cluster.ha {
            if has(h.listen.ip()) {
                return invalid(format!("{at} {p} contains cluster.ha.listen {}", h.listen));
            }
            if let Some(w) = h.witness.as_ref().filter(|w| has(w.addr.ip())) {
                return invalid(format!("{at} {p} contains cluster.ha.witness.addr {}", w.addr));
            }
        }
        if let Some(a) = t.icmp_source_v6.filter(|a| has((*a).into())) {
            return invalid(format!("{at} {p} contains translation.icmp_source_v6 {a}"));
        }
        Ok(())
    }

    /// Partition, member list, HA and steering rules.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: CM-6 - every cluster value range-checked; HA off unless
    ///   configured
    /// - NIST 800-53: SC-5 - slice count, rings, queues and frames bounded
    /// - NIST 800-53: IA-3, AC-3 - typed, unique peer identities
    /// - NIST 800-53: SC-24 - automatic failover only with a quorum that
    ///   survives one member loss
    fn validate_cluster(&self) -> Result<(), ConfigError> {
        let c = &self.cluster;
        let n = &self.nat64;

        if c.partition == Partition::Slices {
            if !(16..=32).contains(&c.slice_prefix_len) {
                return invalid("cluster.slice_prefix_len must be 16..=32");
            }
            if let Some(p) = n.pool.iter().find(|p| p.prefix_len() > c.slice_prefix_len) {
                return invalid(format!(
                    "nat64.pool {p} is narrower than cluster.slice_prefix_len /{}",
                    c.slice_prefix_len
                ));
            }
            let slices = c.slice_count(&n.pool);
            if slices > MAX_SLICES {
                return invalid(format!(
                    "nat64.pool splits into {slices} slices at /{}; maximum is {MAX_SLICES} \
                     (use a shorter cluster.slice_prefix_len)",
                    c.slice_prefix_len
                ));
            }
            if !c.owned_pool.is_empty() {
                return invalid("cluster.owned_pool cannot be combined with partition = \"slices\"");
            }
        }

        if !c.members.is_empty() {
            if c.members.len() > MAX_CLUSTER_MEMBERS {
                return invalid(format!("cluster.members must list at most {MAX_CLUSTER_MEMBERS} members"));
            }
            if usize::from(c.node_count) != c.members.len() {
                return invalid("cluster.node_count must equal the number of [[cluster.members]]");
            }
            let mut seen = vec![false; c.members.len()];
            for (i, m) in c.members.iter().enumerate() {
                let Some(slot) = seen.get_mut(usize::from(m.id)) else {
                    return invalid(format!("cluster.members id {} must be < {}", m.id, c.members.len()));
                };
                if std::mem::replace(slot, true) {
                    return invalid(format!("cluster.members id {} is listed twice", m.id));
                }
                check_node_name("cluster.members.name", &m.name)?;
                check_identity("cluster.members.identity", &m.identity)?;
                check_peer_addr("cluster.members.peer_addr", m.peer_addr)?;
                if !(1..=100).contains(&m.weight) {
                    return invalid("cluster.members.weight must be 1..=100");
                }
                if let Some(p) = &m.steer_prefix {
                    self.check_steer_prefix(p)?;
                }
                for o in &c.members[..i] {
                    if o.name == m.name {
                        return invalid(format!("cluster.members name {:?} is listed twice", m.name));
                    }
                    if o.identity == m.identity {
                        return invalid(format!("cluster.members identity {:?} is listed twice", m.identity));
                    }
                    if o.peer_addr == m.peer_addr {
                        return invalid(format!("cluster.members peer_addr {} is listed twice", m.peer_addr));
                    }
                    // All are /96, so distinct means disjoint.
                    if let Some(p) = m.steer_prefix
                        && o.steer_prefix == Some(p)
                    {
                        return invalid(format!("cluster.members steer_prefix {p} is listed twice"));
                    }
                }
            }
            match c.members.iter().find(|m| m.id == self.node.id) {
                Some(me) if me.name == self.node.name => {}
                _ => return invalid("cluster.members entry for node.id must carry node.name"),
            }
        }

        // COMPLIANCE MAPPING:
        // - NIST 800-53: CM-6 - `forward` only when every member has a prefix
        //   and so can be named as a target (routes to it are the operator's)
        // - RFC 4787 REQ-1, RFC 6888 REQ-2 - and only with paired pooling:
        //   with blocks in two slices, a subscriber stays known on a node
        //   that gave one of them up, and flows of the moved block would get
        //   a new mapping there while the owner still holds the old one
        // - NIST 800-53: SC-7(5), AC-4 - and only over named cluster interfaces
        if c.steering_mode() == SteeringMode::Forward {
            if !c.ha_enabled() {
                return invalid("cluster.steering.mode = \"forward\" requires [cluster.ha] enabled = true");
            }
            if let Some(m) = c.members.iter().find(|m| m.steer_prefix.is_none()) {
                return invalid(format!(
                    "cluster.steering.mode = \"forward\" requires steer_prefix on every member; id {} has none",
                    m.id
                ));
            }
            if self.translation.cluster_interfaces.is_empty() {
                return invalid("cluster.steering.mode = \"forward\" requires translation.cluster_interfaces");
            }
            if !n.paired_pooling {
                return invalid(
                    "cluster.steering.mode = \"forward\" requires nat64.paired_pooling = true \
                     (part of the config digest: change it on every member first)",
                );
            }
        }

        let Some(h) = c.ha_active() else {
            return Ok(());
        };
        if c.partition != Partition::Slices {
            return invalid("[cluster.ha] requires cluster.partition = \"slices\"");
        }
        if c.members.len() < 2 {
            return invalid("[cluster.ha] requires at least two [[cluster.members]]");
        }
        if h.listen.port() == 0 {
            return invalid("cluster.ha.listen needs a non-zero port");
        }
        if h.listen.ip().is_unspecified() && !h.allow_wildcard {
            return invalid("cluster.ha.listen must not be a wildcard address unless allow_wildcard = true");
        }
        if let Some(w) = &h.witness {
            check_identity("cluster.ha.witness.identity", &w.identity)?;
            check_peer_addr("cluster.ha.witness.addr", w.addr)?;
            if c.members.iter().any(|m| m.identity == w.identity) {
                return invalid("cluster.ha.witness.identity must differ from every member identity");
            }
            if c.members.iter().any(|m| m.peer_addr == w.addr) {
                return invalid("cluster.ha.witness.addr must differ from every member peer_addr");
            }
        }
        // SC-24: without a third voter a partition cannot be told apart from a
        // peer failure, so both sides would take over.
        if h.auto_failover == Some(true) && !c.quorum_tolerates_loss() {
            return invalid(
                "cluster.ha.auto_failover = true needs three or more members, or two members and a witness",
            );
        }
        if !(1000..=30_000).contains(&h.lease_ms) {
            return invalid("cluster.ha.lease_ms must be 1000..=30000");
        }
        if h.heartbeat_ms < 50 || h.heartbeat_ms > h.lease_ms / 4 {
            return invalid("cluster.ha.heartbeat_ms must be 50..=lease_ms/4");
        }
        if !(1..=50).contains(&h.drift_margin_pct) {
            return invalid("cluster.ha.drift_margin_pct must be 1..=50");
        }
        if h.tcp_adopt_secs > 3600 {
            return invalid("cluster.ha.tcp_adopt_secs must be 0..=3600");
        }
        let to = &self.timeouts;
        // COMPLIANCE MAPPING:
        // - NIST 800-53: CM-6 (Configuration Settings)
        // - RFC 6146 §3.5.2.2 - a restored session never lives shorter than
        //   TCP_TRANS (the RFC's minimum for an unconfirmed TCP session)
        if h.hints_on() && h.tcp_adopt_secs < to.tcp_transitory_secs {
            return invalid(
                "cluster.ha.tcp_adopt_secs must be >= timeouts.tcp_transitory_secs \
                 when session_hints = \"tcp\" (or set session_hints = \"off\")",
            );
        }
        // COMPLIANCE MAPPING:
        // - NIST 800-53: CM-6 (Configuration Settings), SC-5 (Denial-of-Service
        //   Protection) - UDP hint eligibility and rate are bounded
        // - RFC 4787 REQ-5 - the eligibility age is shorter than the UDP timeout
        if !(1..=60).contains(&h.udp_hint_after_secs) || h.udp_hint_after_secs >= to.udp_secs {
            return invalid("cluster.ha.udp_hint_after_secs must be 1..=60 and < timeouts.udp_secs");
        }
        if !(1..=100_000).contains(&h.udp_hints_per_sec) {
            return invalid("cluster.ha.udp_hints_per_sec must be 1..=100000");
        }
        let longest = to.udp_secs.max(to.tcp_transitory_secs).max(to.icmp_secs);
        if h.takeover_quarantine_secs < longest || h.takeover_quarantine_secs > MAX_TIMEOUT_SECS {
            return invalid(format!(
                "cluster.ha.takeover_quarantine_secs must be {longest}..={MAX_TIMEOUT_SECS} \
                 (at least the longest udp/tcp_transitory/icmp timeout)"
            ));
        }
        if !(1..=64).contains(&h.reserve_ahead_blocks) {
            return invalid("cluster.ha.reserve_ahead_blocks must be 1..=64");
        }
        if h.failback_delay_secs > 86_400 {
            return invalid("cluster.ha.failback_delay_secs must be 0..=86400");
        }
        if !(1..=64).contains(&h.max_concurrent_handovers) {
            return invalid("cluster.ha.max_concurrent_handovers must be 1..=64");
        }
        if !h.repl_ring_entries.is_power_of_two() || !(1024..=MAX_REPL_RING_ENTRIES).contains(&h.repl_ring_entries) {
            return invalid(format!(
                "cluster.ha.repl_ring_entries must be a power of two in 1024..={MAX_REPL_RING_ENTRIES}"
            ));
        }
        if !(1 << 20..=MAX_PEER_QUEUE_BYTES).contains(&h.peer_queue_bytes) {
            return invalid(format!("cluster.ha.peer_queue_bytes must be 1048576..={MAX_PEER_QUEUE_BYTES}"));
        }
        if !(64 << 10..=MAX_FRAME_BYTES).contains(&h.max_frame_bytes) {
            return invalid(format!("cluster.ha.max_frame_bytes must be 65536..={MAX_FRAME_BYTES}"));
        }
        // A snapshot keeps peer_queue_bytes / 4 in flight; a frame must fit.
        if u64::from(h.max_frame_bytes) > h.peer_queue_bytes / 4 {
            return invalid("cluster.ha.max_frame_bytes must be <= peer_queue_bytes / 4");
        }
        check_abs("cluster.ha.state_dir", &h.state_dir)?;
        if !(100..=60_000).contains(&h.hook_timeout_ms) {
            return invalid("cluster.ha.hook_timeout_ms must be 100..=60000");
        }
        if !(1000..=60_000).contains(&h.shutdown_handover_ms) {
            return invalid("cluster.ha.shutdown_handover_ms must be 1000..=60000");
        }
        if let Some(p) = &h.hooks.announce {
            check_abs("cluster.ha.hooks.announce", p)?;
        }
        if let Some(p) = &h.hooks.withdraw {
            check_abs("cluster.ha.hooks.withdraw", p)?;
        }
        check_abs("cluster.ha.tls.cert_file", &h.tls.cert_file)?;
        check_abs("cluster.ha.tls.key_file", &h.tls.key_file)?;
        check_abs("cluster.ha.tls.ca_file", &h.tls.ca_file)?;
        if let Some(r) = &h.tls.revocation {
            r.validate("cluster.ha.tls.revocation")?;
        }
        Ok(())
    }

    /// True if any TLS endpoint is configured (syslog `transport = "tls"`,
    /// `[management.tls]`, or the cluster peer channel of `[cluster.ha]`).
    /// Builds without the `tls` feature refuse such a config.
    pub fn uses_tls(&self) -> bool {
        self.management.tls.is_some()
            || self.audit.syslog.iter().any(|s| s.transport == SyslogTransport::Tls)
            || self.cluster.ha_enabled()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const EXAMPLE: &str = include_str!("../../../config/platd.example.toml");

    #[test]
    fn cross_node_hairpin_needs_cluster_interfaces() {
        let on = base().replace("cross_node_hairpin = false", "cross_node_hairpin = true");
        assert!(invalid_msg(&on).contains("requires translation.cluster_interfaces"));
        let iface =
            |list: &str| on.replace("# cluster_interfaces = [\"eth1\"]", &format!("cluster_interfaces = [{list}]"));
        let c = Config::from_toml(&iface("\"eth1\", \"bond0.20\"")).unwrap();
        assert!(c.translation.cross_node_hairpin);
        assert_eq!(c.translation.cluster_interfaces, ["eth1", "bond0.20"]);
        assert!(invalid_msg(&iface("\"eth1; drop\"")).contains("not a valid interface name"));
        assert!(invalid_msg(&iface("\"\"")).contains("not a valid interface name"));
        let many = (0..17).map(|i| format!("\"e{i}\"")).collect::<Vec<_>>().join(",");
        assert!(invalid_msg(&iface(&many)).contains("at most 16"));
        let off = base().replace("# cluster_interfaces = [\"eth1\"]", "cluster_interfaces = [\"eth1\"]");
        assert!(invalid_msg(&off).contains("only valid with cross_node_hairpin"));
        assert!(!Config::from_toml(&base()).unwrap().translation.cross_node_hairpin);
    }

    #[test]
    fn held_syn_keys_defaults_and_ranges() {
        let c = Config::from_toml(EXAMPLE).unwrap();
        let n = &c.nat64;
        assert!(n.tcp_simultaneous_open && !n.held_syn_unreachable);
        assert_eq!((n.max_held_syns, n.max_held_syns_per_bib, n.held_syn_secs), (16_384, 4, 6));
        assert!(n.holds_syns());
        assert_eq!(n.held_syn_ring(), 0);
        // Absent keys take the same defaults.
        let bare = EXAMPLE
            .replace("tcp_simultaneous_open = true\n", "")
            .replace("max_held_syns = 16384\n", "")
            .replace("max_held_syns_per_bib = 4\n", "")
            .replace("held_syn_secs = 6\n", "")
            .replace("held_syn_unreachable = false\n", "");
        let d = Config::from_toml(&bare).unwrap();
        assert!(d.nat64.tcp_simultaneous_open && !d.nat64.held_syn_unreachable);
        assert_eq!((d.nat64.max_held_syns, d.nat64.max_held_syns_per_bib, d.nat64.held_syn_secs), (16_384, 4, 6));
        for (from, to, msg) in [
            ("held_syn_secs = 6", "held_syn_secs = 5", "held_syn_secs"),
            ("held_syn_secs = 6", "held_syn_secs = 61", "held_syn_secs"),
            ("max_held_syns_per_bib = 4", "max_held_syns_per_bib = 0", "max_held_syns_per_bib"),
            ("max_held_syns_per_bib = 4", "max_held_syns_per_bib = 9", "max_held_syns_per_bib"),
            ("max_held_syns = 16384", "max_held_syns = 1048577", "max_held_syns"),
        ] {
            assert!(invalid_msg(&EXAMPLE.replace(from, to)).contains(msg), "{to}");
        }
        let icmp_only = EXAMPLE
            .replace("tcp_simultaneous_open = true", "tcp_simultaneous_open = false")
            .replace("held_syn_unreachable = false", "held_syn_unreachable = true");
        assert!(invalid_msg(&icmp_only).contains("requires nat64.tcp_simultaneous_open"));
        for ok in ["held_syn_secs = 60", "max_held_syns = 0", "max_held_syns = 1048576"] {
            let key = ok.split(" = ").next().unwrap_or_default();
            let line = EXAMPLE.lines().find(|l| l.starts_with(&format!("{key} = "))).unwrap();
            assert!(Config::from_toml(&EXAMPLE.replace(line, ok)).is_ok(), "{ok}");
        }
        // Holding is off under EIF or with a zero cap; the ring exists only
        // with the ICMP on.
        let eif = Config::from_toml(
            &EXAMPLE.replace("filtering = \"address_dependent\"", "filtering = \"endpoint_independent\""),
        )
        .unwrap();
        assert!(!eif.nat64.holds_syns());
        assert_eq!(eif.nat64.held_syn_memory(), 0);
        let icmp =
            Config::from_toml(&EXAMPLE.replace("held_syn_unreachable = false", "held_syn_unreachable = true")).unwrap();
        assert_eq!(icmp.nat64.held_syn_ring(), 4096);
        assert_eq!(icmp.nat64.held_syn_memory(), 16_384 * (8 * 32 + 16) + 4096 * 24);
        let unknown = EXAMPLE.replace("held_syn_secs = 6", "held_syn_secs = 6\nheld_syn_typo = 1");
        assert!(Config::from_toml(&unknown).is_err());
    }

    #[test]
    fn example_config_validates() {
        let c = Config::from_toml(EXAMPLE).unwrap();
        assert_eq!(c.nat64.filtering, Filtering::AddressDependent);
        assert_eq!(c.audit.on_overflow, OverflowPolicy::RefuseNewBindings);
    }

    #[test]
    fn pool_capacity() {
        let c = Config::from_toml(EXAMPLE).unwrap();
        // 1024..=65535 in 512-port blocks: 126 per address (the tail is unused).
        let cap = c.nat64.capacity(256);
        assert_eq!(
            cap,
            PoolCapacity {
                blocks_per_addr: 126,
                total_blocks: 32_256,
                subscribers_at_one_block: 32_256,
                subscribers_at_max_blocks: 8064,
            }
        );
        assert_eq!(c.nat64.capacity(0).total_blocks, 0);
        let whole = Config::from_toml(&EXAMPLE.replace("port_block_size = 512", "port_block_size = 64512")).unwrap();
        assert_eq!(whole.nat64.capacity(1).subscribers_at_max_blocks, 0);
    }

    #[test]
    fn pool_capacity_alternative_layouts() {
        // Same 2048 ports per subscriber at the maximum; smaller blocks serve
        // more one-block subscribers on the same /24.
        let n = Config::from_toml(EXAMPLE).unwrap().nat64;
        assert_eq!(n.capacity_with(512, 4, 256), n.capacity(256));
        for (size, max, per_addr, one) in [(512, 4, 126, 32_256), (256, 8, 252, 64_512), (128, 16, 504, 129_024)] {
            let c = n.capacity_with(size, max, 256);
            assert_eq!((c.blocks_per_addr, c.subscribers_at_one_block), (per_addr, one), "{size}x{max}");
            assert_eq!(c.subscribers_at_max_blocks, 8064, "{size}x{max}");
        }
        assert_eq!(n.capacity_with(0, 0, 1).blocks_per_addr, 64_512);
    }

    #[test]
    fn rejects_short_udp_timeout() {
        let bad = EXAMPLE.replace("udp_secs = 300", "udp_secs = 30");
        assert!(matches!(Config::from_toml(&bad), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn aggregate_limit_is_validated() {
        let c = Config::from_toml(EXAMPLE).unwrap();
        assert_eq!((c.nat64.aggregate_prefix_len, c.nat64.max_subscribers_per_aggregate), (56, 256));
        // Defaults when omitted.
        let bare =
            EXAMPLE.replace("aggregate_prefix_len = 56\n", "").replace("max_subscribers_per_aggregate = 256\n", "");
        let d = Config::from_toml(&bare).unwrap();
        assert_eq!((d.nat64.aggregate_prefix_len, d.nat64.max_subscribers_per_aggregate), (56, 256));
        for (a, b) in [
            ("aggregate_prefix_len = 56", "aggregate_prefix_len = 31"),
            ("aggregate_prefix_len = 56", "aggregate_prefix_len = 65"),
            ("max_subscribers_per_aggregate = 256", "max_subscribers_per_aggregate = 0"),
            ("max_subscribers_per_aggregate = 256", "max_subscribers_per_aggregate = 16777217"),
        ] {
            assert!(EXAMPLE.contains(a), "{a}");
            assert!(Config::from_toml(&EXAMPLE.replace(a, b)).is_err(), "{b}");
        }
        for (a, b) in [
            ("aggregate_prefix_len = 56", "aggregate_prefix_len = 32"),
            ("aggregate_prefix_len = 56", "aggregate_prefix_len = 64"),
            ("max_subscribers_per_aggregate = 256", "max_subscribers_per_aggregate = 1"),
            ("max_subscribers_per_aggregate = 256", "max_subscribers_per_aggregate = 16777216"),
        ] {
            assert!(Config::from_toml(&EXAMPLE.replace(a, b)).is_ok(), "{b}");
        }
        // Must not be longer than the subscriber prefix.
        let short = EXAMPLE.replace("subscriber_prefix_len = 64", "subscriber_prefix_len = 48");
        assert!(Config::from_toml(&short).is_err());
        assert!(Config::from_toml(&short.replace("aggregate_prefix_len = 56", "aggregate_prefix_len = 48")).is_ok());
    }

    #[test]
    fn fragment_limits_are_validated() {
        let c = Config::from_toml(EXAMPLE).unwrap();
        let f = &c.translation.fragments;
        assert_eq!((f.entries(), f.timeout_ms, f.udp_zero_checksum), (4096, 2000, UdpZeroChecksum::Reassemble));
        assert!(f.memory_per_worker() < 2 << 20);
        assert!(!c.translation.send_inbound_unreachable && c.translation.send_time_exceeded);
        for (a, b) in [
            ("max_entries = 4096", "max_entries = 63"),
            ("max_entries = 4096", "max_entries = 65537"),
            ("timeout_ms = 2000", "timeout_ms = 1999"),
            ("timeout_ms = 2000", "timeout_ms = 60001"),
            ("max_fragments_per_datagram = 64", "max_fragments_per_datagram = 1"),
            ("max_fragments_per_datagram = 64", "max_fragments_per_datagram = 129"),
            ("max_buffered_fragments = 64", "max_buffered_fragments = 1025"),
            ("buffer_slot_bytes = 1536", "buffer_slot_bytes = 1279"),
            ("buffer_slot_bytes = 1536", "buffer_slot_bytes = 9217"),
            ("reassembly_slots = 4", "reassembly_slots = 65"),
            ("max_reassembly_bytes = 65535", "max_reassembly_bytes = 1279"),
            ("udp_zero_checksum = \"reassemble\"", "udp_zero_checksum = \"maybe\""),
            ("udp_zero_checksum = \"reassemble\"", "udp_zero_checksum = \"drop\"\nbogus = 1"),
        ] {
            assert!(EXAMPLE.contains(a), "{a}");
            assert!(Config::from_toml(&EXAMPLE.replace(a, b)).is_err(), "{b}");
        }
        // Boundaries accepted; 0 disables buffering / reassembly.
        for (a, b) in [
            ("max_entries = 4096", "max_entries = 65536"),
            ("max_buffered_fragments = 64", "max_buffered_fragments = 0"),
            ("reassembly_slots = 4", "reassembly_slots = 0"),
            ("udp_zero_checksum = \"reassemble\"", "udp_zero_checksum = \"drop\""),
        ] {
            Config::from_toml(&EXAMPLE.replace(a, b)).unwrap();
        }
        // Timeout below the shortest session timeout (icmp 60 s).
        assert!(Config::from_toml(&EXAMPLE.replace("timeout_ms = 2000", "timeout_ms = 60000")).is_err());
        // Every key at its maximum still fits the per-worker ceiling, which
        // stays as a backstop if a range is ever widened.
        let big = EXAMPLE
            .replace("reassembly_slots = 4", "reassembly_slots = 64")
            .replace("max_buffered_fragments = 64", "max_buffered_fragments = 1024")
            .replace("buffer_slot_bytes = 1536", "buffer_slot_bytes = 9216")
            .replace("max_entries = 4096", "max_entries = 65536");
        let m = Config::from_toml(&big).unwrap().translation.fragments.memory_per_worker();
        assert!(m <= MAX_FRAG_BYTES_PER_WORKER && m > 20 << 20, "{m}");
    }

    #[test]
    fn rejects_remote_management() {
        let bad = EXAMPLE.replace("127.0.0.1:9464", "0.0.0.0:9464");
        assert!(matches!(Config::from_toml(&bad), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_unknown_keys() {
        let bad = format!("{EXAMPLE}\n[bogus]\nx = 1\n");
        assert!(matches!(Config::from_toml(&bad), Err(ConfigError::Parse(_))));
    }

    #[test]
    fn rejects_bad_prefix_len() {
        let bad = EXAMPLE.replace("64:ff9b:1::/96", "64:ff9b:1::/80");
        assert!(matches!(Config::from_toml(&bad), Err(ConfigError::Invalid(_))));
    }

    const SYSLOG_UDP: &str = "transport = \"udp\"";
    const SYSLOG_TAIL: &str = "app_name = \"platd\"\n";
    const MGMT: &str = "listen = \"127.0.0.1:9464\"";

    /// The example without its `[tls]` tables, so tests can append their own.
    fn base() -> String {
        EXAMPLE[..EXAMPLE.find("\n[tls]\n").unwrap() + 1].to_owned()
    }

    fn invalid_msg(text: &str) -> String {
        match Config::from_toml(text) {
            Err(ConfigError::Invalid(m)) => m,
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    fn syslog_tls(extra: &str) -> String {
        EXAMPLE.replace(SYSLOG_UDP, "transport = \"tls\"").replace(
            SYSLOG_TAIL,
            &format!(
                "{SYSLOG_TAIL}[audit.syslog.tls]\nserver_name = \"siem.example.net\"\n\
                 ca_file = \"/etc/plat/tls/ca.pem\"\n{extra}\n"
            ),
        )
    }

    fn mgmt_tls(listen: &str, extra: &str) -> String {
        EXAMPLE.replace(
            MGMT,
            &format!(
                "listen = \"{listen}\"\n[management.tls]\ncert_file = \"/etc/plat/tls/m.pem\"\n\
                 key_file = \"/etc/plat/tls/m.key\"\nclient_ca_file = \"/etc/plat/tls/ca.pem\"\n{extra}"
            ),
        )
    }

    fn base_mgmt_tls(listen: &str, extra: &str) -> String {
        let m = mgmt_tls(listen, extra);
        m[..m.find("\n[tls]\n").unwrap() + 1].to_owned()
    }

    #[test]
    fn tls_defaults() {
        let c = Config::from_toml(EXAMPLE).unwrap();
        assert!(c.tls.require_fips && c.tls.pq_hybrid);
        let r = &c.tls.revocation;
        assert_eq!(r.mode, RevocationMode::HardFail);
        assert!(r.ocsp.enabled && r.crl.enabled && r.ocsp.nonce && !r.ocsp.require_nonce);
        assert_eq!((r.budget_ms, r.ocsp.timeout_ms, r.crl.max_crls), (4000, 2000, 64));
        assert!(!c.uses_tls());
        let c = Config::from_toml(&format!("{}\n[tls]\n", base())).unwrap();
        assert!(c.tls.require_fips);
    }

    #[test]
    fn syslog_tls_block_required_iff_tls() {
        let c = Config::from_toml(&syslog_tls("")).unwrap();
        assert_eq!(c.audit.syslog[0].transport, SyslogTransport::Tls);
        assert!(c.uses_tls());
        let m = invalid_msg(&EXAMPLE.replace(SYSLOG_UDP, "transport = \"tls\""));
        assert!(m.contains("requires [audit.syslog.tls]"), "{m}");
        let m = invalid_msg(&syslog_tls("").replace("transport = \"tls\"", "transport = \"tcp\""));
        assert!(m.contains("only valid with transport"), "{m}");
    }

    #[test]
    fn syslog_tls_fields() {
        let ok = syslog_tls("cert_file = \"/etc/plat/c.pem\"\nkey_file = \"/etc/plat/c.key\"");
        Config::from_toml(&ok).unwrap();
        assert!(invalid_msg(&syslog_tls("cert_file = \"/etc/plat/c.pem\"")).contains("set together"));
        assert!(invalid_msg(&syslog_tls("key_file = \"/etc/plat/c.key\"")).contains("set together"));
        let rel = syslog_tls("").replace("/etc/plat/tls/ca.pem", "ca.pem");
        assert!(invalid_msg(&rel).contains("absolute"));
        for bad in ["", "siem example", "-x.example", "a..b"] {
            let t = syslog_tls("").replace("siem.example.net", bad);
            assert!(invalid_msg(&t).contains("server_name"), "{bad}");
        }
        Config::from_toml(&syslog_tls("").replace("siem.example.net", "2001:db8::10")).unwrap();
        let unknown = syslog_tls("bogus = 1");
        assert!(matches!(Config::from_toml(&unknown), Err(ConfigError::Parse(_))));
        // Per-destination revocation override is validated with the same rules.
        let ov = syslog_tls("[audit.syslog.tls.revocation]\nbudget_ms = 100");
        assert!(invalid_msg(&ov).contains("audit.syslog.tls.revocation.budget_ms"));
        let ov = syslog_tls("[audit.syslog.tls.revocation]\nmode = \"soft_fail\"");
        let c = Config::from_toml(&ov).unwrap();
        assert_eq!(c.audit.syslog[0].tls.as_ref().unwrap().revocation.as_ref().unwrap().mode, RevocationMode::SoftFail);
    }

    #[test]
    fn management_tls_rules() {
        let allow = "allowed_clients = [\"dns:prom-01.ops.example.net\", \"uri:spiffe://ops/prom\"]";
        let c = Config::from_toml(&mgmt_tls("[2001:db8::10]:9464", allow)).unwrap();
        let t = c.management.tls.as_ref().unwrap();
        assert_eq!((t.max_connections, t.handshake_timeout_ms, t.allowed_clients.len()), (4, 5000, 2));
        assert_eq!(t.max_connections_per_ip, 2);
        assert!(c.uses_tls());
        // mTLS on loopback is allowed too (single listener, mTLS only).
        Config::from_toml(&mgmt_tls("127.0.0.1:9464", allow)).unwrap();
        // Non-loopback without TLS is refused.
        let m = invalid_msg(&EXAMPLE.replace("127.0.0.1:9464", "[2001:db8::10]:9464"));
        assert!(m.contains("unless [management.tls]"), "{m}");
        assert!(invalid_msg(&mgmt_tls("0.0.0.0:9464", "allowed_clients = []")).contains("allowed_clients"));
        assert!(
            invalid_msg(&mgmt_tls("0.0.0.0:9464", "allowed_clients = [\"dns:*.example.net\"]")).contains("wildcard")
        );
        assert!(invalid_msg(&mgmt_tls("0.0.0.0:9464", "allowed_clients = [\" a\"]")).contains("spaces"));
        let long = format!("allowed_clients = [\"cn:{}\"]", "a".repeat(253));
        assert!(invalid_msg(&mgmt_tls("0.0.0.0:9464", &long)).contains("bytes"));
        let many = format!("allowed_clients = [{}]", vec!["\"cn:a\""; 257].join(","));
        assert!(invalid_msg(&mgmt_tls("0.0.0.0:9464", &many)).contains("allowed_clients"));
        for (extra, want) in [
            ("max_connections = 0", "max_connections"),
            ("max_connections = 65", "max_connections"),
            ("max_connections_per_ip = 0", "max_connections_per_ip"),
            ("max_connections_per_ip = 65", "max_connections_per_ip"),
            ("handshake_timeout_ms = 499", "handshake_timeout_ms"),
            ("handshake_timeout_ms = 30001", "handshake_timeout_ms"),
            // budget 4000 + 1000
            ("handshake_timeout_ms = 4999", "budget_ms + 1000"),
        ] {
            let m = invalid_msg(&mgmt_tls("0.0.0.0:9464", &format!("{allow}\n{extra}")));
            assert!(m.contains(want), "{extra}: {m}");
        }
        // With revocation off the budget does not constrain the timeout.
        let off = format!(
            "{}\n[tls.revocation]\nmode = \"off\"\n",
            base_mgmt_tls("0.0.0.0:9464", &format!("{allow}\nhandshake_timeout_ms = 500"))
        );
        Config::from_toml(&off).unwrap();
        let unknown = mgmt_tls("0.0.0.0:9464", &format!("{allow}\nlisten_local = \"127.0.0.1:1\""));
        assert!(matches!(Config::from_toml(&unknown), Err(ConfigError::Parse(_))));
        // SEC-004: typed entries only.
        for bad in ["prom", "host:prom", "cn:", "sha256:abc", &format!("sha256:{}", "g".repeat(64))] {
            let m = invalid_msg(&mgmt_tls("0.0.0.0:9464", &format!("allowed_clients = [\"{bad}\"]")));
            assert!(m.contains("allowed_clients"), "{bad}: {m}");
        }
        let fp = format!("allowed_clients = [\"sha256:{}\", \"cn:prom\"]", "aB".repeat(32));
        Config::from_toml(&mgmt_tls("0.0.0.0:9464", &fp)).unwrap();
        let nolisten = mgmt_tls("0.0.0.0:9464", allow).replace("listen = \"0.0.0.0:9464\"\n", "");
        assert!(invalid_msg(&nolisten).contains("requires management.listen"));
    }

    #[test]
    fn revocation_rules() {
        let with = |body: &str| format!("{}\n[tls.revocation]\n{body}\n", base());
        let c = Config::from_toml(&with(
            "mode = \"soft_fail\"\ncache_dir = \"/var/lib/plat/revocation\"\n[tls.revocation.ocsp]\n\
             responder_url = \"http://192.0.2.20/ocsp\"\nmethod = \"get\"\ncert_id_hash = \"sha1\"\n\
             [tls.revocation.crl]\nurls = [\"http://crl.example.net/ca.crl\"]\nfiles = [\"/etc/plat/ca.crl\"]",
        ))
        .unwrap();
        let r = &c.tls.revocation;
        assert_eq!(
            (r.mode, r.ocsp.method, r.ocsp.cert_id_hash),
            (RevocationMode::SoftFail, OcspMethod::Get, OcspCertIdHash::Sha1)
        );
        for (body, want) in [
            ("[tls.revocation.ocsp]\nenabled = false\n[tls.revocation.crl]\nenabled = false", "both false"),
            ("clock_skew_secs = 3601", "clock_skew_secs"),
            ("budget_ms = 499", "budget_ms"),
            ("budget_ms = 1000", "budget_ms must be >= ocsp.timeout_ms"),
            ("cache_dir = \"rel\"", "cache_dir"),
            ("[tls.revocation.ocsp]\ntimeout_ms = 199", "ocsp.timeout_ms"),
            ("[tls.revocation.ocsp]\nmax_age_secs = 59", "max_age_secs"),
            ("[tls.revocation.ocsp]\ncache_entries = 0", "cache_entries"),
            ("[tls.revocation.ocsp]\nresponder_url = \"https://x.example/\"", "responder_url"),
            ("[tls.revocation.ocsp]\nresponder_url = \"http://u@x.example/\"", "responder_url"),
            ("[tls.revocation.ocsp]\nnonce = false\nrequire_nonce = true", "require_nonce"),
            ("[tls.revocation.crl]\ntimeout_ms = 30001", "crl.timeout_ms"),
            ("[tls.revocation.crl]\nmax_bytes = 67108865", "crl.max_bytes"),
            ("[tls.revocation.crl]\ncache_bytes = 1073741825", "cache_bytes"),
            ("[tls.revocation.crl]\nmax_bytes = 2097152\ncache_bytes = 1048576", "cache_bytes"),
            ("[tls.revocation.crl]\nmax_crls = 0", "max_crls"),
            ("[tls.revocation.crl]\nmax_crls = 1\nfiles = [\"/a.crl\", \"/b.crl\"]", "exceed max_crls"),
            ("[tls.revocation.crl]\nurls = [\"ldap://x.example/\"]", "crl.urls"),
            ("[tls.revocation.crl]\nfiles = [\"a.crl\"]", "crl.files"),
        ] {
            let m = invalid_msg(&with(body));
            assert!(m.contains(want), "{body}: {m}");
        }
        // Both sources off is fine once checking is explicitly off.
        Config::from_toml(&with(
            "mode = \"off\"\n[tls.revocation.ocsp]\nenabled = false\n[tls.revocation.crl]\nenabled = false",
        ))
        .unwrap();
        assert!(matches!(Config::from_toml(&with("mode = \"maybe\"")), Err(ConfigError::Parse(_))));
        assert!(matches!(Config::from_toml(&with("[tls.revocation.crl]\nbogus = 1")), Err(ConfigError::Parse(_))));
        assert!(matches!(Config::from_toml(&format!("{}\n[tls]\nbogus = 1\n", base())), Err(ConfigError::Parse(_))));
    }

    /// `[tls.revocation.resolver]`: defaults, ranges, entries, unknown keys,
    /// and refusal under per-destination overrides (process-wide).
    #[test]
    fn resolver_section_is_validated() {
        let with = |body: &str| format!("{}\n[tls.revocation.resolver]\n{body}\n", base());
        let c = Config::from_toml(&with("")).unwrap();
        assert_eq!(c.tls.revocation.resolver, Some(DnsResolverConfig::default()));
        assert!(Config::from_toml(&base()).unwrap().tls.revocation.resolver.is_none());
        let c = Config::from_toml(&with(
            "nameservers = [\"192.0.2.53\", \"192.0.2.54:5353\", \"[2001:db8::53]:53\"]\ntimeout_ms = 200\nuse_hosts_file = false",
        ))
        .unwrap();
        let r = c.tls.revocation.resolver.unwrap();
        assert_eq!(
            r.nameserver_addrs(),
            vec![
                "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
                "192.0.2.54:5353".parse().unwrap(),
                "[2001:db8::53]:53".parse().unwrap()
            ]
        );
        assert!(!r.use_hosts_file);
        Config::from_toml(&with("timeout_ms = 5000")).unwrap();
        for (body, want) in [
            ("timeout_ms = 199", "timeout_ms must be 200..=5000"),
            ("timeout_ms = 5001", "timeout_ms must be 200..=5000"),
            ("nameservers = [\"dns.example.net\"]", "nameservers entry"),
            ("nameservers = [\"192.0.2.53:0\"]", "nameservers entry"),
            ("nameservers = [\"0.0.0.0\"]", "nameservers entry"),
            ("nameservers = [\"192.0.2.1\", \"192.0.2.2\", \"192.0.2.3\", \"192.0.2.4\"]", "at most 3"),
        ] {
            let m = invalid_msg(&with(body));
            assert!(m.contains(want), "{body}: {m}");
        }
        assert!(matches!(Config::from_toml(&with("bogus = 1")), Err(ConfigError::Parse(_))));
        let r = RevocationConfig { resolver: Some(DnsResolverConfig::default()), ..RevocationConfig::default() };
        assert!(r.validate("tls.revocation").is_ok());
        assert!(r.validate("cluster.ha.tls.revocation").is_err());
    }

    /// QA: every new numeric key at both edges (accepted) and one past
    /// (rejected), plus path/URL/unknown-key rules not covered above.
    #[test]
    fn qa_tls_key_boundaries() {
        let with = |body: &str| format!("{}\n[tls.revocation]\n{body}\n", base());
        let ok = |t: &str| {
            if let Err(e) = Config::from_toml(t) {
                panic!("expected ok: {e:?}\n{t}");
            }
        };
        for (accept, reject) in [
            ("clock_skew_secs = 0", "clock_skew_secs = 3601"),
            ("clock_skew_secs = 3600", "clock_skew_secs = 3601"),
            ("budget_ms = 20000", "budget_ms = 20001"),
            ("budget_ms = 500\n[tls.revocation.ocsp]\ntimeout_ms = 500", "budget_ms = 499"),
            ("[tls.revocation.ocsp]\ntimeout_ms = 200", "[tls.revocation.ocsp]\ntimeout_ms = 199"),
            (
                "budget_ms = 10000\n[tls.revocation.ocsp]\ntimeout_ms = 10000",
                "budget_ms = 20000\n[tls.revocation.ocsp]\ntimeout_ms = 10001",
            ),
            ("[tls.revocation.ocsp]\nmax_age_secs = 60", "[tls.revocation.ocsp]\nmax_age_secs = 59"),
            ("[tls.revocation.ocsp]\nmax_age_secs = 604800", "[tls.revocation.ocsp]\nmax_age_secs = 604801"),
            ("[tls.revocation.ocsp]\ncache_entries = 1", "[tls.revocation.ocsp]\ncache_entries = 0"),
            ("[tls.revocation.ocsp]\ncache_entries = 65536", "[tls.revocation.ocsp]\ncache_entries = 65537"),
            ("[tls.revocation.crl]\ntimeout_ms = 500", "[tls.revocation.crl]\ntimeout_ms = 499"),
            ("[tls.revocation.crl]\ntimeout_ms = 30000", "[tls.revocation.crl]\ntimeout_ms = 30001"),
            ("[tls.revocation.crl]\nmax_bytes = 1024", "[tls.revocation.crl]\nmax_bytes = 1023"),
            ("[tls.revocation.crl]\nmax_bytes = 67108864", "[tls.revocation.crl]\nmax_bytes = 67108865"),
            ("[tls.revocation.crl]\ncache_bytes = 1073741824", "[tls.revocation.crl]\ncache_bytes = 1073741825"),
            ("[tls.revocation.crl]\nmax_crls = 1024", "[tls.revocation.crl]\nmax_crls = 1025"),
            (
                "[tls.revocation.crl]\nrefresh_margin_secs = 604800",
                "[tls.revocation.crl]\nrefresh_margin_secs = 604801",
            ),
            // budget >= ocsp.timeout only when OCSP is on.
            ("budget_ms = 500\n[tls.revocation.ocsp]\nenabled = false\ntimeout_ms = 2000", "budget_ms = 500"),
        ] {
            ok(&with(accept));
            assert!(matches!(Config::from_toml(&with(reject)), Err(ConfigError::Invalid(_))), "{reject}");
        }
        // Negative / wrong-typed values are parse errors, never wrap-around.
        for bad in ["budget_ms = -1", "clock_skew_secs = \"300\"", "[tls.revocation.crl]\nmax_bytes = -1"] {
            assert!(Config::from_toml(&with(bad)).is_err(), "{bad}");
        }
        // URLs: length cap, userinfo, fragment, port 0, IPv6 literal.
        let long = format!("[tls.revocation.ocsp]\nresponder_url = \"http://x.example/{}\"", "a".repeat(2048));
        assert!(invalid_msg(&with(&long)).contains("responder_url"));
        for u in [
            "http://u:p@x.example/c.crl",
            "http://x.example/c.crl#f",
            "http://x.example:0/",
            "http://x.example/a b",
            "file:///etc/x.crl",
        ] {
            let m = invalid_msg(&with(&format!("[tls.revocation.crl]\nurls = [\"{u}\"]")));
            assert!(m.contains("crl.urls"), "{u}: {m}");
        }
        ok(&with("[tls.revocation.crl]\nurls = [\"http://[2001:db8::1]:8080/c.crl\"]"));
        // Unknown keys in every new table.
        for t in [
            with("[tls.revocation.ocsp]\nbogus = 1"),
            with("bogus = 1"),
            syslog_tls("[audit.syslog.tls.revocation]\nbogus = 1"),
            syslog_tls("[audit.syslog.tls.revocation.crl]\nbogus = 1"),
            mgmt_tls("0.0.0.0:9464", "allowed_clients = [\"cn:a\"]\nbogus = 1"),
        ] {
            assert!(matches!(Config::from_toml(&t), Err(ConfigError::Parse(_))), "{t}");
        }
        // Management paths must be absolute.
        let allow = "allowed_clients = [\"cn:a\"]";
        for (from, what) in [
            ("/etc/plat/tls/m.pem", "cert_file"),
            ("/etc/plat/tls/m.key", "key_file"),
            ("/etc/plat/tls/ca.pem", "client_ca_file"),
        ] {
            let t = mgmt_tls("0.0.0.0:9464", allow).replace(from, "rel.pem");
            let m = invalid_msg(&t);
            assert!(m.contains(what) && m.contains("absolute"), "{what}: {m}");
        }
        // Allow-list entries: control chars and 255-byte edge.
        assert!(invalid_msg(&mgmt_tls("0.0.0.0:9464", "allowed_clients = [\"cn:a\\u0000b\"]")).contains("control"));
        assert!(invalid_msg(&mgmt_tls("0.0.0.0:9464", "allowed_clients = [\"cn:a\\nb\"]")).contains("control"));
        ok(&mgmt_tls("0.0.0.0:9464", &format!("allowed_clients = [\"cn:{}\"]", "a".repeat(252))));
        ok(&mgmt_tls("0.0.0.0:9464", &format!("allowed_clients = [{}]", vec!["\"cn:a\""; 256].join(","))));
        ok(&mgmt_tls("0.0.0.0:9464", &format!("{allow}\nmax_connections = 1\nhandshake_timeout_ms = 30000")));
        ok(&mgmt_tls("0.0.0.0:9464", &format!("{allow}\nmax_connections = 64\nhandshake_timeout_ms = 5000")));
        ok(&mgmt_tls("0.0.0.0:9464", &format!("{allow}\nmax_connections_per_ip = 1")));
        ok(&mgmt_tls("0.0.0.0:9464", &format!("{allow}\nmax_connections_per_ip = 64")));
        // Syslog TLS paths absolute; override validated under its own prefix.
        let t = syslog_tls("cert_file = \"c.pem\"\nkey_file = \"/etc/plat/c.key\"");
        assert!(invalid_msg(&t).contains("absolute"));
        let ov = syslog_tls("[audit.syslog.tls.revocation.crl]\nfiles = [\"rel.crl\"]");
        assert!(invalid_msg(&ov).contains("audit.syslog"), "override prefix");
        // Global [tls] booleans.
        let c = Config::from_toml(&format!("{}\n[tls]\npq_hybrid = false\nrequire_fips = false\n", base())).unwrap();
        assert!(!c.tls.pq_hybrid && !c.tls.require_fips);
        assert!(Config::from_toml(&format!("{}\n[tls]\npq_hybrid = \"no\"\n", base())).is_err());
    }
}
