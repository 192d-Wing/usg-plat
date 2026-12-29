//! QA validation edges for the daemon configuration (CM-6).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use plat_common::Config;
use plat_common::config::{ConfigError, MAX_POOL_ADDRS, Partition, SteeringMode};

const EXAMPLE: &str = include_str!("../../../config/platd.example.toml");

fn with(edits: &[(&str, &str)]) -> Result<Config, ConfigError> {
    let mut t = EXAMPLE.to_string();
    for (a, b) in edits {
        assert!(t.contains(a), "fixture key {a}");
        t = t.replacen(a, b, 1);
    }
    Config::from_toml(&t)
}

#[track_caller]
fn invalid(edits: &[(&str, &str)]) {
    match with(edits) {
        Err(ConfigError::Invalid(_)) => {}
        other => panic!("expected Invalid for {edits:?}, got {other:?}"),
    }
}

#[track_caller]
fn valid(edits: &[(&str, &str)]) {
    if let Err(e) = with(edits) {
        panic!("expected valid for {edits:?}: {e}");
    }
}

const NC: &str = "node_count = 1";

#[test]
fn owned_pool_must_be_inside_pool() {
    valid(&[(NC, "node_count = 2\nowned_pool = [\"192.0.2.128/25\"]")]);
    valid(&[(NC, "node_count = 1\nowned_pool = [\"192.0.2.0/24\"]")]);
    valid(&[(NC, "node_count = 1\nowned_pool = [\"192.0.2.255/32\"]")]);
    invalid(&[(NC, "node_count = 1\nowned_pool = [\"198.51.100.0/30\"]")]);
    // Wider than the pool, though it contains the pool's network address.
    invalid(&[(NC, "node_count = 1\nowned_pool = [\"192.0.0.0/22\"]")]);
    // One good entry does not excuse a bad one.
    invalid(&[(NC, "node_count = 1\nowned_pool = [\"192.0.2.0/25\", \"192.0.3.0/25\"]")]);
    // Straddles two pool entries without being inside either.
    invalid(&[
        ("pool = [\"192.0.2.0/24\"]", "pool = [\"192.0.2.0/25\", \"192.0.2.128/25\"]"),
        (NC, "node_count = 1\nowned_pool = [\"192.0.2.0/24\"]"),
    ]);
}

#[test]
fn owned_pool_with_host_bits_is_a_parse_error() {
    assert!(matches!(with(&[(NC, "node_count = 1\nowned_pool = [\"192.0.2.1/24\"]")]), Err(ConfigError::Parse(_))));
}

#[test]
fn pool_size_limit_boundary() {
    assert_eq!(MAX_POOL_ADDRS, 1 << 18);
    valid(&[("pool = [\"192.0.2.0/24\"]", "pool = [\"10.0.0.0/14\"]")]);
    invalid(&[("pool = [\"192.0.2.0/24\"]", "pool = [\"10.0.0.0/13\"]")]);
    invalid(&[("pool = [\"192.0.2.0/24\"]", "pool = [\"10.0.0.0/14\", \"10.4.0.0/32\"]")]);
    invalid(&[("pool = [\"192.0.2.0/24\"]", "pool = [\"0.0.0.0/0\"]")]);
    invalid(&[("pool = [\"192.0.2.0/24\"]", "pool = []")]);
}

#[test]
fn port_range_and_block_edges() {
    valid(&[("port_min = 1024", "port_min = 65472"), ("port_block_size = 512", "port_block_size = 64")]);
    invalid(&[("port_min = 1024", "port_min = 65473"), ("port_block_size = 512", "port_block_size = 64")]);
    invalid(&[("port_min = 1024", "port_min = 1023")]);
    invalid(&[("port_max = 65535", "port_max = 1000")]);
    invalid(&[("port_block_size = 512", "port_block_size = 63")]);
    valid(&[("port_block_size = 512", "port_block_size = 64512")]);
    invalid(&[("port_block_size = 512", "port_block_size = 64513")]);
    invalid(&[("max_blocks_per_subscriber = 4", "max_blocks_per_subscriber = 0")]);
}

#[test]
fn node_and_cluster_edges() {
    invalid(&[(NC, "node_count = 0")]);
    invalid(&[("id = 0", "id = 1")]);
    valid(&[(NC, "node_count = 2"), ("id = 0", "id = 1")]);
    invalid(&[("name = \"plat-01\"", "name = \"\"")]);
    invalid(&[("name = \"plat-01\"", "name = \"plat 01\"")]);
    invalid(&[("name = \"plat-01\"", "name = \"plat\\\"01\"")]);
    valid(&[("name = \"plat-01\"", &format!("name = \"{}\"", "a".repeat(64)))]);
    invalid(&[("name = \"plat-01\"", &format!("name = \"{}\"", "a".repeat(65)))]);
}

#[test]
fn translation_edges() {
    // RFC 6052 §2.2 u-octet (bits 64-71) must be zero.
    invalid(&[("64:ff9b:1::/96", "64:ff9b:1:0:100::/96")]);
    valid(&[("64:ff9b:1::/96", "2001:db8:64::/48")]);
    // RFC 6052 §3.1 / RFC-201: the WKP only with a global pool.
    invalid(&[("64:ff9b:1::/96", "64:ff9b::/96")]);
    valid(&[("64:ff9b:1::/96", "64:ff9b::/96"), ("192.0.2.0/24", "198.20.0.0/24")]);
    for pool in ["10.1.0.0/24", "100.64.0.0/24", "172.16.0.0/24", "192.168.1.0/24", "198.18.0.0/24", "192.0.0.8/31"] {
        invalid(&[("64:ff9b:1::/96", "64:ff9b::/96"), ("192.0.2.0/24", pool)]);
    }
    // A supernet that covers non-global space is refused too.
    invalid(&[("64:ff9b:1::/96", "64:ff9b::/96"), ("192.0.2.0/24", "8.0.0.0/6")]);
    // The globally reachable 192.0.0.9/.10 anycast addresses are allowed.
    valid(&[("64:ff9b:1::/96", "64:ff9b::/96"), ("192.0.2.0/24", "192.0.0.9/32")]);
    // A network-specific prefix may use a non-global pool.
    valid(&[("192.0.2.0/24", "100.64.0.0/24")]);
    invalid(&[("client_prefixes = [\"2001:db8:100::/40\"]", "client_prefixes = []")]);
    invalid(&[("ipv6_mtu = 1500", "ipv6_mtu = 1279")]);
    valid(&[("ipv6_mtu = 1500", "ipv6_mtu = 1280")]);
    invalid(&[("ipv4_mtu = 1500", "ipv4_mtu = 575")]);
    valid(&[("ipv4_mtu = 1500", "ipv4_mtu = 576")]);
    // RFC 7915 §4 lowest-ipv6-mtu: 1280..=ipv6_mtu.
    invalid(&[("lowest_ipv6_mtu = 1280", "lowest_ipv6_mtu = 1279")]);
    valid(&[("lowest_ipv6_mtu = 1280", "lowest_ipv6_mtu = 1500")]);
    invalid(&[("lowest_ipv6_mtu = 1280", "lowest_ipv6_mtu = 1501")]);
    valid(&[("icmp_errors_per_sec = 100", "icmp_errors_per_sec = 0")]);
    invalid(&[("icmp_errors_per_sec = 100", "icmp_errors_per_sec = 100001")]);
    // SC-7: client prefixes are bounded aggregates outside the NAT64 prefix.
    valid(&[("client_prefixes = [\"2001:db8:100::/40\"]", "client_prefixes = [\"2001::/16\"]")]);
    invalid(&[("client_prefixes = [\"2001:db8:100::/40\"]", "client_prefixes = [\"2000::/15\"]")]);
    invalid(&[("client_prefixes = [\"2001:db8:100::/40\"]", "client_prefixes = [\"64:ff9b:1::/48\"]")]);
    invalid(&[("client_prefixes = [\"2001:db8:100::/40\"]", "client_prefixes = [\"64:ff9b:1::1:0/112\"]")]);
}

#[test]
fn pool_must_avoid_never_translatable_space() {
    for p in ["127.0.0.0/30", "0.0.0.0/30", "169.254.1.0/24", "224.0.0.0/24", "255.255.255.252/30", "64.0.0.0/2"] {
        invalid(&[("pool = [\"192.0.2.0/24\"]", &format!("pool = [\"{p}\"]"))]);
    }
    valid(&[("pool = [\"192.0.2.0/24\"]", "pool = [\"100.64.0.0/24\"]")]);
}

#[test]
fn subscriber_table_limit() {
    invalid(&[("max_subscribers = 1000000", "max_subscribers = 0")]);
    valid(&[("max_subscribers = 1000000", "max_subscribers = 16777216")]);
    invalid(&[("max_subscribers = 1000000", "max_subscribers = 16777217")]);
}

#[test]
fn limits_and_timers_edges() {
    invalid(&[("subscriber_prefix_len = 64", "subscriber_prefix_len = 31")]);
    valid(&[("subscriber_prefix_len = 64", "subscriber_prefix_len = 128")]);
    invalid(&[("subscriber_prefix_len = 64", "subscriber_prefix_len = 129")]);
    invalid(&[("max_sessions = 4000000", "max_sessions = 0")]);
    invalid(&[("max_sessions_per_subscriber = 4000", "max_sessions_per_subscriber = 0")]);
    invalid(&[("table_shards = 1024", "table_shards = 0")]);
    valid(&[("table_shards = 1024", "table_shards = 65536")]);
    invalid(&[("table_shards = 1024", "table_shards = 65537")]);
    valid(&[("udp_secs = 300", "udp_secs = 120")]);
    invalid(&[("udp_secs = 300", "udp_secs = 119")]);
    invalid(&[("tcp_established_secs = 7440", "tcp_established_secs = 7439")]);
    invalid(&[("tcp_transitory_secs = 240", "tcp_transitory_secs = 239")]);
    invalid(&[("icmp_secs = 60", "icmp_secs = 0")]);
    invalid(&[("icmp_secs = 60", "icmp_secs = 59")]);
    valid(&[("udp_secs = 300", "udp_secs = 86400")]);
    invalid(&[("udp_secs = 300", "udp_secs = 86401")]);
    invalid(&[("tcp_established_secs = 7440", "tcp_established_secs = 86401")]);
    invalid(&[("tcp_transitory_secs = 240", "tcp_transitory_secs = 86401")]);
    invalid(&[("icmp_secs = 60", "icmp_secs = 86401")]);
    invalid(&[("sweep_interval_ms = 1000", "sweep_interval_ms = 0")]);
    valid(&[("sweep_interval_ms = 1000", "sweep_interval_ms = 60000")]);
    invalid(&[("sweep_interval_ms = 1000", "sweep_interval_ms = 60001")]);
}

#[test]
fn audit_edges() {
    invalid(&[("queue_capacity = 1048576", "queue_capacity = 1023")]);
    valid(&[("queue_capacity = 1048576", "queue_capacity = 1024")]);
    valid(&[("queue_capacity = 1048576", "queue_capacity = 67108864")]);
    invalid(&[("queue_capacity = 1048576", "queue_capacity = 67108865")]);
    invalid(&[("batch_max = 4096", "batch_max = 0")]);
    invalid(&[("flush_interval_ms = 100", "flush_interval_ms = 0")]);
    invalid(&[("max_bytes = 1073741824", "max_bytes = 1048575")]);
    valid(&[("max_bytes = 1073741824", "max_bytes = 1048576")]);
    valid(&[("max_files = 0", "max_files = 1")]);
    valid(&[("max_files = 0", "max_files = 100000")]);
    invalid(&[("max_files = 0", "max_files = 100001")]);
    assert!(with(&[("max_files = 0", "max_files = -1")]).is_err(), "negative max_files");
    // Default when omitted: keep every file.
    let c = with(&[("max_files = 0\n", "")]).unwrap();
    assert_eq!(c.audit.file.unwrap().max_files, 0);
    // AU-5(1) free-space threshold (POAM-020): at least 1 MiB, 0 refused.
    invalid(&[("min_free_bytes = 2147483648", "min_free_bytes = 0")]);
    invalid(&[("min_free_bytes = 2147483648", "min_free_bytes = 1")]);
    invalid(&[("min_free_bytes = 2147483648", "min_free_bytes = 1048575")]);
    valid(&[("min_free_bytes = 2147483648", "min_free_bytes = 1048576")]);
    valid(&[("min_free_bytes = 2147483648", &format!("min_free_bytes = {}", i64::MAX))]);
    assert!(with(&[("min_free_bytes = 2147483648", "min_free_bytes = -1")]).is_err(), "negative");
    // An explicit value is kept as written.
    let c = with(&[("min_free_bytes = 2147483648", "min_free_bytes = 5242880")]).unwrap();
    assert_eq!(c.audit.file.unwrap().min_free_bytes, 5 << 20, "explicit value kept");
    // Omitted: max(2 × max_bytes, 1 GiB).
    let c = with(&[("min_free_bytes = 2147483648\n", "")]).unwrap();
    assert_eq!(c.audit.file.unwrap().min_free_bytes, 2 << 30, "default with max_bytes = 1 GiB");
    let c = with(&[("min_free_bytes = 2147483648\n", ""), ("max_bytes = 1073741824", "max_bytes = 1048576")]).unwrap();
    assert_eq!(c.audit.file.unwrap().min_free_bytes, 1 << 30, "1 GiB floor for small max_bytes");
    let c =
        with(&[("min_free_bytes = 2147483648\n", ""), ("max_bytes = 1073741824", "max_bytes = 536870913")]).unwrap();
    assert_eq!(c.audit.file.unwrap().min_free_bytes, 1073741826, "just above the floor");
    let c =
        with(&[("min_free_bytes = 2147483648\n", ""), ("max_bytes = 1073741824", "max_bytes = 4294967296")]).unwrap();
    assert_eq!(c.audit.file.unwrap().min_free_bytes, 8 << 30, "2 × max_bytes");
    let c = with(&[
        ("min_free_bytes = 2147483648\n", ""),
        ("max_bytes = 1073741824", &format!("max_bytes = {}", i64::MAX)),
    ])
    .unwrap();
    assert_eq!(c.audit.file.unwrap().min_free_bytes, u64::MAX - 1, "no overflow");
    assert_eq!(plat_common::config::default_min_free_bytes(u64::MAX), u64::MAX, "saturates");
    valid(&[("app_name = \"platd\"", &format!("app_name = \"{}\"", "a".repeat(48)))]);
    for bad in ["", "plat d", "\\u00e9t", &"a".repeat(49)] {
        invalid(&[("app_name = \"platd\"", &format!("app_name = \"{bad}\""))]);
    }
    // AU-12: at least one destination.
    let no_dest = EXAMPLE
        .split("[audit.file]")
        .next()
        .map(|head| format!("{head}\n[management]\nlisten = \"127.0.0.1:9464\"\n"))
        .unwrap();
    assert!(matches!(Config::from_toml(&no_dest), Err(ConfigError::Invalid(_))), "no audit destination");
    // SEC-104 / NIST-008e: AU-5 fail-closed needs the local file, so a
    // syslog-only config must use drop_and_alert.
    let file_section = EXAMPLE
        .split("[audit.file]")
        .nth(1)
        .and_then(|rest| rest.split("[[audit.syslog]]").next())
        .map(|body| format!("[audit.file]{body}"))
        .unwrap();
    let syslog_only = EXAMPLE.replacen(&file_section, "", 1);
    assert!(!syslog_only.contains("[audit.file]") && syslog_only.contains("[[audit.syslog]]"));
    assert!(
        matches!(Config::from_toml(&syslog_only), Err(ConfigError::Invalid(_))),
        "refuse_new_bindings without [audit.file]"
    );
    let c = Config::from_toml(
        &syslog_only.replace("on_overflow = \"refuse_new_bindings\"", "on_overflow = \"drop_and_alert\""),
    )
    .unwrap();
    assert!(c.audit.file.is_none());
    // Default policy (key omitted) is refuse_new_bindings, so it needs the file too.
    let omitted = syslog_only.replace("on_overflow = \"refuse_new_bindings\"\n", "");
    assert!(matches!(Config::from_toml(&omitted), Err(ConfigError::Invalid(_))), "default policy without file");
}

#[test]
fn non_global_destination_switch() {
    let c = with(&[]).unwrap();
    assert!(!c.translation.allow_non_global_destinations, "example denies non-global space");
    let c = with(&[("allow_non_global_destinations = false\n", "")]).unwrap();
    assert!(!c.translation.allow_non_global_destinations, "default when omitted is false");
    valid(&[("allow_non_global_destinations = false", "allow_non_global_destinations = true")]);
    assert!(with(&[("allow_non_global_destinations = false", "allow_non_global_destinations = 1")]).is_err());
}

#[test]
fn management_listen_edges() {
    valid(&[("127.0.0.1:9464", "[::1]:9464")]);
    invalid(&[("127.0.0.1:9464", "[::]:9464")]);
    invalid(&[("127.0.0.1:9464", "192.0.2.1:9464")]);
}

// ---- Cluster HA (WU2) ----

/// A valid two-node HA cluster section (node 0) with a witness.
fn ha_section(members: usize, ha_extra: &str, cluster_extra: &str) -> String {
    let mut s = format!("node_count = {members}\npartition = \"slices\"\n{cluster_extra}\n");
    for i in 0..members {
        let name = if i == 0 { "plat-01".to_string() } else { format!("plat-{:02}", i + 1) };
        s.push_str(&format!(
            "[[cluster.members]]\nid = {i}\nname = \"{name}\"\npeer_addr = \"198.51.100.{}:7946\"\n\
             identity = \"dns:{name}.cluster.example\"\n",
            11 + i
        ));
    }
    s.push_str(&format!(
        "[cluster.ha]\nenabled = true\nlisten = \"198.51.100.11:7946\"\n{ha_extra}\n\
         [cluster.ha.tls]\ncert_file = \"/etc/plat/tls/peer.pem\"\nkey_file = \"/etc/plat/tls/peer.key\"\n\
         ca_file = \"/etc/plat/tls/cluster-ca.pem\"\n"
    ));
    s
}

const WITNESS: &str = "witness = { addr = \"198.51.100.20:7946\", identity = \"dns:witness.cluster.example\" }";

fn ha(members: usize, ha_extra: &str) -> Result<Config, ConfigError> {
    with(&[(NC, &ha_section(members, ha_extra, ""))])
}

#[track_caller]
fn ha_invalid(members: usize, ha_extra: &str, want: &str) {
    match ha(members, ha_extra) {
        Err(ConfigError::Invalid(m)) => assert!(m.contains(want), "{ha_extra}: {m}"),
        other => panic!("expected Invalid for {ha_extra:?}, got {other:?}"),
    }
}

#[track_caller]
fn ha_valid(members: usize, ha_extra: &str) -> Config {
    ha(members, ha_extra).unwrap_or_else(|e| panic!("expected valid for {ha_extra:?}: {e}"))
}

#[test]
fn ha_off_by_default() {
    let c = with(&[]).unwrap();
    assert!(!c.cluster.ha_enabled() && !c.cluster.auto_failover());
    assert_eq!(c.cluster.partition, Partition::Contiguous);
    assert_eq!(c.cluster.slice_prefix_len, 28);
    assert_eq!(c.cluster.steering_mode(), SteeringMode::Count);
    assert_eq!(c.nat64.block_cooldown_secs, 120);
    // Present but not enabled: HA stays off, legacy partition still allowed.
    let off = ha_section(2, "", "").replace("enabled = true\n", "").replace("partition = \"slices\"\n", "");
    let c = with(&[(NC, &off)]).unwrap();
    assert!(!c.cluster.ha_enabled() && c.cluster.ha_active().is_none());
}

#[test]
fn ha_defaults_and_auto_failover() {
    let c = ha_valid(2, WITNESS);
    let h = c.cluster.ha_active().unwrap();
    assert_eq!((h.lease_ms, h.heartbeat_ms, h.drift_margin_pct), (3000, 500, 10));
    assert_eq!((h.tcp_adopt_secs, h.takeover_quarantine_secs, h.reserve_ahead_blocks), (300, 600, 8));
    assert_eq!((h.failback_delay_secs, h.max_concurrent_handovers, h.repl_ring_entries), (60, 4, 65_536));
    assert_eq!((h.peer_queue_bytes, h.max_frame_bytes, h.hook_timeout_ms), (64 << 20, 1 << 20, 5000));
    assert_eq!(h.shutdown_handover_ms, 10_000);
    assert_eq!(h.state_dir.to_str(), Some("/var/lib/plat/cluster"));
    assert!(c.cluster.auto_failover());
    assert_eq!(c.cluster.steering_mode(), SteeringMode::Drop, "drop is the HA default");
    // Two members, no witness: auto failover is off and cannot be forced on.
    let c = ha_valid(2, "");
    assert!(!c.cluster.auto_failover());
    ha_invalid(2, "auto_failover = true", "witness");
    ha_valid(2, "auto_failover = false");
    // Three members form a quorum without a witness.
    assert!(ha_valid(3, "").cluster.auto_failover());
    ha_valid(3, "auto_failover = true");
    assert!(!ha_valid(3, "auto_failover = false").cluster.auto_failover());
    // Steering can be relaxed to count explicitly (forward: see below).
    let s = format!("{}[cluster.steering]\nmode = \"count\"\n", ha_section(2, "", ""));
    assert_eq!(with(&[(NC, &s)]).unwrap().cluster.steering_mode(), SteeringMode::Count);
    let s = format!("{}[cluster.steering]\nmode = \"bogus\"\n", ha_section(2, "", ""));
    assert!(matches!(with(&[(NC, &s)]), Err(ConfigError::Parse(_))));
}

#[test]
fn ha_numeric_edges() {
    for (accept, reject, want) in [
        ("lease_ms = 1000\nheartbeat_ms = 250", "lease_ms = 999\nheartbeat_ms = 50", "lease_ms"),
        ("lease_ms = 30000", "lease_ms = 30001", "lease_ms"),
        ("heartbeat_ms = 750", "heartbeat_ms = 751", "heartbeat_ms"),
        ("heartbeat_ms = 50", "heartbeat_ms = 49", "heartbeat_ms"),
        ("drift_margin_pct = 1", "drift_margin_pct = 0", "drift_margin_pct"),
        ("drift_margin_pct = 50", "drift_margin_pct = 51", "drift_margin_pct"),
        (
            "tcp_adopt_secs = 0\nsession_hints = \"off\"",
            "tcp_adopt_secs = 3601\nsession_hints = \"off\"",
            "tcp_adopt_secs",
        ),
        // With hints on (default): at least tcp_transitory_secs (240).
        ("tcp_adopt_secs = 240", "tcp_adopt_secs = 239", "tcp_adopt_secs"),
        ("tcp_adopt_secs = 240", "tcp_adopt_secs = 0", "tcp_transitory_secs"),
        ("tcp_adopt_secs = 3600", "tcp_adopt_secs = 3601", "tcp_adopt_secs"),
        ("udp_hint_after_secs = 1", "udp_hint_after_secs = 0", "udp_hint_after_secs"),
        ("udp_hint_after_secs = 60", "udp_hint_after_secs = 61", "udp_hint_after_secs"),
        ("udp_hints_per_sec = 1", "udp_hints_per_sec = 0", "udp_hints_per_sec"),
        ("udp_hints_per_sec = 100000", "udp_hints_per_sec = 100001", "udp_hints_per_sec"),
        (
            "session_hints = \"tcp_udp\"\ntcp_adopt_secs = 240",
            "session_hints = \"tcp_udp\"\ntcp_adopt_secs = 239",
            "tcp_adopt_secs",
        ),
        // Longest of udp 300 / tcp_trans 240 / icmp 60 in the example.
        ("takeover_quarantine_secs = 300", "takeover_quarantine_secs = 299", "takeover_quarantine_secs"),
        ("takeover_quarantine_secs = 86400", "takeover_quarantine_secs = 86401", "takeover_quarantine_secs"),
        ("reserve_ahead_blocks = 1", "reserve_ahead_blocks = 0", "reserve_ahead_blocks"),
        ("reserve_ahead_blocks = 64", "reserve_ahead_blocks = 65", "reserve_ahead_blocks"),
        ("failback_delay_secs = 0", "failback_delay_secs = 86401", "failback_delay_secs"),
        ("max_concurrent_handovers = 1", "max_concurrent_handovers = 0", "max_concurrent_handovers"),
        ("max_concurrent_handovers = 64", "max_concurrent_handovers = 65", "max_concurrent_handovers"),
        ("repl_ring_entries = 1024", "repl_ring_entries = 512", "repl_ring_entries"),
        ("repl_ring_entries = 1048576", "repl_ring_entries = 2097152", "repl_ring_entries"),
        ("repl_ring_entries = 4096", "repl_ring_entries = 5000", "repl_ring_entries"),
        ("peer_queue_bytes = 1073741824", "peer_queue_bytes = 1073741825", "peer_queue_bytes"),
        (
            "peer_queue_bytes = 1048576\nmax_frame_bytes = 262144",
            "peer_queue_bytes = 1048575\nmax_frame_bytes = 65536",
            "peer_queue_bytes",
        ),
        ("max_frame_bytes = 65536", "max_frame_bytes = 65535", "max_frame_bytes"),
        (
            "peer_queue_bytes = 67108864\nmax_frame_bytes = 16777216",
            "peer_queue_bytes = 67108864\nmax_frame_bytes = 16777217",
            "max_frame_bytes",
        ),
        (
            "peer_queue_bytes = 4194304\nmax_frame_bytes = 1048576",
            "peer_queue_bytes = 4194303\nmax_frame_bytes = 1048576",
            "peer_queue_bytes / 4",
        ),
        ("hook_timeout_ms = 100", "hook_timeout_ms = 99", "hook_timeout_ms"),
        ("hook_timeout_ms = 60000", "hook_timeout_ms = 60001", "hook_timeout_ms"),
        ("shutdown_handover_ms = 1000", "shutdown_handover_ms = 999", "shutdown_handover_ms"),
        ("shutdown_handover_ms = 60000", "shutdown_handover_ms = 60001", "shutdown_handover_ms"),
    ] {
        ha_valid(2, accept);
        ha_invalid(2, reject, want);
    }
    // Quarantine follows the configured timeouts.
    let s = ha_section(2, "takeover_quarantine_secs = 600", "");
    invalid(&[(NC, &s), ("udp_secs = 300", "udp_secs = 601")]);
    valid(&[(NC, &s), ("udp_secs = 300", "udp_secs = 600")]);
    // Negative or wrong-typed values are parse errors.
    for bad in ["lease_ms = -1", "repl_ring_entries = \"big\"", "auto_failover = 1"] {
        assert!(matches!(ha(2, bad), Err(ConfigError::Parse(_))), "{bad}");
    }
}

#[test]
fn ha_structure_rules() {
    // HA needs slices, two or more members, and no owned_pool.
    let s = ha_section(2, "", "").replace("partition = \"slices\"", "partition = \"contiguous\"");
    invalid(&[(NC, &s)]);
    let s = ha_section(2, "", "owned_pool = [\"192.0.2.0/25\"]");
    invalid(&[(NC, &s)]);
    assert!(matches!(ha(1, ""), Err(ConfigError::Invalid(m)) if m.contains("two")));
    // Listener: no wildcard unless allowed, no port 0.
    let wild = ha_section(2, "", "").replace("listen = \"198.51.100.11:7946\"", "listen = \"0.0.0.0:7946\"");
    invalid(&[(NC, &wild)]);
    let wild6 = ha_section(2, "", "").replace("listen = \"198.51.100.11:7946\"", "listen = \"[::]:7946\"");
    invalid(&[(NC, &wild6)]);
    let allowed = wild.replace("enabled = true\n", "enabled = true\nallow_wildcard = true\n");
    valid(&[(NC, &allowed)]);
    let p0 = ha_section(2, "", "").replace("listen = \"198.51.100.11:7946\"", "listen = \"198.51.100.11:0\"");
    invalid(&[(NC, &p0)]);
    // Witness identity/address must be typed and distinct from members.
    ha_invalid(2, "witness = { addr = \"198.51.100.20:7946\", identity = \"witness\" }", "witness.identity");
    ha_invalid(
        2,
        "witness = { addr = \"198.51.100.20:7946\", identity = \"dns:plat-02.cluster.example\" }",
        "witness.identity",
    );
    ha_invalid(2, "witness = { addr = \"198.51.100.12:7946\", identity = \"dns:w.example\" }", "witness.addr");
    ha_invalid(2, "witness = { addr = \"0.0.0.0:7946\", identity = \"dns:w.example\" }", "witness.addr");
    // Paths absolute; revocation override validated under its own prefix.
    for (from, what) in [
        ("/etc/plat/tls/peer.pem", "cert_file"),
        ("/etc/plat/tls/peer.key", "key_file"),
        ("/etc/plat/tls/cluster-ca.pem", "ca_file"),
    ] {
        let s = ha_section(2, "", "").replace(from, "rel.pem");
        assert!(matches!(with(&[(NC, &s)]), Err(ConfigError::Invalid(m)) if m.contains(what)), "{what}");
    }
    ha_invalid(2, "state_dir = \"cluster\"", "state_dir");
    ha_invalid(2, "[cluster.ha.hooks]\nannounce = \"frr.sh\"", "hooks.announce");
    ha_invalid(2, "[cluster.ha.hooks]\nwithdraw = \"frr.sh\"", "hooks.withdraw");
    ha_valid(2, "[cluster.ha.hooks]\nannounce = \"/usr/libexec/plat/a.sh\"\nwithdraw = \"/usr/libexec/plat/w.sh\"");
    let rev = format!("{}[cluster.ha.tls.revocation]\nbudget_ms = 100\n", ha_section(2, "", ""));
    assert!(matches!(with(&[(NC, &rev)]), Err(ConfigError::Invalid(m)) if m.contains("cluster.ha.tls.revocation")));
    // Unknown keys in every new table.
    for t in [
        ha_section(2, "bogus = 1", ""),
        format!("{}[cluster.ha.tls.revocation]\nbogus = 1\n", ha_section(2, "", "")),
        format!("{}[cluster.steering]\nbogus = 1\n", ha_section(2, "", "")),
        ha_section(2, "[cluster.ha.hooks]\nbogus = \"/x\"", ""),
        ha_section(2, "witness = { addr = \"198.51.100.20:7946\", identity = \"dns:w.example\", x = 1 }", ""),
        ha_section(2, "", "").replacen("id = 1\n", "id = 1\nbogus = 1\n", 1),
    ] {
        assert!(matches!(with(&[(NC, &t)]), Err(ConfigError::Parse(_))), "{t}");
    }
}

#[test]
fn slice_partition_edges() {
    let slices = |extra: &str| format!("node_count = 1\npartition = \"slices\"\n{extra}");
    let c = with(&[(NC, &slices(""))]).unwrap();
    assert_eq!(c.cluster.slice_count(&c.nat64.pool), 16, "/24 at /28");
    valid(&[(NC, &slices("slice_prefix_len = 24"))]);
    valid(&[(NC, &slices("slice_prefix_len = 32"))]);
    invalid(&[(NC, &slices("slice_prefix_len = 33"))]);
    invalid(&[(NC, &slices("slice_prefix_len = 15"))]);
    // A pool entry narrower than a slice is rejected.
    invalid(&[(NC, &slices("slice_prefix_len = 23"))]);
    // 4096-slice cap: a /16 at /28 is 4096 slices, a /15 is 8192.
    valid(&[("pool = [\"192.0.2.0/24\"]", "pool = [\"10.0.0.0/16\"]"), (NC, &slices(""))]);
    invalid(&[("pool = [\"192.0.2.0/24\"]", "pool = [\"10.0.0.0/15\"]"), (NC, &slices(""))]);
    valid(&[("pool = [\"192.0.2.0/24\"]", "pool = [\"10.0.0.0/15\"]"), (NC, &slices("slice_prefix_len = 27"))]);
    // Contiguous mode ignores the slice length.
    valid(&[(NC, "node_count = 1\nslice_prefix_len = 99")]);
    invalid(&[(NC, &slices("owned_pool = [\"192.0.2.0/25\"]"))]);
    assert!(matches!(with(&[(NC, &slices("partition = \"mesh\""))]), Err(ConfigError::Parse(_))));
}

#[test]
fn member_list_rules() {
    let base = ha_section(3, "", "");
    let edit = |a: &str, b: &str| base.replacen(a, b, 1);
    valid(&[(NC, &base)]);
    // node_count must match; ids unique and in range.
    invalid(&[(NC, &edit("node_count = 3", "node_count = 4"))]);
    invalid(&[(NC, &edit("id = 2", "id = 1"))]);
    invalid(&[(NC, &edit("id = 2", "id = 3"))]);
    // Names, identities and peer addresses unique and well formed.
    invalid(&[(NC, &edit("name = \"plat-03\"", "name = \"plat-02\""))]);
    invalid(&[(NC, &edit("name = \"plat-03\"", "name = \"plat 03\""))]);
    invalid(&[(NC, &edit("dns:plat-03.cluster.example", "dns:plat-02.cluster.example"))]);
    invalid(&[(NC, &edit("dns:plat-03.cluster.example", "plat-03"))]);
    invalid(&[(NC, &edit("dns:plat-03.cluster.example", "dns:*.cluster.example"))]);
    invalid(&[(NC, &edit("198.51.100.13:7946", "198.51.100.12:7946"))]);
    invalid(&[(NC, &edit("198.51.100.13:7946", "198.51.100.13:0"))]);
    invalid(&[(NC, &edit("198.51.100.13:7946", "0.0.0.0:7946"))]);
    invalid(&[(NC, &edit("198.51.100.13:7946", "224.0.0.1:7946"))]);
    // This node's entry must carry node.name.
    invalid(&[(NC, &edit("name = \"plat-01\"", "name = \"plat-00\""))]);
    // Weight 1..=100.
    let w = |v: &str| edit("id = 1\n", &format!("id = 1\nweight = {v}\n"));
    valid(&[(NC, &w("1"))]);
    valid(&[(NC, &w("100"))]);
    invalid(&[(NC, &w("0"))]);
    invalid(&[(NC, &w("101"))]);
    // The former steer_addr placeholder no longer exists.
    let s = edit("id = 1\n", "id = 1\nsteer_addr = \"2001:db8::11\"\n");
    assert!(matches!(with(&[(NC, &s)]), Err(ConfigError::Parse(_))));
    // A member list without HA still has to be consistent.
    let legacy = base.split("[cluster.ha]").next().unwrap().replace("partition = \"slices\"\n", "");
    valid(&[(NC, &legacy)]);
    invalid(&[(NC, &legacy.replacen("node_count = 3", "node_count = 2", 1))]);
}

// ---- Steering prefix and forward mode (POAM-017 (b)) ----

const IFACES: (&str, &str) = ("# cluster_interfaces = [\"eth1\"]", "cluster_interfaces = [\"eth1\"]");

/// `ha_section(members)` where member i has `prefixes[i]` (empty: none) and
/// `steering.mode` is `mode` (empty: unset).
fn steer_section(prefixes: &[&str], mode: &str) -> String {
    let mut s = ha_section(prefixes.len(), "", "");
    for (i, p) in prefixes.iter().enumerate().filter(|(_, p)| !p.is_empty()) {
        s = s.replacen(&format!("id = {i}\n"), &format!("id = {i}\nsteer_prefix = \"{p}\"\n"), 1);
    }
    if !mode.is_empty() {
        s.push_str(&format!("[cluster.steering]\nmode = \"{mode}\"\n"));
    }
    s
}

const P0: &str = "2001:db8:5e:1::/96";
const P1: &str = "2001:db8:5e:2::/96";

#[track_caller]
fn invalid_because(edits: &[(&str, &str)], want: &str) {
    match with(edits) {
        Err(ConfigError::Invalid(m)) => assert!(m.contains(want), "want {want:?}: {m}"),
        other => panic!("expected Invalid ({want}), got {other:?}"),
    }
}

#[test]
fn forward_mode_requirements() {
    let full = steer_section(&[P0, P1], "forward");
    let c = with(&[(NC, &full), IFACES]).unwrap();
    assert_eq!(c.cluster.steering_mode(), SteeringMode::Forward);
    assert_eq!(c.cluster.steer_prefix_of(0), Some(P0.parse().unwrap()));
    assert_eq!(c.cluster.steer_prefix_of(1), Some(P1.parse().unwrap()));
    assert_eq!(c.cluster.steer_prefix_of(2), None);
    assert_eq!(c.cluster.steer_prefixes().map(|(id, _)| id).collect::<Vec<_>>(), [0, 1]);
    // cluster_interfaces missing.
    invalid_because(&[(NC, &full)], "requires translation.cluster_interfaces");
    // A prefix missing on one member, or on all.
    invalid_because(&[(NC, &steer_section(&[P0, ""], "forward")), IFACES], "id 1 has none");
    invalid_because(&[(NC, &steer_section(&["", P1], "forward")), IFACES], "id 0 has none");
    let hairpin = ("cross_node_hairpin = false", "cross_node_hairpin = true");
    invalid_because(&[(NC, &steer_section(&["", ""], "forward")), IFACES, hairpin], "steer_prefix on every member");
    // HA absent, or present and not enabled.
    invalid_because(&[(NC, "node_count = 1\n[cluster.steering]\nmode = \"forward\"\n")], "requires [cluster.ha]");
    invalid_because(&[(NC, &full.replace("enabled = true\n", "")), IFACES], "requires [cluster.ha]");
    // Both users of cluster_interfaces together.
    valid(&[(NC, &full), IFACES, hairpin]);
}

/// RFC-002: without strict pairing a subscriber's blocks can lie in two
/// slices, which `forward` cannot keep on one mapping. Other modes take it.
#[test]
fn forward_mode_needs_paired_pooling() {
    let unpaired = ("paired_pooling = true", "paired_pooling = false");
    let s = steer_section(&[P0, P1], "forward");
    invalid_because(&[(NC, &s), IFACES, unpaired], "requires nat64.paired_pooling = true");
    for mode in ["", "drop", "count"] {
        valid(&[(NC, &steer_section(&[P0, P1], mode)), IFACES, unpaired]);
    }
}

/// SEC-003, RFC-006: a steering prefix is routed into the TUN of its member
/// as a whole, so it must hold no address the cluster itself uses.
#[test]
fn steer_prefix_contains_no_cluster_address() {
    const INSIDE: &str = "2001:db8:5e:2::9";
    const OUTSIDE: &str = "2001:db8:5e:2:0:1:0:9";
    let icmp = |a: &str| format!("icmp_source_v6 = \"{a}\"");
    let icmp_off = "# icmp_source_v6 = \"2001:db8:ffff::1\"";
    for mode in ["forward", "drop"] {
        let base = steer_section(&[P0, P1], mode);
        // Any member's address counts, not only that of the prefix's member.
        for id in 0..2 {
            let peer = |a: &str| {
                let (head, tail) = base.split_once(&format!("id = {id}\n")).unwrap();
                let (_, rest) = tail.split_once("peer_addr = \"").unwrap();
                let (_, rest) = rest.split_once('"').unwrap();
                let name = &tail[..tail.find("peer_addr").unwrap()];
                format!("{head}id = {id}\n{name}peer_addr = \"[{a}]:7946\"{rest}")
            };
            invalid_because(&[(NC, &peer(INSIDE)), IFACES], "contains the peer_addr");
            valid(&[(NC, &peer(OUTSIDE)), IFACES]);
        }
        let listen = |a: &str| {
            let (head, tail) = base.split_once("listen = \"").unwrap();
            format!("{head}listen = \"[{a}]:7946{}", &tail[tail.find('"').unwrap()..])
        };
        invalid_because(&[(NC, &listen(INSIDE)), IFACES], "contains cluster.ha.listen");
        valid(&[(NC, &listen(OUTSIDE)), IFACES]);
        let witness = |a: &str| {
            let w = format!("enabled = true\nwitness = {{ addr = \"[{a}]:7947\", identity = \"dns:w.example\" }}\n");
            base.replacen("enabled = true\n", &w, 1)
        };
        invalid_because(&[(NC, &witness(INSIDE)), IFACES], "contains cluster.ha.witness.addr");
        valid(&[(NC, &witness(OUTSIDE)), IFACES]);
        invalid_because(&[(NC, &base), IFACES, (icmp_off, &icmp(INSIDE))], "contains translation.icmp_source_v6");
        valid(&[(NC, &base), IFACES, (icmp_off, &icmp(OUTSIDE))]);
    }
}

/// Rolling upgrade: prefixes and interfaces come before the mode change, so
/// they are valid with every other mode and may be incomplete.
#[test]
fn steer_prefix_is_valid_with_other_modes() {
    for (mode, want) in [("", SteeringMode::Drop), ("drop", SteeringMode::Drop), ("count", SteeringMode::Count)] {
        let s = steer_section(&[P0, P1], mode);
        let c = with(&[(NC, &s), IFACES]).unwrap();
        assert_eq!(c.cluster.steering_mode(), want);
        assert_eq!(c.cluster.steer_prefixes().count(), 2, "{mode:?}: accepting does not depend on the mode");
        valid(&[(NC, &s)]);
        let c = with(&[(NC, &steer_section(&["", P1], mode)), IFACES]).unwrap();
        assert_eq!((c.cluster.steer_prefix_of(0), c.cluster.steer_prefixes().count()), (None, 1));
    }
    // HA off: accepted, without effect.
    let off = steer_section(&[P0, P1], "").replace("enabled = true\n", "");
    let c = with(&[(NC, &off), IFACES]).unwrap();
    assert_eq!((c.cluster.steer_prefix_of(0), c.cluster.steer_prefixes().count()), (None, 0));
    // cluster_interfaces still needs one of its two users.
    invalid_because(&[(NC, &steer_section(&["", ""], "")), IFACES], "only valid with");
    invalid_because(&[IFACES], "only valid with");
}

#[test]
fn steer_prefix_rules() {
    let nat64 = "nat64_prefix = \"64:ff9b:1::/96\"";
    let two = |p: &str| steer_section(&[P0, p], "forward");
    for good in ["fd00:5e::/96", "2001:db8:5e:1:0:1::/96", "2001:db8:ff::/96", "2001:db8:200::/96"] {
        valid(&[(NC, &two(good)), IFACES]);
    }
    for (bad, want) in [
        ("2001:db8:5e:2::/64", "must be a /96"),
        ("2001:db8:5e:2::/95", "must be a /96"),
        ("2001:db8:5e:2::/97", "must be a /96"),
        ("2001:db8:5e:2::/128", "must be a /96"),
        ("2001:db8:5e:2:100::/96", "u-octet"),
        ("2001:db8:5e:2:ff00::/96", "u-octet"),
        ("::/96", "unicast"),
        ("::ffff:0:0/96", "unicast"),
        ("fe80::/96", "unicast"),
        ("ff05::/96", "unicast"),
        ("64:ff9b::/96", "Well-Known"),
        ("64:ff9b:1::/96", "nat64_prefix"),
        // First and last /96 (u-octet zero) of the /40 client prefix.
        ("2001:db8:100::/96", "client_prefixes"),
        ("2001:db8:1ff:ffff:ff:ffff::/96", "client_prefixes"),
        (P0, "listed twice"),
    ] {
        // Checked in every mode, not only when forwarding.
        for mode in ["forward", "drop"] {
            invalid_because(&[(NC, &steer_section(&[P0, bad], mode)), IFACES], want);
        }
    }
    // Inside a shorter NAT64 prefix.
    let short = (nat64, "nat64_prefix = \"2001:db8:5e00::/40\"");
    invalid_because(&[(NC, &two("2001:db8:5e01:2::/96")), IFACES, short], "nat64_prefix");
    valid(&[(NC, &two("2001:db8:5f00:2::/96")), IFACES, short]);
    // Any client prefix counts, also one longer than the steering prefix.
    let clients = (
        "client_prefixes = [\"2001:db8:100::/40\"]",
        "client_prefixes = [\"2001:db8:100::/40\", \"2001:db8:5e:2::8/125\"]",
    );
    invalid_because(&[(NC, &two(P1)), IFACES, clients], "client_prefixes");
    // Host bits and non-prefixes do not parse.
    for bad in ["2001:db8:5e:2::1/96", "2001:db8:5e:2::", "192.0.2.0/24", ""] {
        let s = ha_section(2, "", "").replacen("id = 1\n", &format!("id = 1\nsteer_prefix = \"{bad}\"\n"), 1);
        assert!(matches!(with(&[(NC, &s)]), Err(ConfigError::Parse(_))), "{bad}");
    }
}

/// QA: prefixes are compared by value over all members, and the interface
/// list keeps its own rules when steering is its only user.
#[test]
fn steer_prefix_and_interface_edges() {
    const P2: &str = "2001:db8:5e:3::/96";
    let three = |a: &str, b: &str, c: &str| steer_section(&[a, b, c], "forward");
    let good = three(P0, P1, P2);
    valid(&[(NC, &good), IFACES]);
    // Not neighbours in the list, another spelling.
    for same in [P0, "2001:DB8:5E:1::/96", "2001:0db8:005e:0001:0:0:0:0/96"] {
        invalid_because(&[(NC, &three(P0, P1, same)), IFACES], "listed twice");
    }
    invalid_because(&[(NC, &three(P0, P1, "")), IFACES], "id 2 has none");
    let list = |v: String| ("# cluster_interfaces = [\"eth1\"]".to_string(), format!("cluster_interfaces = [{v}]"));
    let many = |n: usize| (0..n).map(|i| format!("\"eth{i}\"")).collect::<Vec<_>>().join(", ");
    let (from, to) = list(many(16));
    valid(&[(NC, &good), (&from, &to)]);
    for bad in [many(17), "\"\"".into(), "\"eth1; reboot\"".into(), "\"a-name-longer-than-15\"".into()] {
        let (from, to) = list(bad);
        assert!(matches!(with(&[(NC, &good), (&from, &to)]), Err(ConfigError::Invalid(_))), "{to}");
    }
    // An empty list is no interface.
    let (from, to) = list(String::new());
    invalid_because(&[(NC, &good), (&from, &to)], "requires translation.cluster_interfaces");
}

/// The commented cluster settings of the example, uncommented as an operator
/// would (plus the second member HA needs), validate in every mode.
#[test]
fn example_steering_settings_validate_when_enabled() {
    let (head, rest) = EXAMPLE.split_once("# partition = \"slices\"").unwrap();
    let (cluster, tail) = rest.split_once("\n[translation]\n").unwrap();
    let cluster: String = format!("# partition = \"slices\"{cluster}")
        .lines()
        .map(|l| match l.strip_prefix("# ") {
            Some(u) if u.starts_with('[') || u.split_whitespace().nth(1) == Some("=") => format!("{u}\n"),
            _ => format!("{l}\n"),
        })
        .collect();
    let second = "[[cluster.members]]\nid = 1\nname = \"plat-02\"\npeer_addr = \"198.51.100.12:7946\"\n\
                  identity = \"dns:plat-02.cluster.example\"\nsteer_prefix = \"2001:db8:5e:2::/96\"\n[cluster.ha]\n";
    let head = head.replace("node_count = 1", "node_count = 2");
    let cluster = cluster.replacen("[cluster.ha]\n", second, 1);
    let tail = tail.replacen(IFACES.0, IFACES.1, 1);
    assert!(cluster.contains("\nmode = \"drop\""));
    for mode in ["count", "drop", "forward"] {
        let cluster = cluster.replace("\nmode = \"drop\"", &format!("\nmode = \"{mode}\""));
        let c = Config::from_toml(&format!("{head}{cluster}\n[translation]\n{tail}")).unwrap();
        assert!(c.cluster.ha_enabled());
        assert_eq!(c.cluster.steering_mode().as_str(), mode);
        assert_eq!(c.cluster.steer_prefixes().count(), 2);
    }
}

#[test]
fn block_cooldown_edges() {
    valid(&[("block_cooldown_secs = 120", "block_cooldown_secs = 3600")]);
    invalid(&[("block_cooldown_secs = 120", "block_cooldown_secs = 119")]);
    invalid(&[("block_cooldown_secs = 120", "block_cooldown_secs = 3601")]);
    assert_eq!(with(&[("block_cooldown_secs = 120\n", "")]).unwrap().nat64.block_cooldown_secs, 120);
}

#[test]
fn fragment_timeout_versus_session_timeouts_and_ceiling() {
    // Just below the shortest session timeout (icmp 60 s) is accepted; at it, refused.
    invalid(&[("timeout_ms = 2000", "timeout_ms = 60000")]);
    with(&[("timeout_ms = 2000", "timeout_ms = 59999")]).unwrap();
    invalid(&[("timeout_ms = 2000", "timeout_ms = 0")]);
    // Boundaries accepted.
    for (a, b) in [
        ("max_entries = 4096", "max_entries = 64"),
        ("max_fragments_per_datagram = 64", "max_fragments_per_datagram = 2"),
        ("max_fragments_per_datagram = 64", "max_fragments_per_datagram = 128"),
        ("max_buffered_fragments = 64", "max_buffered_fragments = 1024"),
        ("buffer_slot_bytes = 1536", "buffer_slot_bytes = 1280"),
        ("buffer_slot_bytes = 1536", "buffer_slot_bytes = 9216"),
        ("reassembly_slots = 4", "reassembly_slots = 64"),
        ("max_reassembly_bytes = 65535", "max_reassembly_bytes = 1280"),
    ] {
        with(&[(a, b)]).unwrap();
    }
    // Non-power-of-two entries round up.
    let c = with(&[("max_entries = 4096", "max_entries = 100")]).unwrap();
    assert_eq!(c.translation.fragments.entries(), 128);
    // Wrong types and unknown keys in the new tables.
    invalid_parse(&[("max_entries = 4096", "max_entries = -1")]);
    invalid_parse(&[("timeout_ms = 2000", "timeout_ms = \"2s\"")]);
    invalid_parse(&[("send_time_exceeded = true", "send_time_exceeded = 1")]);
    invalid_parse(&[("[translation.fragments]", "[translation.fragments]\nmax_entriez = 1")]);
}

fn invalid_parse(edits: &[(&str, &str)]) {
    assert!(with(edits).is_err(), "{edits:?}");
}

// ---- [xdp] (POAM-016 Phase 1, plan §4.5) ----

fn xdp(body: &str) -> Result<Config, ConfigError> {
    let mut t = EXAMPLE.to_string();
    t.push_str("\n[xdp]\n");
    t.push_str(body);
    Config::from_toml(&t)
}

#[track_caller]
fn xdp_invalid(body: &str, want: &str) {
    match xdp(body) {
        Err(ConfigError::Invalid(m)) => assert!(m.contains(want), "{body}: {m}"),
        other => panic!("expected Invalid for {body:?}, got {other:?}"),
    }
}

const IF1: &str = "[[xdp.interfaces]]\nname = \"eth0\"\nrole = \"access\"\n";

#[test]
fn xdp_off_by_default_and_unchecked_while_off() {
    let c = with(&[]).unwrap();
    assert!(!c.xdp.enabled);
    assert_eq!(c.xdp.mode_str(), "off");
    assert_eq!(plat_common::memory::xdp_user_bytes(&c), 0);
    assert_eq!(plat_common::memory::xdp_map_bytes(&c, 8), 0);
    // Off: nothing is validated (an empty interface list is fine).
    let c = xdp("enabled = false\nheartbeat_ms = 1\n").unwrap();
    assert!(!c.xdp.enabled);
}

#[test]
fn xdp_valid_minimal_and_defaults() {
    let c = xdp(&format!("enabled = true\n{IF1}")).unwrap();
    let x = &c.xdp;
    assert_eq!((x.max_sessions, x.heartbeat_ms, x.deadline_ms), (1 << 20, 250, 1000));
    assert_eq!(x.mode_str(), "native");
    assert_eq!(x.interface_names(), "eth0");
    assert!(plat_common::memory::xdp_user_bytes(&c) > 0);
    assert!(plat_common::memory::xdp_map_bytes(&c, 4) > u64::from(x.max_sessions) * 200);
    let two = format!("enabled = true\n{IF1}[[xdp.interfaces]]\nname = \"eth1.100\"\nrole = \"both\"\n");
    assert_eq!(xdp(&two).unwrap().xdp.interface_names(), "eth0 eth1.100");
}

#[test]
fn xdp_rules() {
    xdp_invalid("enabled = true\n", "xdp.interfaces");
    let many: String = (0..33).map(|i| format!("[[xdp.interfaces]]\nname = \"e{i}\"\nrole = \"both\"\n")).collect();
    xdp_invalid(&format!("enabled = true\n{many}"), "xdp.interfaces");
    for bad in ["", "abcdefghijklmnop", "eth 0", "eth/0"] {
        xdp_invalid(&format!("enabled = true\n[[xdp.interfaces]]\nname = \"{bad}\"\nrole = \"access\"\n"), "name");
    }
    xdp_invalid("enabled = true\n[[xdp.interfaces]]\nname = \"plat0\"\nrole = \"access\"\n", "TUN");
    xdp_invalid(&format!("enabled = true\n{IF1}{IF1}"), "listed twice");
    xdp_invalid(&format!("enabled = true\nmode = \"generic\"\n{IF1}"), "allow_generic");
    assert!(xdp(&format!("enabled = true\nmode = \"generic\"\nallow_generic = true\n{IF1}")).is_ok());
    xdp_invalid(&format!("enabled = true\nmax_sessions = 4095\n{IF1}"), "max_sessions");
    assert!(xdp(&format!("enabled = true\nmax_sessions = 4096\n{IF1}")).is_ok());
    assert!(xdp(&format!("enabled = true\nmax_sessions = 4000000\n{IF1}")).is_ok());
    xdp_invalid(&format!("enabled = true\nmax_sessions = 4000001\n{IF1}"), "nat64.max_sessions");
    xdp_invalid(&format!("enabled = true\nheartbeat_ms = 49\n{IF1}"), "heartbeat_ms");
    xdp_invalid(&format!("enabled = true\nheartbeat_ms = 1001\ndeadline_ms = 5000\n{IF1}"), "heartbeat_ms");
    assert!(xdp(&format!("enabled = true\nheartbeat_ms = 50\ndeadline_ms = 200\n{IF1}")).is_ok());
    xdp_invalid(&format!("enabled = true\nheartbeat_ms = 50\ndeadline_ms = 199\n{IF1}"), "deadline_ms");
}

/// QA (WU5): the accepting side of each [xdp] range edge not covered above.
#[test]
fn xdp_accepting_edges() {
    let many = |n: usize| -> String {
        (0..n).map(|i| format!("[[xdp.interfaces]]\nname = \"e{i}\"\nrole = \"both\"\n")).collect()
    };
    assert!(xdp(&format!("enabled = true\n{}", many(32))).is_ok(), "32 interfaces");
    assert!(xdp(&format!("enabled = true\nheartbeat_ms = 1000\ndeadline_ms = 4000\n{IF1}")).is_ok());
    xdp_invalid(&format!("enabled = true\nheartbeat_ms = 1000\ndeadline_ms = 3999\n{IF1}"), "deadline_ms");
    assert!(
        xdp("enabled = true\n[[xdp.interfaces]]\nname = \"abcdefghijklmno\"\nrole = \"access\"\n").is_ok(),
        "IFNAMSIZ - 1"
    );
}

#[test]
fn xdp_unknown_fields_and_values_are_parse_errors() {
    for body in [
        format!("enabled = true\npin_dir = \"/tmp\"\n{IF1}"),
        format!("enabled = true\nmode = \"offload\"\n{IF1}"),
        "enabled = true\n[[xdp.interfaces]]\nname = \"eth0\"\nrole = \"egress\"\n".to_string(),
        "enabled = true\n[[xdp.interfaces]]\nname = \"eth0\"\nrole = \"access\"\nmtu = 1500\n".to_string(),
    ] {
        assert!(matches!(xdp(&body), Err(ConfigError::Parse(_))), "{body}");
    }
}

#[test]
fn xdp_deadline_is_capped_by_the_ha_lease() {
    // lease_ms 3000 with the default drift margin: the self-fence instant
    // caps the dead-man deadline.
    let base = ha_section(2, "lease_ms = 3000\nheartbeat_ms = 500", "");
    let cfg = |d: u32| {
        let mut t = EXAMPLE.replacen(NC, &base, 1);
        t.push_str(&format!("\n[xdp]\nenabled = true\ndeadline_ms = {d}\n{IF1}"));
        Config::from_toml(&t)
    };
    let c = cfg(1000).unwrap();
    let h = c.cluster.ha_active().unwrap();
    let cap = h.lease_ms * (100 - u64::from(h.drift_margin_pct)) / 100;
    assert!(cfg(cap as u32).is_ok());
    match cfg(cap as u32 + 1) {
        Err(ConfigError::Invalid(m)) => assert!(m.contains("lease_ms"), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn ha_session_hints_values() {
    use plat_common::config::SessionHints;
    let h = ha(2, "").unwrap();
    assert_eq!(h.cluster.ha_active().unwrap().session_hints, SessionHints::Tcp, "default tcp");
    let h = ha(2, "session_hints = \"off\"").unwrap();
    assert_eq!(h.cluster.ha_active().unwrap().session_hints, SessionHints::Off);
    assert!(!h.cluster.ha_active().unwrap().hints_on());
    assert!(!h.cluster.ha_active().unwrap().udp_hints_on());
    let h = ha(2, "").unwrap();
    assert!(!h.cluster.ha_active().unwrap().udp_hints_on(), "default tcp has no UDP hints");
    let h = ha(2, "session_hints = \"tcp_udp\"").unwrap();
    let a = h.cluster.ha_active().unwrap();
    assert_eq!(a.session_hints, SessionHints::TcpUdp);
    assert!(a.hints_on() && a.udp_hints_on());
    assert_eq!((a.udp_hint_after_secs, a.udp_hints_per_sec), (2, 2000), "defaults");
    for bad in ["\"tcpudp\"", "\"tcp-udp\"", "\"TcpUdp\"", "\"udp\"", "\"TCP\"", "\"\"", "1", "true"] {
        assert!(
            matches!(ha(2, &format!("session_hints = {bad}")), Err(ConfigError::Parse(_))),
            "session_hints = {bad} must not parse"
        );
    }
}

/// QA (CM-6, Q2): the hints-on lower bound follows the configured
/// `timeouts.tcp_transitory_secs`, explicit `"tcp"` equals the default, the
/// rule applies only with HA enabled, and the 3600 cap holds in both modes.
#[test]
fn qa_tcp_adopt_secs_follows_tcp_transitory_secs() {
    let trans = |adopt: &str, t: u32| {
        with(&[(NC, &ha_section(2, adopt, "")), ("tcp_transitory_secs = 240", &format!("tcp_transitory_secs = {t}"))])
    };
    assert!(trans("tcp_adopt_secs = 600", 600).is_ok());
    match trans("tcp_adopt_secs = 599", 600) {
        Err(ConfigError::Invalid(m)) => assert!(m.contains("tcp_transitory_secs"), "{m}"),
        other => panic!("599 < 600 must be refused: {other:?}"),
    }
    match trans("tcp_adopt_secs = 599\nsession_hints = \"tcp\"", 600) {
        Err(ConfigError::Invalid(m)) => assert!(m.contains("tcp_adopt_secs"), "{m}"),
        other => panic!("explicit tcp must behave like the default: {other:?}"),
    }
    assert!(trans("tcp_adopt_secs = 599\nsession_hints = \"off\"", 600).is_ok());
    // Default tcp_adopt_secs is accepted with the default hints.
    let c = ha_valid(2, "");
    let h = c.cluster.ha_active().unwrap();
    assert!(h.hints_on() && h.tcp_adopt_secs >= c.timeouts.tcp_transitory_secs);
    ha_valid(2, "tcp_adopt_secs = 3600\nsession_hints = \"tcp\"");
    ha_valid(2, "tcp_adopt_secs = 3600\nsession_hints = \"off\"");
    ha_invalid(2, "tcp_adopt_secs = 3601\nsession_hints = \"tcp\"", "tcp_adopt_secs");
    ha_invalid(2, "tcp_adopt_secs = 3601\nsession_hints = \"off\"", "tcp_adopt_secs");
    // HA present but disabled: the HA-only rule does not apply.
    let off = ha_section(2, "tcp_adopt_secs = 0", "").replace("enabled = true", "enabled = false");
    let c = with(&[(NC, &off)]).unwrap_or_else(|e| panic!("disabled HA: {e}"));
    assert!(!c.cluster.ha_enabled());
    // Unknown keys next to session_hints are still refused.
    assert!(matches!(ha(2, "session_hint = \"tcp\""), Err(ConfigError::Parse(_))));
    assert!(matches!(ha(2, "session_hints = [\"tcp\"]"), Err(ConfigError::Parse(_))));
}

/// QA: the UDP hint keys are validated in every mode (also `"off"` and
/// the default `"tcp"`), wrong types are parse errors, and the
/// `< timeouts.udp_secs` bound holds at the RFC 6146 minimum (120 s),
/// where it is implied by the `..=60` range.
#[test]
fn qa_udp_hint_keys_bounds_every_mode() {
    for mode in ["off", "tcp", "tcp_udp"] {
        let m = format!("session_hints = \"{mode}\"\ntcp_adopt_secs = 300\n");
        ha_valid(2, &format!("{m}udp_hint_after_secs = 60\nudp_hints_per_sec = 100000"));
        ha_invalid(2, &format!("{m}udp_hint_after_secs = 0"), "udp_hint_after_secs");
        ha_invalid(2, &format!("{m}udp_hint_after_secs = 4294967295"), "udp_hint_after_secs");
        ha_invalid(2, &format!("{m}udp_hints_per_sec = 0"), "udp_hints_per_sec");
        ha_invalid(2, &format!("{m}udp_hints_per_sec = 4294967295"), "udp_hints_per_sec");
    }
    for bad in ["udp_hint_after_secs = -1", "udp_hints_per_sec = 1.5", "udp_hint_after_secs = \"2\""] {
        assert!(matches!(ha(2, bad), Err(ConfigError::Parse(_))), "{bad}");
    }
    let s = ha_section(2, "session_hints = \"tcp_udp\"\nudp_hint_after_secs = 60", "");
    valid(&[(NC, &s), ("udp_secs = 300", "udp_secs = 120")]);
}
