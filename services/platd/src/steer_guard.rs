//! Start gate for steering (`cluster.members.steer_prefix`, POAM-017 (b)).
//!
//! A node with a steering prefix accepts packets addressed to it in every
//! `steering.mode`, and with `forward` it sends packets to its peers'
//! prefixes. Neither is authenticated, so the host must confine both to
//! `translation.cluster_interfaces`; `plat-tun-setup.sh` installs the rules.
//! platd runs without `CAP_NET_ADMIN`, so, like `hairpin_guard`, it reads the
//! snapshot of the live table and refuses to start unless
//!
//! - every forward hook of the table is default drop,
//! - with `cluster_interfaces`: the rules the script writes are all there;
//! - and no other accept rule can match an IPv6 packet for a steering prefix.
//!
//! This holds in every mode. With `drop` or `count` (a rolling upgrade before
//! the mode change) the node already accepts steered packets, so a wider rule
//! is just as unsafe, and a missing one loses what peers already forward.
//! Without `cluster_interfaces` no rule may accept steered packets at all.
//!
//! The parser fails closed: what it does not understand never counts as a
//! restriction, so such a rule is refused unless a part it does understand
//! keeps it away from the steering prefixes.
//!
//! Residual (as POAM-024): the snapshot is checked, not the live table; the
//! two are kept equal by `plat-fwguard`, and changing either needs root.
//! Routes are not checked here; the setup script warns about them, and about
//! rules of other tables that drop packets conntrack calls invalid. Steered
//! packets are such packets (the transport checksum is stale until the owner
//! has restored the address), so mode `forward` does not support such rules.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: SC-7, SC-7(5), AC-4 - steered packets are admitted only on
//!   `translation.cluster_interfaces`, by interface, client source (not the
//!   ICMPv6 errors) and prefix. The sending node is not authenticated and the
//!   packets are in clear text (SC-8, IA-3: POAM-049), so the cluster network
//!   must be isolated and must not be the access network
//! - NIST 800-53: CM-6 - the host policy is checked against the configuration
//!   at start; SI-10 - strict, bounded parsing

use std::collections::BTreeSet;
use std::net::Ipv6Addr;
use std::path::Path;

use plat_common::Config;
use plat_common::net::Ipv6Cidr;

use crate::hairpin_guard::{read_bounded, unreadable};

/// ICMPv6 errors, the only packets steered with a non-client source.
const ICMP_ERRORS: [&str; 4] = ["destination-unreachable", "packet-too-big", "time-exceeded", "parameter-problem"];

/// The journal line written at start: steering mode and every member's
/// prefix. Neither is in the config digest (rolling change), so this is where
/// a node that disagrees with its peers shows. `None` without HA.
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: CM-6, CM-3, SI-4 - the steering settings in effect are
///   visible on each node (NIST-005)
pub fn describe(cfg: &Config) -> Option<String> {
    if !cfg.cluster.ha_enabled() {
        return None;
    }
    let mode = cfg.cluster.steering_mode().as_str();
    let list: Vec<String> = cfg
        .cluster
        .steer_prefixes()
        .map(|(id, p)| format!("member {id}{} {p}", if id == cfg.node.id { " (this node)" } else { "" }))
        .collect();
    let prefixes = if list.is_empty() { "none".into() } else { list.join(", ") };
    Some(format!("steering mode {mode}; steering prefixes: {prefixes}"))
}

/// Sorted, merged, inclusive address ranges.
type Ranges = Vec<(u128, u128)>;
type Names = BTreeSet<String>;

/// The matches of one accept rule; `None` is "no restriction".
#[derive(Debug, Default, PartialEq, Eq)]
struct Rule {
    iif: Option<Names>,
    oif: Option<Names>,
    saddr: Option<Ranges>,
    daddr: Option<Ranges>,
    icmp: Option<Names>,
    /// Matches IPv4 only (`ip saddr`, `ip daddr`).
    v4: bool,
    /// Has something this parser does not understand.
    unknown: bool,
}

/// `Ok` when this node has no steering prefix in effect, or the rules in
/// `path` confine steered packets as configured.
pub fn check(cfg: &Config, path: &Path) -> Result<(), String> {
    let Some(own) = cfg.cluster.steer_prefix_of(cfg.node.id) else {
        return Ok(());
    };
    let fail = |why: String| {
        format!(
            "cluster.members.steer_prefix {own} is set but {why}; the host must admit steered packets \
             only through translation.cluster_interfaces (run plat-tun-setup.sh, POAM-017)"
        )
    };
    if cfg.translation.cluster_interfaces.contains(&cfg.dataplane.interface) {
        return Err(fail("translation.cluster_interfaces names the TUN".into()));
    }
    let text = read_bounded(path).map_err(|e| fail(unreadable(path, &e)))?;
    let expected = expected(cfg, &own);
    let steering = ranges(cfg.cluster.steer_prefixes().map(|(_, p)| span(&p)).collect());
    let mut seen = [false; 4];
    let mut hook = false;
    for l in text.lines().map(str::trim) {
        let words = tokens(l);
        if words.contains(&"hook") {
            if !l.contains("policy drop;") {
                return Err(fail(format!("{} has a chain that is not default drop: {l}", path.display())));
            }
            hook |= words.contains(&"forward");
            continue;
        }
        if !words.contains(&"accept") {
            continue;
        }
        let r = parse(&words);
        if let Some(i) = expected.iter().position(|(_, e)| *e == r) {
            seen[i] = true;
        } else if !r.v4 && !r.daddr.as_ref().is_some_and(|d| disjoint(d, &steering)) {
            return Err(fail(format!("{} has another rule that can accept steered packets: {l}", path.display())));
        }
    }
    if !hook {
        return Err(fail(format!("{} has no default-drop forward chain", path.display())));
    }
    match expected.iter().zip(seen).find(|(_, seen)| !seen) {
        Some(((name, _), _)) => Err(fail(format!("{} has no matching {name} rule", path.display()))),
        None => Ok(()),
    }
}

/// The accept rules `plat-tun-setup.sh` writes (at most four), by comment.
fn expected(cfg: &Config, own: &Ipv6Cidr) -> Vec<(&'static str, Rule)> {
    let t = &cfg.translation;
    if t.cluster_interfaces.is_empty() {
        return Vec::new();
    }
    let tun = || Some(Names::from([cfg.dataplane.interface.clone()]));
    let cluster = || Some(t.cluster_interfaces.iter().cloned().collect::<Names>());
    let clients = || Some(ranges(t.client_prefixes.iter().map(span).collect()));
    let icmp = || Some(ICMP_ERRORS.map(str::to_string).into());
    let to_own = || Some(vec![span(own)]);
    let mut v = vec![
        ("plat-steer-in", Rule { iif: cluster(), oif: tun(), saddr: clients(), daddr: to_own(), ..Rule::default() }),
        ("plat-steer-in-icmp", Rule { iif: cluster(), oif: tun(), daddr: to_own(), icmp: icmp(), ..Rule::default() }),
    ];
    let peers =
        ranges(cfg.cluster.steer_prefixes().filter(|&(id, _)| id != cfg.node.id).map(|(_, p)| span(&p)).collect());
    if !peers.is_empty() {
        let to_peers = || Some(peers.clone());
        v.push((
            "plat-steer-out",
            Rule { iif: tun(), oif: cluster(), saddr: clients(), daddr: to_peers(), ..Rule::default() },
        ));
        v.push((
            "plat-steer-out-icmp",
            Rule { iif: tun(), oif: cluster(), daddr: to_peers(), icmp: icmp(), ..Rule::default() },
        ));
    }
    v
}

/// Words, quoted strings (quotes kept) and `{ } , ;`, up to a `#` comment.
fn tokens(l: &str) -> Vec<&str> {
    let mut v = Vec::new();
    let mut rest = l.trim_start();
    while let Some(c) = rest.chars().next() {
        let n = match c {
            '#' => break,
            '{' | '}' | ',' | ';' => 1,
            // An unterminated string runs to the end of the line.
            '"' => rest[1..].find('"').map_or(rest.len(), |i| i + 2),
            _ => rest.find(|c: char| c.is_whitespace() || "{},;\"#".contains(c)).unwrap_or(rest.len()),
        };
        let (tok, r) = rest.split_at(n);
        v.push(tok);
        rest = r.trim_start();
    }
    v
}

/// Parses the matches of a rule. nft prints prefixes as `a/n`, hosts as `a`,
/// may merge adjacent prefixes into `a-b`, and drops the braces of a
/// one-element set (deploy/tests/nftguard/report.md).
fn parse(words: &[&str]) -> Rule {
    let mut r = Rule::default();
    let mut w = words;
    loop {
        w = match *w {
            [] => return r,
            ["accept", ref rest @ ..] => rest,
            ["comment", _, ref rest @ ..] => rest,
            ["counter", "packets", _, "bytes", _, ref rest @ ..] => rest,
            ["counter", ref rest @ ..] => rest,
            ["iifname", ref rest @ ..] => names(rest, true, &mut r.iif, &mut r.unknown),
            ["oifname", ref rest @ ..] => names(rest, true, &mut r.oif, &mut r.unknown),
            ["icmpv6", "type", ref rest @ ..] => names(rest, false, &mut r.icmp, &mut r.unknown),
            ["ip6", "saddr", ref rest @ ..] => addrs(rest, &mut r.saddr, &mut r.unknown),
            ["ip6", "daddr", ref rest @ ..] => addrs(rest, &mut r.daddr, &mut r.unknown),
            ["ip", "saddr" | "daddr", ref rest @ ..] => {
                r.v4 = true;
                rest
            }
            // Not understood (this includes the operand of `ip saddr`): stop,
            // as later words may belong to it (`ct original ip6 daddr ..`)
            // rather than restrict the packet itself.
            _ => {
                r.unknown = true;
                return r;
            }
        };
    }
}

/// One value or a `{ a, b }` set, and what follows it. `None` for anything
/// else (`!=`, `@set`, `vmap`, an unterminated or empty set).
fn operand<'a, 'b>(w: &'b [&'a str]) -> Option<(Vec<&'a str>, &'b [&'a str])> {
    match w {
        ["{", rest @ ..] => {
            let end = rest.iter().position(|t| *t == "}")?;
            let items: Vec<&str> = rest[..end].iter().copied().filter(|t| *t != ",").collect();
            (!items.is_empty()).then_some((items, &rest[end + 1..]))
        }
        [v, rest @ ..] => Some((vec![*v], rest)),
        [] => None,
    }
}

fn names<'a, 'b>(w: &'b [&'a str], quoted: bool, to: &mut Option<Names>, unknown: &mut bool) -> &'b [&'a str] {
    let parsed = operand(w).and_then(|(items, rest)| {
        let set = items.into_iter().map(|i| if quoted { unquote(i) } else { Some(i.to_string()) });
        Some((set.collect::<Option<Names>>()?, rest))
    });
    set_once(w, parsed, to, unknown)
}

fn addrs<'a, 'b>(w: &'b [&'a str], to: &mut Option<Ranges>, unknown: &mut bool) -> &'b [&'a str] {
    let parsed = operand(w)
        .and_then(|(items, rest)| Some((ranges(items.into_iter().map(element).collect::<Option<_>>()?), rest)));
    set_once(w, parsed, to, unknown)
}

/// Stores a parsed match. A failed or repeated one marks the rule unknown
/// and leaves the operand, which ends the parse.
fn set_once<'b, 'a, T>(
    w: &'b [&'a str],
    parsed: Option<(T, &'b [&'a str])>,
    to: &mut Option<T>,
    unknown: &mut bool,
) -> &'b [&'a str] {
    match parsed {
        Some((v, rest)) if to.is_none() => {
            *to = Some(v);
            rest
        }
        _ => {
            *unknown = true;
            w
        }
    }
}

fn unquote(s: &str) -> Option<String> {
    s.strip_prefix('"')?.strip_suffix('"').map(str::to_string)
}

fn element(e: &str) -> Option<(u128, u128)> {
    if let Some((a, b)) = e.split_once('-') {
        let (a, b) = (u128::from(a.parse::<Ipv6Addr>().ok()?), u128::from(b.parse::<Ipv6Addr>().ok()?));
        return (a <= b).then_some((a, b));
    }
    if e.contains('/') {
        return e.parse::<Ipv6Cidr>().ok().map(|c| span(&c));
    }
    e.parse::<Ipv6Addr>().ok().map(|a| (u128::from(a), u128::from(a)))
}

fn span(c: &Ipv6Cidr) -> (u128, u128) {
    (c.network(), c.network() | !Ipv6Cidr::mask_of(c.prefix_len()))
}

/// Sorts and merges overlapping or adjacent ranges.
fn ranges(mut v: Ranges) -> Ranges {
    v.sort_unstable();
    let mut out: Ranges = Vec::with_capacity(v.len());
    for (a, b) in v {
        match out.last_mut() {
            Some(l) if a <= l.1.saturating_add(1) => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

fn disjoint(a: &Ranges, b: &Ranges) -> bool {
    a.iter().all(|x| b.iter().all(|y| x.1 < y.0 || y.1 < x.0))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The rules the setup script writes for `cfg` (deploy-scripts-test.sh
    /// compares its output with the same file).
    const RULES: &str = include_str!("../../../deploy/tests/nftguard/steer-rules.nft");
    const BASE: &str = "oifname \"plat0\" ip6 saddr { 2001:db8:100::/40 } ip6 daddr 64:ff9b:1::/96 accept\n\
        iifname \"plat0\" ip6 saddr 64:ff9b:1::/96 ip6 daddr { 2001:db8:100::/40 } accept\n\
        oifname \"plat0\" ip6 daddr 64:ff9b:1::/96 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept\n";
    const V4: &str = "oifname \"plat0\" ip saddr { 192.0.2.0/24 } counter packets 0 bytes 0 drop comment \"plat-pool-source-guard\"\n\
        iifname \"plat0\" ip saddr { 192.0.2.0/24 } accept\n\
        oifname \"plat0\" ip daddr { 192.0.2.0/24 } accept\n\
        counter packets 7 bytes 420 drop\n";

    /// Node 0 of three HA members with steering prefixes, two cluster
    /// interfaces and the given mode.
    pub(crate) fn cfg(mode: &str) -> Config {
        let mut s = String::from("node_count = 3\npartition = \"slices\"\n");
        for i in 0..3 {
            s.push_str(&format!(
                "[[cluster.members]]\nid = {i}\nname = \"plat-0{n}\"\npeer_addr = \"198.51.100.1{n}:7946\"\n\
                 identity = \"dns:plat-0{n}.cluster.example\"\nsteer_prefix = \"2001:db8:5e:{n}::/96\"\n",
                n = i + 1
            ));
        }
        s.push_str(&format!(
            "[cluster.ha]\nenabled = true\nlisten = \"198.51.100.11:7946\"\n[cluster.ha.tls]\n\
             cert_file = \"/etc/plat/tls/peer.pem\"\nkey_file = \"/etc/plat/tls/peer.key\"\n\
             ca_file = \"/etc/plat/tls/cluster-ca.pem\"\n[cluster.steering]\nmode = \"{mode}\"\n"
        ));
        let t = include_str!("../../../config/platd.example.toml").replacen("node_count = 1\n", &s, 1).replacen(
            "# cluster_interfaces = [\"eth1\"]",
            "cluster_interfaces = [\"eth1\", \"bond0.20\"]",
            1,
        );
        Config::from_toml(&t).unwrap()
    }

    struct Dir(std::path::PathBuf);
    impl Dir {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("platd-steer-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            Self(d)
        }
        fn check(&self, c: &Config, rules: &str) -> Result<(), String> {
            self.check_policy(c, "drop", rules)
        }
        fn check_policy(&self, c: &Config, policy: &str, rules: &str) -> Result<(), String> {
            let p = self.0.join("plat.nft.expected");
            let t = format!(
                "table inet plat {{\n\tchain forward {{\n\t\ttype filter hook forward priority filter; policy {policy};\n{rules}\t}}\n}}\n"
            );
            std::fs::write(&p, t).unwrap();
            check(c, &p)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn full(steer: &str) -> String {
        format!("{BASE}{steer}{V4}")
    }

    /// CM-6 (NIST-005): the journal line names the mode and every prefix.
    #[test]
    fn start_line_names_mode_and_prefixes() {
        for mode in MODES {
            assert_eq!(
                describe(&cfg(mode)).unwrap(),
                format!(
                    "steering mode {mode}; steering prefixes: member 0 (this node) 2001:db8:5e:1::/96, \
                     member 1 2001:db8:5e:2::/96, member 2 2001:db8:5e:3::/96"
                )
            );
        }
        let mut c = cfg("drop");
        c.cluster.members.iter_mut().for_each(|m| m.steer_prefix = None);
        assert_eq!(describe(&c).unwrap(), "steering mode drop; steering prefixes: none");
        c.cluster.ha = None;
        assert_eq!(describe(&c), None);
    }

    const MODES: [&str; 3] = ["count", "drop", "forward"];

    #[test]
    fn no_steering_prefix_needs_nothing() {
        let none = Path::new("/nonexistent/plat.nft.expected");
        let example = Config::from_toml(include_str!("../../../config/platd.example.toml")).unwrap();
        assert!(check(&example, none).is_ok());
        // HA off: the prefix has no effect.
        let mut c = cfg("drop");
        c.cluster.ha = None;
        assert!(check(&c, none).is_ok());
        // Only peers have one: nothing is accepted or forwarded here.
        let mut c = cfg("drop");
        c.cluster.members[0].steer_prefix = None;
        assert!(check(&c, none).is_ok());
    }

    #[test]
    fn script_rules_pass_and_missing_ones_refuse_in_every_mode() {
        let d = Dir::new("modes");
        for mode in MODES {
            let c = cfg(mode);
            assert_eq!(d.check(&c, &full(RULES)), Ok(()), "{mode}");
            let e = check(&c, Path::new("/nonexistent/plat.nft.expected")).unwrap_err();
            assert!(e.contains("cannot read"), "{e}");
            assert!(d.check(&c, &full("")).unwrap_err().contains("no matching plat-steer-in rule"));
            for (i, name) in
                ["plat-steer-in rule", "plat-steer-in-icmp rule", "plat-steer-out rule", "plat-steer-out-icmp rule"]
                    .iter()
                    .enumerate()
            {
                let less: String =
                    RULES.lines().enumerate().filter(|(j, _)| *j != i).map(|(_, l)| format!("{l}\n")).collect();
                let e = d.check(&c, &full(&less)).unwrap_err();
                assert!(e.contains(&format!("no matching {name}")), "{mode} {name}: {e}");
            }
        }
    }

    /// Renderings nft is known to use: no braces for one element, merged
    /// ranges, no /128, counters, another set order, handles.
    #[test]
    fn nft_renderings_pass() {
        let d = Dir::new("render");
        let mut c = cfg("forward");
        c.translation.cluster_interfaces = vec!["eth1".into()];
        c.translation.client_prefixes =
            ["2001:db8:100::/41", "2001:db8:180::/41", "2001:db8:300::7/128"].map(|p| p.parse().unwrap()).into();
        let r = RULES.replace("{ \"eth1\", \"bond0.20\" }", "\"eth1\"");
        for clients in [
            "{ 2001:db8:100::/41, 2001:db8:180::/41, 2001:db8:300::7 }",
            "{ 2001:db8:100::/40, 2001:db8:300::7/128 }",
            "{ 2001:db8:300::7, 2001:db8:100::-2001:db8:1ff:ffff:ffff:ffff:ffff:ffff }",
        ] {
            let r = r.replace("{ 2001:db8:100::/40 }", clients);
            assert_eq!(d.check(&c, &full(&r)), Ok(()), "{clients}");
        }
        let r = RULES
            .replace("{ \"eth1\", \"bond0.20\" }", "{ \"bond0.20\", \"eth1\" }")
            .replace("{ 2001:db8:100::/40 }", "2001:db8:100::/40")
            .replace(" accept comment", " counter packets 3 bytes 180 accept comment")
            .replace('\n', " # handle 9\n");
        assert_eq!(d.check(&cfg("forward"), &full(&r)), Ok(()));
    }

    /// Each edit makes one rule wider or different, including a steered
    /// packet from a non-cluster interface.
    #[test]
    fn wider_or_different_rules_refuse() {
        let d = Dir::new("wider");
        for (from, to) in [
            ("iifname { \"eth1\", \"bond0.20\" } ", ""),
            ("iifname { \"eth1\", \"bond0.20\" }", "iifname { \"eth1\", \"bond0.20\", \"eth0\" }"),
            ("iifname { \"eth1\", \"bond0.20\" }", "iifname { \"eth1\", \"bond0.*\" }"),
            ("iifname { \"eth1\", \"bond0.20\" }", "iifname != { \"eth1\", \"bond0.20\" }"),
            ("iifname { \"eth1\", \"bond0.20\" }", "iifname \"eth1\""),
            ("oifname { \"eth1\", \"bond0.20\" }", "oifname { \"eth1\", \"bond0.20\", \"eth0\" }"),
            ("oifname { \"eth1\", \"bond0.20\" } ", ""),
            ("iifname \"plat0\" ", ""),
            ("oifname \"plat0\" ", ""),
            ("ip6 saddr { 2001:db8:100::/40 } ", ""),
            ("2001:db8:100::/40", "2001:db8::/32"),
            ("2001:db8:5e:1::/96", "2001:db8:5e:1::/64"),
            ("2001:db8:5e:1::/96", "2001:db8:5e:1::/97"),
            ("2001:db8:5e:1::/96", "@steer"),
            ("2001:db8:5e:3::/96", "2001:db8:5e:3::/64"),
            ("icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } ", ""),
            ("parameter-problem }", "parameter-problem, echo-request }"),
            ("accept comment", "ct state new accept comment"),
        ] {
            let r = RULES.replace(from, to);
            assert_ne!(r, RULES, "{from}");
            for mode in MODES {
                let e = d.check(&cfg(mode), &full(&r)).unwrap_err();
                assert!(e.contains("another rule that can accept steered packets"), "{mode} {from} -> {to}: {e}");
            }
        }
    }

    #[test]
    fn extra_accepts_refuse_unless_kept_away_from_steering() {
        let d = Dir::new("extra");
        let c = cfg("forward");
        for bad in [
            "accept",
            "ct state established,related accept",
            "iifname \"eth0\" accept",
            "iifname \"eth0\" oifname \"plat0\" ip6 daddr 2001:db8:5e:1::7 accept",
            "iifname \"eth0\" ip6 daddr { 2001:db8:7::/64, 2001:db8:5e::/48 } accept",
            "ip6 daddr != 2001:db8:7::/64 accept",
            "ip6 daddr vmap { 2001:db8:5e:1::/96 : accept }",
            "ip6 daddr { garbage } accept",
            "ct original ip6 daddr 2001:db8:7::1 accept",
            "ip6 daddr { 2001:db8:7::/64 accept",
            "ip6 saddr 2001:db8:100::/40 accept comment \"ip6 daddr 2001:db8:7::/64\"",
        ] {
            for r in [format!("{bad}\n{RULES}"), format!("{RULES}{bad}\n")] {
                assert!(d.check(&c, &full(&r)).unwrap_err().contains("another rule"), "{bad}");
            }
        }
        for good in [
            "iifname \"eth0\" ip6 daddr 2001:db8:7::/64 ct state new accept",
            "ip daddr 192.0.2.1 tcp dport 53 accept",
            "iifname \"eth0\" counter packets 1 bytes 2 drop comment \"accept\"",
        ] {
            assert_eq!(d.check(&c, &full(&format!("{RULES}{good}\n"))), Ok(()), "{good}");
        }
    }

    #[test]
    fn chain_must_be_default_drop() {
        let d = Dir::new("policy");
        let e = d.check_policy(&cfg("drop"), "accept", &full(RULES)).unwrap_err();
        assert!(e.contains("not default drop"), "{e}");
        let p = d.0.join("plat.nft.expected");
        std::fs::write(&p, RULES).unwrap();
        assert!(check(&cfg("drop"), &p).unwrap_err().contains("no default-drop forward chain"));
    }

    /// Without `cluster_interfaces` nothing may accept steered packets.
    #[test]
    fn prefix_without_interfaces_accepts_nothing() {
        let d = Dir::new("noif");
        let mut c = cfg("drop");
        c.translation.cluster_interfaces.clear();
        assert_eq!(d.check(&c, &full("")), Ok(()));
        assert!(d.check(&c, &full(RULES)).unwrap_err().contains("another rule"));
        assert!(check(&c, Path::new("/nonexistent/plat.nft.expected")).is_err());
        c.translation.cluster_interfaces = vec!["plat0".into()];
        assert!(d.check(&c, &full("")).unwrap_err().contains("names the TUN"));
    }

    /// The hairpin gate reads the same table and must not trip on the
    /// steering rules, which precede its guard.
    #[test]
    fn hairpin_gate_accepts_the_steering_rules() {
        let d = Dir::new("hairpin");
        let mut c = cfg("forward");
        c.translation.cross_node_hairpin = true;
        let v4 = V4.replace(
            "\"plat0\" ip saddr { 192.0.2.0/24 } counter",
            "\"plat0\" iifname != { \"eth1\", \"bond0.20\" } ip saddr { 192.0.2.0/24 } counter",
        );
        assert_eq!(d.check(&c, &format!("{BASE}{RULES}{v4}")), Ok(()));
        assert_eq!(crate::hairpin_guard::check(&c, &d.0.join("plat.nft.expected")), Ok(()));
    }
}
