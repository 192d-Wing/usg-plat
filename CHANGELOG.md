# Changelog

All notable changes follow [Keep a Changelog](https://keepachangelog.com/) and SemVer.

## [Unreleased]

### Known issues
- Cluster HA (CP-10, POAM-017(b)), present in v0.5.1: after a planned
  failback, subscribers first seen while a node was down can lose all
  connectivity, because the router sends them to one node while their port
  block stays on the other. It lasted 2 h 19 min in the one run that
  measured it (default timers). The crash of one of three or more data
  members has the same effect: 5 of 16 subscribers in a VM run. Remedy:
  `cluster.steering.mode = "forward"` (below); the default stays `"drop"`.
  Workaround without it: `cluster.steering.mode = "count"`
  restores new connections; TCP connections already open on the other node
  still die, and a subscriber can get one IPv4 address per node (README).
  `failback_delay_secs = 0` makes failback manual; it does not prevent the
  loss.
- Cluster HA (CP-10, POAM-017(a)), present in v0.5.1: route hooks run one
  after another, so after a failback of 10 slices the route of the last one
  moved 1.0 to 1.9 s after its slice (3.8 s in one VM run). Until then return
  traffic for that slice goes to its old owner and is dropped.

### Added
- Cluster HA (CP-10, SC-7(5), POAM-017(b)): opt-in
  `cluster.steering.mode = "forward"`. A node that receives a subscriber
  whose port block is on another member sends the packet to that member
  instead of dropping it, so a failback, growth or a crash with three or more
  members no longer cuts such subscribers off. The default with HA stays
  `"drop"`; `"count"` is unchanged. Requirements, checked at start:
  - `[cluster.ha] enabled = true` and `nat64.paired_pooling = true` (the
    default);
  - `steer_prefix` in every `[[cluster.members]]` entry: a /96 of its own per
    member, outside `nat64_prefix` and `client_prefixes`, containing no
    `peer_addr`, listen or witness address or `icmp_source_v6`;
  - `translation.cluster_interfaces`, now also valid without
    `cross_node_hairpin` when a `steer_prefix` is set.

  Not checked at start: the operator routes each peer's /96 to that peer over
  the cluster network (the setup script only warns), and every node runs this
  version before the first one uses `forward`. Forwarded packets are neither
  encrypted nor authenticated between nodes, so the cluster network must be
  isolated and must not be the access network.
- Host policy for steering (SC-7, AC-4): with a `steer_prefix` and
  `cluster_interfaces`, in every mode, `plat-tun-setup.sh` routes the own
  prefix to the TUN and admits steered packets on the cluster interfaces
  only. `platd` refuses to start if those rules are missing or wider.
  `check-config --format env` prints `PLAT_STEER_PREFIX`, `PLAT_STEER_PEERS`,
  `PLAT_STEER_FORWARD` and `PLAT_IPV6_MTU`.
- Metrics (SI-4): `plat_cluster_steering_mode` (0 count, 1 drop, 2 forward),
  `plat_cluster_steer_forwarded_total`, `plat_cluster_steer_received_total`,
  `plat_cluster_steer_healed_total`, `plat_cluster_homes_unconfirmed_total`,
  `plat_cluster_dual_home_total`, and the drop reason `steer_loop` in
  `plat_drops_total` and the periodic counter records. With HA, `platd` logs
  the steering mode and all prefixes at start. `LOG_SCHEMA_VERSION` stays 8.

### Changed
- Cluster HA (CP-10, POAM-028): a TCP session hint is sent each time a
  session becomes established, also after a RST or on a reused 5-tuple, but
  at most once per about 61 s and session. Before, only the first
  establishment was hinted.
- Cluster HA, every steering mode: a node reports a slice snapshot as
  complete only after it has sent the subscriber homes due to that peer.
  `PROTO_VERSION` stays 2 and the message encoding is unchanged.

### Upgrade notes
- From v0.5.x with an unchanged configuration: one node at a time, waiting
  until the restarted node is in sync. No full stop. Every restart moves
  slices, so the known issue above can occur until all nodes use `forward`;
  use a maintenance window.
- To enable `forward`:
  1. Install this version on every node.
  2. On every node set `translation.cluster_interfaces` and every member's
     `steer_prefix`, and route each peer's /96 to it over the cluster
     network. Keep the mode, restart, and look for
     `plat-tun-setup: warning:` in the journal. Steps 1 and 2 can share a
     restart: v0.5.x never sends steered packets.
  3. When all nodes have done this, set `mode = "forward"` node by node.
- `translation.ipv6_mtu` must not exceed the MTU of the path between members.
  Larger packets get Packet Too Big from `platd`; if the path is smaller than
  `ipv6_mtu`, they are lost. Lowering it affects all IPv6 traffic.
- `forward` does not work with a host firewall that drops packets conntrack
  calls invalid on the forward path. The setup script warns about the
  nftables rules it can recognise.
- Mode and prefixes are not in the configuration digest, so nodes that
  disagree are not refused: compare `plat_cluster_steering_mode` and the
  start line between nodes.
- Alert on `plat_cluster_steer_forwarded_total` rising without
  `plat_cluster_steer_received_total` on the peers (broken path), and on any
  rise of `plat_cluster_dual_home_total` or, outside an upgrade,
  `plat_cluster_homes_unconfirmed_total`.
- Rollback: first set every node back to `drop`. Before installing v0.5.x,
  remove `steer_prefix`, and `cluster_interfaces` unless
  `cross_node_hairpin = true`; v0.5.x refuses to start with them.

### Documentation
- Three-VM cluster results for v0.5.1 (LINUX_VERIFICATION L19, L21): crash
  takeover and 50 leader crashes pass, failback and growth fail. The October
  F5/F12 flow figures are marked unreliable (the test router hashed per flow).
- README: source-only ECMP hash on Linux routers, and do not restart both
  nodes together.

### Tests
- `deploy/tests/cluster`: source-only ECMP hash and synchronised clocks on
  the bed, UDP push flows, per-subscriber results, an INVALID verdict on
  clock jumps; new `election-trials.sh` (three data members) and
  `steer-check.sh` (edge choice against block owner).
- `attrib-check.sh -t`: the clock allowance no longer reports a packet sent
  just before a block release as a violation.

### Fixed
- TCP (RFC 5382 REQ-5): a connection that reused the 5-tuple of one closed
  less than `timeouts.tcp_transitory_secs` (default 240 s) earlier kept the
  closed connection's timer and was cut off when it ran out, even while
  active. Affects every release since v0.2.0, with or without HA. A new SYN
  now starts a new connection (a deviation from the text of RFC 6146
  §3.5.2.2). Remaining case: a SYN reusing a connection that only one side
  has closed.
- `platd` could not start with `cross_node_hairpin = true` when the service
  itself had created `/etc/nftables.d`: the directory was not accessible to
  the `plat` account (`Permission denied` on `plat.nft.expected`). Reproduced
  on a build of the v0.5.1 tag. The setup script now adds search permission
  for others (`o+x`) to that directory, only when `platd` needs the file and
  cannot read it; the manual `chmod` is no longer needed.
- Shutdown (SC-5, AU-12): the revocation refresher checked for a stop only
  between passes, so with unreachable OCSP/CRL servers `platd` could wait
  for every due source in turn, with forwarding already down and
  `service_stop` not yet written. It now checks before each due source.
  A fetch in flight is not cancelled: shutdown can still wait up to its
  `timeout_ms` (`ocsp` or `crl`), or as long for a handshake thread
  fetching the same source.

## [0.5.1] - 2026-12-26

First published release of the 0.5 series; it contains everything listed
under 0.5.0. Upgrading a cluster from 0.4.x needs the full stop described in
the BREAKING entries there.

### Security
- `url` 2.5.8 → 2.5.9 (RUSTSEC-2026-0592, stack overflow in `Url::origin()`
  on nested `blob:` URLs; SI-2, RA-5). `url` reaches `platd` and
  `plat-xdp-loader` through hickory; no call to `Url::origin()` was found in
  this workspace or in the hickory crates used. v0.4.2 ships the same
  `url` 2.5.8.
- `serde_json` 1.0.154 → 1.0.157 (RUSTSEC-2026-0649, -0650, -0659);
  benchmarks only, not in the shipped binaries.
- Yanked versions replaced: `serde`, `serde_core`, `serde_derive` 1.0.230,
  `pin-project-lite` 0.2.19. `form_urlencoded` 1.2.3 follows `url`.

### Fixed
- The 0.5.0 leader-election entry said mixed-version clusters interoperate.
  That holds for the election change alone, not for the release: peer
  `PROTO_VERSION` 2 rules out mixed 0.4.x / 0.5.x clusters.

## [0.5.0] - 2026-11-17

Tagged but never published: the release build stopped at the dependency audit
(RUSTSEC-2026-0592), so no packages were signed. Use 0.5.1.

### Fixed
- Cluster HA (CP-10, POAM-028): a replication drain could send a session
  hint before its `BibCreate` without counting the drain as truncated.
  A ring stopped at a hint pushed after the drain read its cut left the
  records behind it, including a `BibCreate` whose hint had already been
  taken from another ring. The drain now repeats the round in that case
  (`ReplHub::drain_rounds`), so the backup no longer refuses such a hint
  `no_bib` or resyncs the slice.
- Port-block pool (SC-5): with several workers, a block allocation could
  fail as `port_exhausted` (no reserve-starved or paired-exhausted count)
  while free blocks remained, because another worker had popped the only
  round-robin queue entry for an address or slice and not yet pushed it
  back. The queue walk is now serialised (`Pool::scan`, lock order
  `scan` → address/slice → `avail`), in legacy and sliced mode.

### Changed
- Cluster HA (CP-10, SC-5, SC-7, POAM-028 (a) Partial): UDP session hints,
  opt-in. New value `cluster.ha.session_hints = "tcp_udp"` (default stays
  `"tcp"`; `"off"` and `"tcp"` unchanged) and keys
  `cluster.ha.udp_hint_after_secs` (1..=60, default 2, below
  `timeouts.udp_secs`) and `cluster.ha.udp_hints_per_sec` (1..=100000,
  default 2000 per worker), validated in every mode. A UDP session (QUIC
  included) is hinted once it has seen both directions and is at least
  `udp_hint_after_secs` old, then once per `udp_secs`; never per packet,
  rate-limited per worker. On takeover an adopter running `"tcp_udp"` under
  ADF/APDF restores them for `udp_secs` minus the hint's age, so
  inbound-first UDP keeps flowing and outbound keeps its IPv4 port; either
  side refreshes a restored session. A `"tcp"` adopter restores no UDP.
  With `[xdp]`, a UDP flow is mirrored to the fast path only after its hint
  (about 2–3 s on the slow path). Same peer messages with proto 17;
  `PROTO_VERSION` stays 2; no memory change. Metrics: `proto` label on
  `plat_cluster_session_hints_total`, `_refused_total` (`no_bib`),
  `_evicted_total`, `plat_cluster_sessions_restored_total` and
  `plat_cluster_session_restore_refused_total`; new
  `plat_cluster_udp_hints_deferred_total`;
  `plat_cluster_session_hints_enabled` is 2 for `"tcp_udp"`. No audit
  change (`LOG_SCHEMA_VERSION` stays 8). In-process tests only; the new VM
  flows (`flows.py --udp-push-flows`, `--dns-qps`) were not run. The hint
  bucket is shared by all subscribers on a worker (POAM-028).
- **BREAKING (cluster HA):** peer protocol `PROTO_VERSION` 2. A version-2
  node refuses version-1 peers (`HelloAck(Version)`, `cluster_peer_rejected`
  reason `version`); there is no version negotiation and mixed versions do
  not form a cluster. Upgrade procedure: stop `platd` on every member (and
  `platd witness`), upgrade every node, then start them; a cluster-wide
  restart loses every node's in-memory BIBs and sessions.
- **BREAKING (config):** with `[cluster.ha] enabled = true` and session
  hints on, `cluster.ha.tcp_adopt_secs` must be at least
  `timeouts.tcp_transitory_secs` (default 240) and at most 3600; `0` is
  refused. A config with `tcp_adopt_secs = 0` (or below the transitory
  timeout) must set `session_hints = "off"` or raise the value.
- Cluster HA (CP-10, SC-5, SC-7, POAM-028 Partial): TCP session hints. New
  `cluster.ha.session_hints = "off" | "tcp"` (default `"tcp"`; per node, not
  in the config digest). The slice owner replicates one hint per TCP
  connection when it first becomes ESTABLISHED, and snapshots carry the
  ESTABLISHED sessions (at most 4 remotes per BIB). On takeover the new
  owner restores them, checked against the destination policy and session
  caps, in state `Pickup` on the `tcp_adopt_secs` window: established flows
  accept inbound-first segments and reach TCP_EST when the IPv4 side speaks.
  After an in-sync, hinted adoption, un-hinted TCP state creation is
  refused except for FIN and BIBs whose hints were incomplete. A FIN pickup
  stays on the transitory timer until the IPv4 side speaks (`PickupFin`).
  UDP is not hinted with `"tcp"` (see `"tcp_udp"` above). `"off"` behaves
  as before. The memory requirement adds
  `SHADOW_HINT_BYTES` (112 B) per `nat64.max_sessions` with HA and hints on.
  New metrics `plat_cluster_session_hints_enabled`,
  `plat_cluster_session_hints_total{result}`,
  `plat_cluster_session_hints_refused_total{reason}`,
  `plat_cluster_session_hints_evicted_total`,
  `plat_cluster_session_hints_superseded_total`,
  `plat_cluster_repl_drains_truncated_total`,
  `plat_cluster_sessions_restored_total`,
  `plat_cluster_session_restore_refused_total{reason}`. No audit field or
  record (`LOG_SCHEMA_VERSION` stays 8). Hinted adoption is about 19 %
  slower (host measurement). In-process tests only; VM flows not re-run.

- Cluster HA (CP-10, SC-24, AU-12, POAM-048): releasing an Active slice
  (handover, lease lost, reassignment) is now a resumable cursor stepped on
  the cluster ctl thread with a 5 ms budget, alternating with adoption
  steps and heartbeats. The slice is Fenced at once and cannot be set
  Active or adopted until the release finishes; blocks return to the pool
  only after every release record is queued; `HandoverFence` is sent after
  the last step; a finished release leaves the slice Inactive (was Fenced).
  Under `refuse_new_bindings` the release pauses while the audit queue is
  full. At shutdown, release waits share the `shutdown_handover_ms` budget
  with the handover view wait; past it, refused records are counted lost
  (`audit_queue_overflow`). New metrics `plat_cluster_release_steps_total`,
  `plat_cluster_release_step_seconds_max`, `plat_cluster_releasing_slices`,
  `plat_cluster_release_audit_paused_total`,
  `plat_cluster_release_oldest_age_seconds`. No wire, config or log-schema
  change (`LOG_SCHEMA_VERSION` stays 8). Measured on one macOS host only:
  step p99 about 5 ms, tail up to 47 ms, heartbeat gap at most 112.5 ms
  while releasing at 4M BIBs.

- Cluster HA (CP-10, SC-24): faster election after a leader crash. A
  candidate retries on a short timer and yields to a lower member id at
  most once per term; a pre-candidate keeps re-soliciting pre-votes (empty
  grant set each round) until it wins or hears a leader; a new leader
  grants the first lease right away instead of waiting a heartbeat period;
  a member the new leader has not heard from is not re-added to the view;
  election jitter is now H/2. No wire, config, persisted-state or log-schema
  change (`LOG_SCHEMA_VERSION` stays 8). The election
  change itself needs no version match, but `PROTO_VERSION` 2 (above) rules
  out mixed-version clusters.
  POAM-007 (2) stays open (VM takeover trials not re-run).

- Cluster HA (CP-10, SC-5, POAM-047): takeover slice adoption is now a
  resumable cursor stepped on the cluster ctl thread with a 5 ms budget per
  step, interleaved with heartbeats. Replicated state is handed over in
  O(1) (`Replicator::detach`). One importing adoption runs at a time;
  regains with nothing to import run ahead. An adoption abandoned on lease
  loss, reassignment, handover or shutdown releases exactly the blocks it
  already logged (AU-12, AU-5); the slice ends Inactive and no
  HandoverDone/HandoverFence is sent for a slice that never served. On
  lease loss with no new owner the replicated state is kept for the regain.
  No wire, config or log-schema change (`LOG_SCHEMA_VERSION` stays 8);
  `bibs_adopted` keeps its meaning.

### Added
- Metrics `plat_cluster_adopt_steps_total`,
  `plat_cluster_adopt_step_seconds_max` (60 s window),
  `plat_cluster_adopting_slices` and
  `plat_cluster_adoptions_abandoned_total{reason="lease_lost|reassigned|handover|shutdown|epoch"}` (SI-4).
- Metrics `plat_cluster_election_rounds_total{result="won|timeout|yield"}`
  and `plat_cluster_heartbeats_expedited_total` (SI-4).
- `adopt_slice` criterion bench in `plat-nat64`, run by `make bench`.
- Simulator leader-crash bound tests (`leader_crash_bound_holds_across_topologies`
  and related) with `persist_delay` and `deliver_after_crash` knobs, off by
  default.
- POAM-047: slice adoption can stall the control loop on large slices
  (new, open).

### Fixed
- Large takeovers no longer stall heartbeats. On one macOS M2 Max host
  (2 members + witness, heartbeat 100 ms, lease 1 s, 2.56M BIBs) the
  longest heartbeat gap during takeover fell from 2.79 s (3 views, 16
  slices released, all Active after 3.9-4.5 s) to about 113 ms (1 view, 0
  released, all Active after 2.2-2.3 s); at 4M BIBs 113-115 ms, all Active
  after 2.8-3.1 s. Not measured on Linux VMs.

### Security
- POAM-047 (adoption stalls the control loop) closed.
- POAM-048 opened: releasing an Active slice still walks every block in
  one pass on the ctl thread.
- POAM-048 closed (chunked Active-slice release).

## [0.4.2] - 2026-11-10

### Fixed
- `usg-plat-verify` apt hook: a `.deb` that apt takes in place from a
  `file:` offline mirror (`docs/install-verify.md` §4) is now verified
  against the cached, cosign-verified `SHA256SUMS` for its tag, like one
  from the https repository. It was treated as a local `apt install ./x.deb`
  and looked for sums beside the package, so every mirror install of
  `platd` and `usg-plat-verify` was refused (found on the live v0.4.1
  offline install). Mirror roots come only from the `file:` URIs in
  `usg-plat.sources` and a `file:` `REPO_BASE` in `verify.conf`; each is
  normalised, refused on `.`/`..`, and must be root-only. Matching is on a
  directory boundary. Other local installs are unchanged.

## [0.4.1] - 2026-11-08

### Fixed
- `usg-plat-verify` now depends on `curl | wget` and `ca-certificates`
  (rpm: `curl`, `ca-certificates`). On a stock Debian or Ubuntu image
  without either client, `fetch-sums` cached no `SHA256SUMS`, and the gate
  refused `platd` (fail closed). Found on the live v0.4.0 install
  (LINUX_VERIFICATION L35); install case E22 checks the dependency.
- XDP object gate (`deploy/tests/xdp/obj-gate.py`) reads the Linux 7.3
  verifier statistics format (`stack depth max N` plus per-subprogram
  `stack D` lines) as well as the older `stack depth A+B`; it still fails
  closed when neither is present. The `xdp vm (latest)` jobs failed on
  7.3.3 without this.

## [0.4.0] - 2026-11-07

### Added
- POAM-044 (c), SI-7(15)/CM-14/SR-11: install-time signature gate
  `usg-plat-verify` (noarch `.deb`/`.rpm`, `deploy/verify/`). Through an
  apt `DPkg::Pre-Install-Pkgs` hook and a dnf4 plugin, it refuses `platd`
  and `usg-plat-verify` unless the package digest is in a `SHA256SUMS`
  whose cosign keyless bundle verifies offline against the pinned Sigstore
  trust root (`deploy/verify/trusted_root.sha256`) and the exact tag
  identity. Downgrades are refused unless `USG_PLAT_ALLOW_DOWNGRADE=1`.
  Refusals go to `authpriv.err`, `last-refusal` and an optional textfile
  metric. The package installs the apt source and pin (with the
  `usg-plat-pin-canary` check after every `apt-get update`) or the dnf repo
  (`includepkgs`) for https://192d-wing.github.io/usg-plat-packages/
  (metadata unsigned by design). Cosign 3.0.3 or later is installed by the
  operator and never bundled. `dpkg -i`, `rpm -U` and dnf5 are not
  gated. Operator guide: `docs/install-verify.md`. Tests: `make
  test-verify`; container install cases E00–E20 and real-cosign cases
  R00–R15 (`deploy/tests/verify/install/`, LINUX_VERIFICATION L34,
  arm64 only so far). Platd log schema unchanged (8).
- `usg-plat-verify` review round 1: every package path (apt archives, dnf
  cache, local) and its ancestors must be root-owned and not group/other
  writable, no symlinks, sticky `/tmp` refused (POSIX ACLs not inspected;
  stage local packages in e.g. `/root/pkgs`; install case E21);
  `USG_PLAT_VERIFY_*`/`TMPDIR` honoured only with `USG_PLAT_VERIFY_TEST=1`,
  otherwise unset and logged at `authpriv.warning`;
  `USG_PLAT_ALLOW_DOWNGRADE` logged at `authpriv.warning`; dnf plugin
  refusals counted (`refusals_total`, `.prom`); cosign accepted only on an
  exact `Verified OK` line; `verify.conf` and the trusted root must be
  root-only (exit 2); `selftest --dnf` accepts a `file:///` baseurl
  (POAM044-SEC-001/003/007/008).
- Publish: `platd` and `usg-plat-verify` byte-immutable in the tree;
  `usg-plat-pin-canary` matched by name/version/arch (other canary
  versions refused); push retried up to 3 times on non-fast-forward;
  `make ci-pins-check` (in `make check`) keeps container images
  digest-pinned with one digest per image (both Rocky 9 pins identical).
- `scripts/verify-release.sh --trusted-root FILE`: verify against a pinned
  `trusted_root.json` with no network.
- CI: `usg-plat-verify` + pin canary build job; `publish` (tag only,
  `release` environment, deploy key `PACKAGES_REPO_TOKEN`; re-verifies
  the release, then pushes the apt/dnf tree to `usg-plat-packages`;
  offline tarball `usg-plat-repo-<tag>.tar` as a workflow artifact, not
  in `SHA256SUMS`) and `publish-dry-run` (non-tag); `verify-install`
  (`ci.yml`, x86_64 and aarch64). The publish jobs have not run on GitHub yet.
- SEC-007, SI-4/SC-5: `plat_fragment_alias_skipped_total` counts fragment
  quote aliases not recorded because their set had no eligible way (ICMP
  errors quoting those fragments then go unmatched). Not a drop and not in
  `fragment_table_full`; `/metrics` only, log schema unchanged (8).

### Changed
- **Breaking (packaging):** `platd` now depends on `usg-plat-verify`
  (`.deb` `Depends: libc6 (>= 2.34), libgcc-s1, nftables, systemd,
  usg-plat-verify`; `.rpm` `Requires: usg-plat-verify`). Installing the
  `platd` package alone with `dpkg -i` / `rpm -i` fails: install
  `usg-plat-verify` first (`docs/install-verify.md`).
- Release assets grow from 11 to 15 files: the `usg-plat-verify` and
  `usg-plat-pin-canary` `.deb` and `.rpm`, all in `SHA256SUMS` and
  each with a cosign bundle.
- Packages install on EL9, Debian 12 and Ubuntu 22.04/24.04 (v0.3.0 needed
  glibc 2.38/2.39 and installed only on Ubuntu 24.04). The `packages` and
  `sbom-xdp` jobs build inside a Rocky Linux 9 container pinned by digest
  (glibc 2.34; `deploy/build/el9-build-deps.sh` installs CMake, Go, clang,
  dpkg-dev, rpm-build and Python 3.12 from the signed Rocky/EPEL repos and a
  sha256-pinned rustup-init). New gate `deploy/build/check-glibc-floor.sh`:
  no shipped ELF may need a `GLIBC_` version above 2.34, the `.deb` must
  depend on `libc6 (>= X)` with X <= 2.36, and the `.rpm` must not require
  `GLIBC_` above 2.34. The `.deb` now declares `Depends: libc6 (>= 2.34),
  libgcc-s1, nftables, systemd, usg-plat-verify` explicitly (`$auto` resolves nothing on
  an EL9 build host); the gate also fails on any other `NEEDED` library.
- CI keeps the shellcheck and bpf-linker release tarballs in `actions/cache`
  (`PLAT_TOOL_CACHE`, per job); cached copies are sha256-checked like a
  download, and one that fails is discarded and downloaded again. Release
  downloads retry for about a minute.
- CI `apt-get` calls time out a stalled mirror after 30 s and retry (5x)
  instead of hanging until the job timeout.
- CI installs shellcheck 0.11.0 from its sha256-pinned release tarball
  (`deploy/tests/install-shellcheck.sh`) instead of Ubuntu's 0.9.0, and
  `make check` checks the version: another version fails under `CI=true`
  and warns locally.

## [0.3.0] - 2026-11-05

### Added
- `deploy/tests/resolver/l33-resolver.sh`: LINUX_VERIFICATION L33, OCSP
  name resolution through `plat-dns` under the shipped systemd unit
  (dnsmasq, DNS blackhole, systemd-resolved stub, `/etc/hosts`, resolv.conf
  reload, seccomp). PASS 2026-11-04 on Ubuntu 24.04 / 6.8 aarch64. An nft
  output-hook drop of port 53 fails lookups at once with `reason="error"`
  (netfilter `EPERM`), not `timeout`.

### Changed
- CI: the `xdp vm` job keeps snapshot.debian.org downloads (the 6.6 test
  kernel) in `actions/cache` through `fetch-kernel.sh`'s new
  `XDP_FETCH_CACHE`; cached files are re-verified (gpgv, Release, Packages,
  `kernels.conf` pin) on every use. snapshot.debian.org 503/504 outages no
  longer fail the job once the cache is warm.
- POAM-025 (a), SC-5: OCSP/CRL host names are now resolved by a built-in
  hickory-resolver 0.26.3 (plain UDP/TCP DNS; no TLS/DoH/DNSSEC features, no
  ring) on one `plat-dns` thread with a tokio current_thread runtime. It
  replaces the getaddrinfo helper threads. Lookups are really cancelled at
  the per-chain deadline. Bounds: a 64-job queue, 32 concurrent lookups, one
  per host name, and a 256-response cache with TTLs capped at 300 s
  (positive) and 60 s (negative). AAAA and A are both queried and IPv6 is
  tried first.
- New `[tls.revocation.resolver]` (`nameservers` up to 3 IP[:port],
  `timeout_ms` 200..=5000, `use_hosts_file`). It is allowed only under
  `[tls.revocation]`, and `check-config` prints it. Without it,
  `/etc/resolv.conf` is used and re-read when it changes; a file that no
  longer parses keeps the last good configuration.
- **Behaviour change (POAM-045):** nsswitch is no longer consulted, and
  there is no getaddrinfo fallback. Names served only by sss, mdns,
  nss-resolve, LDAP/NIS or myhostname no longer resolve; these fetches fail
  closed. The systemd-resolved stub (127.0.0.53) and `/etc/hosts` still
  work.
- Metrics: `plat_revocation_resolve_failures_total` gains `reason="error"`.
- Supply chain: new dependencies `hickory-resolver`, `tokio` and
  `resolv-conf`. `chacha20` (through `rand` 0.10 `std_rng`) now ships, as a
  non-crypto RNG for DNS query IDs and source ports only, outside the FIPS
  boundary (user decision; `crypto-allow.toml`, CBOM `lib/chacha20`,
  CRYPTO_INVENTORY).

### Removed (breaking for dashboards and alerts)
- Gauge `plat_revocation_resolver_threads`. Alerts on it stop firing
  silently (absent series). Replacements:
  - `plat_revocation_resolver_inflight` (lookups holding a slot, max 32)
  - `plat_revocation_resolver_queued` (jobs queued, max 64)

  Suggested alert:
  `plat_revocation_resolver_inflight >= 32 or plat_revocation_resolver_queued >= 48 or increase(plat_revocation_resolve_failures_total{reason="saturated"}[5m]) > 0`.

### Fixed
- SC-5, RFC 6146 §3.4: a full fragment-table set no longer lets a load
  bucket (randomly keyed source group; colliding sources share one) evict
  another bucket's pass-through or poisoned entry unless that bucket holds
  strictly more live entries (own-bucket entries and pass-through or
  poisoned quote aliases excepted); otherwise the insert is refused
  (`fragment_table_full`, which counts both evictions and refusals).
  Quote aliases (`Sent4`/`Sent6`, not charged to any source) now only
  replace other aliases and can no longer evict any bucketed entry.
  Previously a heavier flooding source, or one completing many
  datagrams, could push out a lighter source's entries. New bench
  `nat64/frag_full_set_insert_{evict,refuse}`. Flaky `frag` unit tests fixed (sources chosen in
  distinct load buckets, ids in sets with a free way).
- POAM-025 (a), SC-5: the OCSP/CRL fetcher no longer resolves host names
  without a timeout. IP literals skip resolution; other names resolve on a
  `plat-dns` helper thread waited on only until the per-chain revocation
  deadline (`Timeout`, normal failure policy). At most 8 helper threads
  exist process-wide, one per host name; when full, a fetch fails at once
  (`reason="saturated"`; many distinct slow names can still fill the cap,
  fail closed - alert on it, prefer IP literals or a local caching
  resolver). New metrics
  `plat_revocation_resolve_failures_total{reason}` and
  `plat_revocation_resolver_threads`. POAM-025 (b) and (c) stay open.

## [0.2.1] - 2026-11-03

First published release. Same code as 0.2.0, whose tag run signed every
file but published nothing.

### Fixed
- `packages.yml` `release` job: the self-verify step had no `GH_TOKEN`, so
  `gh attestation verify` in `scripts/verify-release.sh` exited 4 and the
  GitHub Release was never created (v0.2.0 run 41740651420; cosign
  verification of all 11 files and `SHA256SUMS` had passed). The step now
  gets `GH_TOKEN: ${{ github.token }}`.

### Changed
- Workspace version 0.2.0 -> 0.2.1.

## [0.2.0] - 2026-11-03

First tagged release (signed by the v0.2.0 tag run, not published).

### Release signing (SI-7, SR-4, SR-11, CM-14)

#### Added
- `packages.yml` `release` job, on `v*` tags only: collects the .deb/.rpm,
  SBOMs, CBOM and eBPF object hashes, writes `SHA256SUMS`, signs it and each
  file with Sigstore cosign keyless (GitHub Actions OIDC, public Rekor log;
  `<file>.sigstore.json` bundles), adds GitHub build provenance attestations
  and publishes a GitHub Release. Fails if the tag differs from the workspace
  version. Pushes, PRs and dispatch runs neither sign nor publish.
- cosign v3.1.4 installed by pinned version and SHA-256; new actions
  (`download-artifact`, `attest-build-provenance`) pinned by commit SHA;
  `id-token`/`contents`/`attestations: write` granted only to `release`.
- `scripts/verify-release.sh` / `make verify-release DIR=.. TAG=..`: checks
  every bundle against the exact identity `packages.yml@refs/tags/<tag>` and
  issuer `https://token.actions.githubusercontent.com` (needs cosign v3.0.3
  or later, checked), and the provenance attestations when `gh` is present.
- Release collection fails on a file-name collision or an unexpected file
  count (11); tag builds do not restore the rust-cache from `main`.

#### Security / compliance
- Untested until the first tag runs. Depends on public Sigstore (Fulcio,
  Rekor). apt/dnf repository metadata is not signed and nothing enforces
  signatures at install (POAM-044). `v*` tags protected by ruleset 26491202.
- No config-schema or log-schema change (`LOG_SCHEMA_VERSION` stays 8).

### SBOM and CBOM in CI (CM-8, SR-3, SR-4, RA-5); version 0.2.0

#### Added
- CycloneDX 1.5 JSON SBOM of `platd` and `plat-xdp-loader` per architecture
  (`make sbom`, `make sbom XDP=1` with the eBPF object as a nested component),
  cross-checked against `cargo metadata` and the embedded dependency data.
  Deterministic: timestamp from `SOURCE_DATE_EPOCH` (or commit time),
  `serialNumber` is a UUIDv5 of (commit, triple, variant, tool).
- Cryptography Bill of Materials `docs/compliance/cbom.cdx.json` with drift
  checks: T1 in `make test` (`plat-tls/tests/cbom.rs`), T2 the cargo-deny
  crypto `deny`/`wrappers` list, T3-T5 and the negative drift cases
  (`test_drift_negative.py`) in `make cbom-check`.
- Shipped binaries built with `cargo auditable`; CI runs `cargo audit bin`
  on dist binaries and on the binaries extracted from the .deb/.rpm.
- .deb/.rpm install `/usr/share/doc/platd/sbom.cdx.json` and
  `/usr/share/doc/platd/cbom.cdx.json`; both are also workflow artifacts.
- New `sbom-xdp` job (x86_64, aarch64) in `packages.yml`.
- `deploy/tests/supply-chain/install-cargo-tools.sh`: installs cargo tools
  pinned by version and `.crate` SHA-256.
- Control-plane TLS handshake cost bench (`plat-tls` bench `handshake`).

#### Changed
- **Behaviour change (SEC-001):** the TLS signature-verification set is now
  limited to ECDSA P-256/P-384 and RSA (PSS and PKCS#1, SHA-256/384/512),
  the set the OCSP/CRL verifier supports. Certificates or CertificateVerify
  signatures using **ML-DSA, Ed25519 or ECDSA P-521** are now refused on
  syslog TLS, mTLS management and the cluster peer channel (POAM-041).
  Reissue any such certificates before upgrading.
- `deny.toml` refuses second crypto providers and pure-Rust primitive crates;
  allowed crypto crates are restricted to listed parents.
- **New packaging prerequisites:** `make deb`/`make rpm` now build the SBOM
  first and need cargo-cyclonedx 0.5.9 and cargo-auditable 0.7.7 (install
  with `deploy/tests/supply-chain/install-cargo-tools.sh`).
- Workspace version 0.1.0 -> 0.2.0 (minor: package contents, packaging
  prerequisites and accepted certificate algorithms change).

#### Security / compliance
- SI-7 gap narrowed: SBOM now produced in CI (signed on tags, see above).
- No config-schema or log-schema change (`LOG_SCHEMA_VERSION` stays 8; no
  SIEM parser action).

### XDP Linux verification (branch `test/xdp-linux-verification`)

- `deploy/tests/xdp/e2e.sh`: new cases `frag_needed_revalidate`,
  `deadman_stop` and `deadman_kill9` (LINUX_VERIFICATION L29),
  `capture_compare` (fast path vs a TUN-only `platd`, receiver frames
  byte-equal except the IPv4 ID / header checksum when DF = 0) and, with
  `E2E_MAPFULL=1`, `map_full` (L32); `auto_restart_reattach` under the
  units also times the SIGKILL stop.
- `deploy/tests/xdp/e2e.sh`: captures use `tcpdump --immediate-mode`, and
  `frag_needed_revalidate` waits for the Packet Too Big before stopping
  the capture (its two intermittent failures were tcpdump dropping the
  packet from an unretired TPACKET_V3 block on SIGTERM; 20 of 20 runs pass).
- `deploy/tests/cluster/xdp-setup.sh` and `f14-xdp-fence-takeover.sh`
  (L30): the fast path on both HA nodes, crash takeover and failback by
  handover with SLICE map, audit and edge-capture checks; `lib.sh`
  `gen_config` appends `[xdp]` when `PLAT_XDP=1`.
- Results (aarch64 Lima VMs, 2026-11-03): L30, L32 and L29 PASS.
- Fixed (L29, AU-12): a `kill -STOP` (or any freeze or starvation) of
  `platd` ran the XDP dead-man deadline out with no `xdp_fastpath_state`
  record. `plat-xdp-ctl` now reports a deadline it missed on its next
  beat as `heartbeat_stalled` then `heartbeat_resumed` and counts the
  stall (`plat_xdp_heartbeat_stalls_total`); no schema change.
  `deadman_stop` fails without both records.

### TCP simultaneous open (branch `fix/poam-008-simultaneous-open`, closes POAM-008)

- RFC 6146 §3.5.2.2: an unsolicited inbound IPv4 SYN (no ACK/RST,
  unfragmented, not hairpinned) to a **bound** pool port that
  address-dependent or address-and-port-dependent filtering refuses is now
  held for `held_syn_secs` (TCP_INCOMING_SYN, default 6 s) instead of
  dropped. If the subscriber sends a SYN to the same remote in that window,
  the session opens ESTABLISHED (TCP_EST); the stored SYN is discarded. A
  held SYN is never forwarded, never opens the filter, is not a session (no
  session quota, no replication) and never keeps its BIB alive. It creates
  no BIB, port block, session or audit record. SYNs to unbound ports stay a
  silent drop (RFC security-policy clause). Held SYNs live in the shared
  `bib4` shard of their BIB (no new lock), so the inbound and outbound SYN
  may arrive on different workers.
- One slot per remote address per BIB: a repeat SYN from the same address
  and port is a duplicate, and one from another port of that address is
  refused (`held_syn_limit`) while the slot is live. An expired, unswept
  slot is reused in place; if `held_syn_unreachable` is on, the old SYN's
  expiry ICMP is sent at reuse. SYN+FIN
  is never held. A BIB's held-SYN array is freed when its last slot
  clears, so arrays never exceed `max_held_syns`.
- New `[nat64]` keys (additive): `tcp_simultaneous_open` (default `true`),
  `max_held_syns` (default 16384, 0..=1048576, 0 disables),
  `max_held_syns_per_bib` (default 4, 1..=8), `held_syn_secs` (default 6,
  6..=60), `held_syn_unreachable` (default `false`: ICMPv4 Port Unreachable
  for an expired held SYN, rate-limited by
  `translation.icmp_errors_per_sec`, only from an Active owned slice;
  requires `tcp_simultaneous_open`). No effect under endpoint-independent
  filtering (`check-config` warns).
- `check-config` prints the worst-case held-SYN memory, which is also part
  of the start-up memory requirement (`memory::required_bytes`).
- Metrics: drop reason `held_syn_limit`; counters `tcp_syn_held`,
  `tcp_syn_held_dup`, `tcp_syn_held_matched` (per worker),
  `plat_tcp_syn_held_expired_total`, `plat_held_syn_icmp_lost_total`; gauge
  `plat_held_syns`. `Nat64::housekeep` now returns the number of packets it
  placed in `WorkerCtx::fragments` (the worker transmits them).
- **Behaviour change (default on):** with the defaults, such a SYN is
  counted `tcp_syn_held` instead of `filtered`; dashboards/alerts keyed on
  `filtered` under ADF/APDF will see that count drop. Set
  `tcp_simultaneous_open = false` for the previous behaviour.
- **Memory:** the start-up memory gate grows by the worst-case held-SYN
  memory (about 4.46 MB at defaults); `MemoryMax=8G` in `platd.service`
  is unaffected.
- **Reflector note:** enabling `held_syn_unreachable` makes the node a
  delayed, rate-limited ICMP reflector toward the (possibly spoofed) SYN
  source; it stays off by default. SIEM schema unchanged (7): `held_syn_limit` is a
  new `plat.counter.name` value only.

### RFC 6888 citation fixes (branch `fix/rfc6888-req12-citations`)

Documentation and comments only; no behaviour or schema change.

- RFC 6888 REQ-12 is "SHOULD NOT log destination addresses or ports", not
  port-block logging. The released-block cool-down now cites REQ-8 (120 s
  hold before reallocation); port-block logging cites §4 and REQ-14 with
  RFC 7422. `RFC_COMPLIANCE.md` gains REQ-8 (Partial) and REQ-12 rows; REQ-12
  is met by construction (no translation record carries a destination).
- New POAM-036: REQ-8's configurable maximum number of ports in cool-down
  is not implemented.

### Pool sizing guidance

- When the pool cannot give every subscriber one block, `platd check-config`
  adds `hint:` lines naming smaller uniform layouts with the same maximum
  ports per subscriber (e.g. 128 x 16 instead of 512 x 4: 129 024 instead of
  32 256 one-block subscribers per /24) and their port randomness. New
  `Nat64Config::capacity_with` helper.
- With HA on, `check-config` warns when `port_block_size x
  cluster.ha.reserve_ahead_blocks` is below 4 096 ports (the default
  512 x 8). Warning only; exit codes, defaults, config schema and SIEM schema
  are unchanged.
- `docs/performance.md` "Port-block sizing" and the example config explain
  the 512 x 4 / 256 x 8 / 128 x 16 trade-offs. New criterion group
  `nat64_block_layout` (new-flow churn, 512 x 4 against 128 x 16).

### Pool capacity report

- `platd check-config` prints the port-block capacity of this node's share
  of the pool (blocks per address, total blocks, subscribers served at 1
  block and at `nat64.max_blocks_per_subscriber`) and a `WARNING` when it is
  below `nat64.max_subscribers`. Exit codes are unchanged. The shipped
  example config triggers the warning (a /24 serves 32 256 one-block
  subscribers, `max_subscribers` is 1 000 000).

### Memory sizing checked against the config (branch `fix/poams-021-018-012`)

Closes POAM-021. SIEM schema unchanged.

- `platd check-config` prints the memory the configuration needs
  (sessions × 800 B + audit queue × 64 B + fragment memory per worker +
  HA replication rings + table shard headers + 256 MiB); `--format env` adds
  `PLAT_MEMORY_REQUIRED_BYTES`. The text format warns when the installed
  unit's (or `--unit <file>`'s) `MemoryMax` is lower.
- **Behaviour change:** `platd run` on Linux refuses to start when that
  requirement exceeds its cgroup v2 `memory.max` or 90 % of RAM, or when RAM
  cannot be determined. Raise `MemoryMax` or lower the limits.

### UDP syslog batching (POAM-018, branch `fix/poams-021-018-012`)

- On Linux, UDP syslog sends each sender-thread batch with `sendmmsg`
  (up to 64 datagrams per call) instead of one `send` per record. Still one
  record per datagram (RFC 5426) and in order; partial sends resume; loss
  counting and audit records are unchanged. Measured on Linux loopback:
  about 580 k records/s per destination, from about 310–360 k. New bench
  `audit_logger/udp_e2e_100k`. POAM-018 closed.

### Incremental sweeper (branch `fix/poams-021-018-012`)

Closes POAM-012. SIEM schema unchanged.

- The sweeper skips shards with nothing due (per-shard expiry hints, no lock
  taken), holds a shard lock for a target of about 15 µs per chunk (resuming
  from a key snapshot; a soft bound, see `SWEEP_HOLD`), and each pass is budgeted to half of
  `dataplane.sweep_interval_ms`, resuming where it stopped. At 4 M sessions
  an idle pass drops from 44–90 ms to about 0.02 ms and the worker refresh
  p99.99 during passes from 58–469 µs to 6–17 µs (Lima VM). A pass with
  everything due is up to 1.3× slower.
- `bib4` uses 16 × `nat64.table_shards` shards (at most 65 536).

### Review fixes for POAM-021/018/012 (branch `fix/poams-021-018-012`)

- Memory gate: inside a cgroup namespace (`/proc/self/cgroup` is `0::/`)
  the namespace root's `memory.max` is now read (the container limit was
  missed); a `..` component in the cgroup path refuses the start. The
  requirement now includes the table shard headers (128 B each; `bib4` has
  16 × `table_shards`, up to 8 MiB).
- Sweeper: a removal between two key-snapshot holds is detected by a
  per-shard removal counter (a remove plus an insert left length and
  capacity unchanged and could skip a key); an interrupted shard walk
  resumes next pass where it stopped instead of re-walking its first hold,
  so churn cannot starve a shard's tail.
- New counter `plat_sweep_resumed_total`. `SweepStats` gains
  `shards_skipped`, `shards_visited`, `holds`, `long_holds`, `max_hold_ns`
  and `complete`; new `State::sweep_budget`, `State::set_sweep_chunk`.

### Review fixes for POAM-020/024/013 (branch `fix/poams-020-024-013`)

- The cluster configuration digest now also covers
  `translation.cross_node_hairpin`, `nat64.aggregate_prefix_len` and
  `nat64.max_subscribers_per_aggregate` (`cluster_interfaces` is node-local
  and not hashed). **The digest value changes**: a mixed-version cluster
  reports `digest_mismatch` until every member runs this version.
- The cross-node hairpin start gate is stricter: the
  `plat-pool-source-guard` rule must cover every `nat64.pool` CIDR and come
  before any rule that accepts IPv4.
- Cross-node hairpin off by default is documented as RFC deviation 11
  (RFC 4787 REQ-9, RFC 6146 §3.8); pool-source refusal is a silent BCP 38
  drop (deviation 12).

### Audit free-space threshold on by default (branch `fix/poam-020`)

Closes POAM-020. SIEM schema unchanged.

#### Breaking

- `audit.file.min_free_bytes` must be at least 1048576; an explicit `0`
  (formerly "disabled") fails validation. When `[audit.file]` omits it, it
  defaults to max(2 × `max_bytes`, 1 GiB) instead of 0.

#### Changed

- `check-config` (text) prints `audit file min_free_bytes: <n> (AU-5(1))`.

#### Compliance

- AU-5(1) and the FAU_STG.4 row are Implemented; CM-6 secure default
  caveat removed. Tests: `config_edges.rs::audit_edges`,
  `qa_check_config.rs::exit_codes_basic`.

### Spoofed pool sources (branch `fix/poam-024`)

Narrows POAM-024. SIEM schema unchanged.

#### Breaking

- Wire IPv4 packets whose source is inside `nat64.pool` (any node's slice)
  are now refused (`src_not_allowed`) by default, and the host forward
  policy drops them (`plat-pool-source-guard`). Clusters that rely on
  cross-node hairpinning must set `translation.cross_node_hairpin = true`
  and `translation.cluster_interfaces`.

#### Added

- `translation.cross_node_hairpin` (default `false`) and
  `translation.cluster_interfaces` (required with it, at most 16). With the
  switch on, `plat-tun-setup.sh` drops pool sources arriving on any other
  interface, and platd refuses to start unless that rule is in the
  installed-table snapshot (`/etc/nftables.d/plat.nft.expected`).
- `check-config --format env`: `PLAT_CROSS_NODE_HAIRPIN`,
  `PLAT_CLUSTER_IFACES`.

### Per-aggregate subscriber limit (branch `fix/poam-013`)

Closes POAM-013. SIEM schema unchanged (7): no field changes; new
`event.reason` value and drop reason only.

- Added `nat64.aggregate_prefix_len` (32..=`subscriber_prefix_len`, default
  56) and `nat64.max_subscribers_per_aggregate` (1..=2^24,
  default 256). A new subscriber whose aggregate is full is refused before
  any subscriber entry or port block is created: drop reason
  `aggregate_subscriber_limit`, `nat_resource_limit` record with
  `event.reason = "aggregate_subscriber_limit"` and the aggregate prefix as
  `plat.subscriber.prefix`, ICMPv6 Unreachable 1/3 like the other mapping
  limits. Counts follow the sweeper, adoption and handover release.
- Breaking: a config with `subscriber_prefix_len` below 56 fails validation
  until `aggregate_prefix_len` is set.

### Protocol completeness (branch `feat/protocol-completeness`)

Stacked on `feat/cluster-ha`. Closes POAM-001, POAM-002, POAM-011 and
POAM-023; adds POAM-034 and POAM-035. SIEM schema unchanged (7): new drop
reasons and counters only.

#### Breaking

- `translation.icmp_errors_per_sec` must be `0` or at least `4` (a quarter
  of the per-worker bucket is reserved for Packet Too Big / Fragmentation
  Needed). Configs with 1–3 fail validation.
- `translation.send_source_route_failed` defaults to `false`: source-routed
  IPv4 stays a silent `source_route` drop unless enabled.
- Behaviour: TTL / Hop Limit ≤ 1 packets now get ICMP Time Exceeded; an
  inbound TTL 1 packet that the inbound filter refuses is now counted
  `no_binding` / `filtered` instead of `hop_limit`. Non-first fragments are
  translated instead of dropped as `fragment`.

#### Added

- Fragment handling (RFC 6146 §3.4, RFC 7915): per-worker preallocated
  fragment table (`crates/plat-nat64/src/frag.rs`), out-of-order hold
  buffer, reassembly of fragmented ICMP echo, ICMP errors and zero-checksum
  IPv4 UDP only; RFC 5722 overlap detection (also IPv4), RFC 7112 / RFC 1858
  tiny-fragment checks, per-source caps, per-fragment slice checks; ICMP
  errors quoting fragments we sent are translated.
- Config `[translation.fragments]`: `max_entries`, `timeout_ms`,
  `max_fragments_per_datagram`, `max_buffered_fragments`,
  `buffer_slot_bytes`, `reassembly_slots`, `max_reassembly_bytes`,
  `udp_zero_checksum` (`"reassemble"` default, or `"drop"`); `check-config`
  prints the fragment memory per worker (ceiling 64 MiB).
- Locally generated ICMP errors (RFC 7915 §4.4/§5.4, RFC 6146 §3.5): Time
  Exceeded both directions, ICMPv6 Destination Unreachable when a limit
  refuses a mapping, Parameter Problem for an active Routing header,
  opt-in inbound Unreachable (3/1, 3/13) and Source Route Failed (3/5), IPv4
  fragmentation of ≤ 1280-byte IPv6 packets above `ipv4_mtu`. Keys
  `translation.send_time_exceeded`, `send_unreachable`, `send_param_problem`
  (default `true`), `send_inbound_unreachable`, `send_source_route_failed`
  (default `false`), and optional `translation.icmp_source_v6`.
- IPv4 Identification per RFC 7739 §5.3 (`crates/plat-nat64/src/ident.rs`):
  randomized per-worker counter table, one fresh ID per fragmented IPv6
  datagram.
- Drop reasons `fragment_timeout`, `fragment_overlap`, `fragment_tiny`,
  `fragment_too_many`, `fragment_table_full`, `fragment_buffer_full`,
  `reassembly_full`, `reassembly_too_big`, `fragment_unmatched`,
  `icmp_quote_unmatched`; counters `fragments_in_v6`, `fragments_in_v4`,
  `fragments_forwarded`, `fragments_buffered`, `datagrams_reassembled`,
  `fragmented_v6_to_v4`, `icmp_time_exceeded_sent`,
  `icmp_unreachable_sent`, `icmp_param_problem_sent`; gauge
  `plat_fragment_entries`.
- `make ir`: hot-path instructions per packet with cachegrind (Linux,
  `crates/plat-nat64/examples/ir.rs`).

#### Changed

- Fragmentation Needed is decided before the inbound session update and
  sent only when the read-only filter admits the packet (POAM-023); inbound
  Time Exceeded and Source Route Failed are gated the same way.
- Engine API: `Nat64::new_worker`, `Nat64::housekeep`, `Verdict::Consumed`
  (held fragment); `platd` workers run housekeeping every 64 packets and on
  an idle receive.

#### Compliance

- POAM-001, POAM-002 (with documented deviations), POAM-011 and POAM-023
  closed; POAM-034 (stale fragment mapping within `timeout_ms`, AU-10/AU-12
  attribution risk) and POAM-035 (per-worker fragment state; not observed on
  Linux multiqueue TUN, LINUX_VERIFICATION L24) added. Deviations listed in
  `docs/compliance/RFC_COMPLIANCE.md` "Protocol deviations".
- Hot path (cachegrind, `plat-linux`): v6→v4 1107 → 1126 instructions per
  packet (+1.7%), v4→v6 940 → 925 (−1.6%), measured after fix round 1.

### Cluster high availability (branch `feat/cluster-ha`)

HA is off unless `[cluster.ha] enabled = true`. The peer wire protocol is
unreleased and unversioned across builds: **all members and the witness must
run the same build.** Linux three-VM items L19–L23 are not fully re-run.

#### Breaking

- SIEM schema **6 → 7** (`plat_audit::LOG_SCHEMA_VERSION = 7`). SIEM parser
  owners must update: new `cluster_*` records and `service_start` fields
  `cluster.mode`, `cluster.config_digest`, owned slices. See
  `docs/compliance/SIEM_LOGGING.md`.
- Released port blocks now cool down for `nat64.block_cooldown_secs`
  (default 120, range 120..=3600) before reuse (POAM-010 closed).

#### Added

- `plat-cluster`: `membership` (leases, quorum, leader election), `view`,
  `slices` (fixed /28 slices, weighted rendezvous), `codec` (peer wire
  format), `digest` (config digest); simulation tests `tests/sim.rs`.
- `plat-nat64::repl` (export/import of blocks, BIBs, subscriber directory),
  TCP pickup window for adopted BIBs; `plat-io::cred` (socket peer
  credentials); `plat-tls` peer (mutual, serverAuth+clientAuth) configs;
  `services/platd/src/cluster/` (control, replicator, peer channel).
- Config: `[cluster] partition = "contiguous"|"slices"` and slice settings,
  `[cluster.members]`, `[cluster.ha]` (lease, heartbeat, auto_failover,
  failback, `tcp_adopt_secs`, ring sizes, `tls`), `[cluster.steering]`
  (`mode = "drop"|"count"`; `forward` rejected), `nat64.block_cooldown_secs`.
- Audit records: `cluster_view_change`, `cluster_member_state`,
  `cluster_slice_acquire`, `cluster_slice_release` (incl. handover),
  `nat_port_block_adopt`, `cluster_peer_server`, `cluster_peer_client`,
  `cluster_peer_rejected`, `cluster_peer_suppressed`,
  `cluster_replication_gap`, `cluster_hook`, `cluster_operator_command`.
- Drop reasons `wrong_node`, `cluster_fenced`, `missteered`.
- Metrics: `plat_cluster_{epoch,leader,lease_remaining_ms,slices,peer_up,
  peer_rejected_total,handovers_total,takeovers_total,resync_total,
  repl_events_total,repl_dropped_total,repl_lag_records,
  repl_ack_timeouts_total,directory_entries,hook_failures_total,
  state_persist_failures_total,steer_missteered_total}`,
  `plat_pool_{blocks_free,blocks_total,releases_deferred_total,
  paired_exhausted_total}`, `cluster_reserve_starved`; mgmt `/cluster`.
- CLI: `platd witness`, `platd cluster status`, `platd cluster takeover
  [--force]`, `platd cluster restore` (operator socket `state_dir/ctl.sock`,
  root or daemon uid only).
- Deploy: `deploy/hooks/frr-{announce,withdraw}.sh`,
  `deploy/systemd/plat-v6-announce.sh` with
  `platd.service.d.example/v6-announce.conf` and
  `frr.service.d.example/plat-v6-announce.conf`; `PLAT_V6_MODE` /
  `PLAT_V4_POOL` in `plat-tun-setup.sh`; Lima `deploy/lima/*.yaml`;
  cluster test bed `deploy/tests/cluster/` (F1–F13, takeover trials).
- Dependencies: `rustix` (workspace, `event`/`net`/`process`) and `libc`
  (`plat-io`, peer credentials). Both MIT/Apache-2.0; `cargo deny` clean.

#### Compliance

- POAM-010 closed; POAM-007 Partial; POAM-017 split (a) open, (b) partial,
  (c) closed with HA; new POAM-028 to POAM-033.

### Documentation: Linux TUN throughput (branch `perf/linux-throughput`)

- README "Measured performance" and ARCHITECTURE.md: indicative Linux TUN
  numbers (Lima VM on Apple M2 Max, virtio, main @a080417): about
  0.45–0.62 Mpps per worker, 1→2 workers about 1.75×, 4 workers
  generator-bound at 1.05–1.60 Mpps, v4→v6 return path, CPU split kernel 86% /
  engine+xlat about 10% / locks about 0.7%. Validate on bare metal before sizing.
- POA&M: POAM-015 downgraded to "Risk accepted pending AF_XDP" with
  re-check trigger; POAM-016 evidence and options added (still Open).
  NIST SC-5(2) row cites the measurement. No code changes.

### Linux validation (branch `fix/linux-validation`)

Found by running `docs/compliance/LINUX_VERIFICATION.md` on Ubuntu 24.04.5
aarch64 / systemd 255 (2026-10-29); results recorded there.

#### Breaking / deploy changes (upgrade steps in README)

- `platd.service` no longer uses `LogsDirectory=`/`LogsDirectoryMode=`.
  `/var/log/plat` comes from the new tmpfiles.d entry
  `deploy/systemd/plat.tmpfiles.conf` (install as
  `/usr/lib/tmpfiles.d/plat.conf`): `d /var/log/plat 2750 plat plat-log`.
  The directory must exist before the first start (`systemd-tmpfiles
  --create`), otherwise the start fails with `226/NAMESPACE`.
- New system group `plat-log`: audit files are `-rw-r----- plat:plat-log`
  in a setgid 2750 directory. Log shippers and `verify-log` operators join
  `plat-log` (replaces the ACL guidance); the setup script re-groups existing
  files (bounded depth, `-xdev`, `plat`-owned regular files with one link).
- nftables: the forward policy is written to `/etc/nftables.d/plat.nft`
  and `include "/etc/nftables.d/*.nft"` is added once to
  `/etc/nftables.conf` (an older exact `plat.nft` include is replaced), so
  reload/restart of `nftables.service` restores it. Snapshot
  `/etc/nftables.d/plat.nft.expected`.
- New units `plat-fwguard.service` / `plat-fwguard.timer` (every 2 s, enable
  on its own) and drop-in `nftables.service.d/plat-fwguard.conf`: disable
  IPv4/IPv6 forwarding when `table inet plat` is missing or modified (fail
  closed; journal message). Residual window for direct `nft` changes:
  POAM-019.
- `platd verify-log` exit code **3** for a recovery gap after a damaged
  start, and new flag `--allow-recovery`; `--allow-gap` does not cover it.
  Scripts that treat any non-zero exit as failure are unaffected; scripts
  that expect only 0/1/2 must handle 3.
- Unit: `Wants=`/`After=time-sync.target` only (no
  `systemd-time-wait-sync.service`; enable `chrony-wait.service` or
  `systemd-time-wait-sync.service` to match the time daemon);
  `StartLimitIntervalSec=60`, `StartLimitBurst=5`; `RemoveIPC=yes`,
  `ProcSubset=pid`; `MemoryMax` sizing comment now 800 B/session.

#### Fixed (Linux validation)

- `plat-tun-setup.sh` failed on every start because it rejected the
  `PLAT_FIPS` / `PLAT_MGMT_TLS` keys of `check-config --format env`; it now
  requires `PLAT_*=` lines and ignores unused keys.
- Setup script removes every route on the TUN, of any protocol (was only
  `proto boot`), and verifies all main-table routes.
- Test-hook environment variables of the deploy scripts are honoured only
  with `PLAT_TEST_MODE=1`.
- Audit file: a failed batch write (short write, ENOSPC) is cut back to the
  last durable checkpoint, so no torn record or record outside the chain
  remains; a failed cut-back is reported (`truncate_failed`).
- Every checkpoint is `fdatasync`ed and a new file's header is synced before
  the rename (a power cut left a 0-byte live file).
- Rotation never lets a file exceed `max_bytes` (batches are split), except
  the single recovery batch after an outage.
- No sequence-number reuse after an emptied or damaged newest file: durable
  sequence lease `.<name>.seq` (blocks of 2^20; opened `O_NOFOLLOW`, must be a
  regular file; failures retried, counted and audited; sequence exhaustion
  fails closed without wrapping).
- `verify-log`: an ENOSPC gap announced by `audit_output_failure` with the
  exact `lost` count passes without `--allow-gap`; a partial line inside the
  chain needs a matching `audit_recovery`; an `audit_recovery` after an
  intact file is a broken link; stacked damage is reported as a recovery gap.
- README install: the config is installed after `plat`/`plat-log` are created, as `root:plat 0640` (was `root:root`, unreadable by platd); `systemd-tmpfiles --create` runs before the first start; the post-start `curl` retries until the listener is up.
- Prometheus `interface` label values are escaped.
- Flaky test `rejection_flood_is_rate_limited_and_summarised`.

#### Added (Linux validation)

- Log schema **6**: record `audit_recovery` (`plat.reason`
  `empty_file`/`missing_header`/`truncated_tail`,
  `plat.audit.last_checkpoint_seq`, `plat.audit.max_seq`,
  `plat.audit.lease_state` `ok`/`absent`/`corrupt`/`inflated`/`high`);
  optional `plat.reason` on `audit_output_failure` (`truncate_failed`,
  `seq_lease_failed`, `seq_exhausted`). See `SIEM_LOGGING.md`.
- Metrics `plat_tun_rx_dropped_total{interface}`,
  `plat_tun_tx_dropped_total{interface}` (Linux kernel TUN drops) and
  `plat_audit_seq_lease_failures_total`.
- `make test-deploy` (`sh -n`, shellcheck, stubbed run of the deploy
  scripts against real `check-config` output; fails without shellcheck when
  `CI=true`), run in the CI job `test (native Linux)`.

### Added

- Revocation metrics (SI-4): `plat_ocsp_fetch_seconds` and
  `plat_crl_fetch_seconds` histograms (`outcome` = `ok`/`error`, HTTP exchange
  only), `plat_crl_next_update_seconds{issuer}` gauge and
  `plat_crl_state_dir_sync_failures_total` counter.
- FIPS TLS (POAM-004, POAM-005): rustls with the aws-lc-rs FIPS crypto provider
  (TLS 1.3 only; FIPS cipher suites; kx X25519MLKEM768/P-256/P-384, hybrid off via
  `tls.pq_hybrid = false`). New `audit.syslog[].transport = "tls"` (RFC 5425
  octet-counted framing, CA-pinned server verification, optional client cert)
  and mTLS remote management (non-loopback `management.listen` requires a TLS
  block; client cert required; subject/SAN allow-list; every connection audited).
  Full-chain revocation checking (OCSP first, CRL fallback, `hard_fail` default).
  Key-file permission checks and zeroized key buffers. `check-config` prints a TLS summary.
- `make check-notls` CI step keeps the TLS-off (`--no-default-features`) build compiling.
- New crate `plat-tls` (FIPS init, TLS policy, key/cert loading, identity,
  verifiers, deadline-bound TLS I/O, OCSP/CRL revocation checker and the
  `plat-revocation` refresher thread).
- OCSP client (RFC 6960): stapling for the syslog collector leaf, SHA-256
  CertID (`cert_id_hash = "sha1"` option for RFC 5019), RFC 8954 nonce,
  delegated-responder checks, bounded cache with single-flight fetches.
- CRL support (RFC 5280): `crl.files`, `crl.urls` and HTTP CDPs; named
  IssuingDistributionPoint enforced (URI and directoryName); delta/indirect
  CRLs unusable; duplicate extensions rejected; reason `not_yet_valid` for a
  future thisUpdate; cRLNumber high-water mark per issuer and scope,
  persisted to `cache_dir/crl-numbers` (serialised atomic writes, retried on
  failure).
- Management mTLS listener (`plat-mgmt`, `plat-mgmt-conn` threads):
  `max_connections` (default 4), `management.tls.max_connections_per_ip`
  (default 2; IPv4 per address, IPv6 per /64, IPv4-mapped = IPv4), 2 s
  ClientHello deadline, `handshake_timeout_ms` (default 5000).
- Log schema v5 records: `management_connection` (incl.
  `plat.mgmt.allow_entry`, `tls.client.x509.alternative_names`; CEF
  `cs2`/`cs3`), `management_connection_suppressed`, `tls_revocation_check`,
  `revocation_source_refresh` (transitions `failing`, `recovered`,
  `stale_dropped`, `rollback_rejected`, `state_rejected`,
  `state_persist_failed`); `service_start` `plat.fips`/`plat.fips_provider`;
  `audit_remote_loss` `plat.reason` (`io`, `tls_handshake`, `tls_verify`,
  `tls_revocation`; TCP losses now report `io`).
- Metrics: `plat_fips_mode`, `plat_mgmt_connections_total`,
  `plat_mgmt_rejections_total`, `plat_revocation_checks_total`,
  `plat_revocation_refresh_failures_total`, `plat_ocsp_cache_entries`,
  `plat_crl_cache_entries`, `plat_crl_cache_bytes`,
  `plat_crl_state_errors_total`, `plat_tls_cert_expiry_seconds`,
  `plat_audit_remote_tls_handshakes_total`,
  `plat_audit_remote_tls_failures_total`.
- `check-config --format env` adds `PLAT_FIPS` and `PLAT_MGMT_TLS`.
- systemd unit: `StateDirectory=plat/revocation` (mode 0700) for the
  optional CRL cache.

- Stateful NAT64 / 464XLAT PLAT engine: RFC 6052 mapping, RFC 7915 in-place
  translation, ICMP error translation, RFC 6146 BIB/session tables with
  endpoint-independent mapping, address-dependent filtering, TCP state
  machine, hairpinning.
- Bulk port-block allocation with paired pooling and per-subscriber limits.
- High-speed SIEM attribution logging (log schema v4, see Changed): non-blocking queue,
  JSON/CEF, RFC 5424 syslog over UDP/TCP, SHA-256 chained local file,
  `platd verify-log`.
- Multithreaded `platd` daemon on Linux multiqueue TUN with CPU pinning,
  sweeper, loopback Prometheus metrics, `check-config`.
- Cluster pool partitioning with route-announcement prefixes.
- `/plat-workflow` multi-agent development skill and subagents.
- GitHub Actions CI (`.github/workflows/ci.yml`): `make fmt`, `make clippy`,
  `make check-linux`, `make test` (native Linux), `make security`; actions
  pinned to commit SHAs, `contents: read`, toolchain from `rust-toolchain.toml`.
  `Swatinem/rust-cache` (cache saved only on `main`); Dependabot
  (`.github/dependabot.yml`) checks GitHub Actions and Cargo weekly.
- Supply-chain gate: `cargo-deny` (`deny.toml`) alongside `cargo-audit`.
- IPv4 fragmentation of DF=0 packets whose IPv6 form exceeds
  `translation.lowest_ipv6_mtu`; locally generated ICMPv4/ICMPv6 errors
  (Packet Too Big / Fragmentation Needed), rate-limited by
  `translation.icmp_errors_per_sec`.
- Audit pipeline fails closed: on queue overflow, disk-full or I/O error the
  logger enters a degraded state and new bindings are refused until recovery
  (`audit.on_overflow = "refuse_new_bindings"`, the default).
- Audit hash chain v2+: each file opens with an `audit_chain_continue` header
  linking to its predecessor; checkpoints carry node id and schema;
  `platd verify-log` verifies chain continuity across files.
- `platd check-config --format text|env`.
- `deploy/systemd/plat-tun-setup.sh`: TUN, routing and nftables setup run
  before the unprivileged daemon.
- Linux packages: `make deb`, `make rpm`, `make packages` (cargo-deb and
  cargo-generate-rpm metadata in `services/platd/Cargo.toml`, `dist`
  profile without debug info), built natively for x86_64 and aarch64 by
  `.github/workflows/packages.yml`. The packages install the binary, setup
  and guard scripts, systemd units, nftables drop-in, `plat` user and
  `plat-log` group (`deploy/sysusers.d/plat.conf`), `/var/log/plat` and the
  example config as a conffile; they never enable or restart a unit. Not
  signed.
- Zensical documentation site (`zensical.toml`, `make docs`, `make docs-serve`)
  with a GitHub Pages workflow (`.github/workflows/docs.yml`).

### Changed

- `aws-lc-fips-sys` pinned to `~0.14.4` (AWS-LC-FIPS 4.2.0) in `plat-tls`.
- SC-13 status corrected to Partial: AWS-LC-FIPS 4.x is CMVP Modules In
  Process, not validated; certificates #5298/#5314 (v3.1) do not cover this
  build (POAM-026).
- **Breaking (log schema v5):** `LOG_SCHEMA_VERSION` 4 -> 5; `service_start` gains
  FIPS status, new management-connection and revocation records. SIEM parser
  owners must update.
- **Breaking (config):** new `tls`/revocation/management TLS settings; `require_fips`
  defaults to `true` - `platd` refuses to start if the FIPS module is not active.
- **Breaking (build):** the crypto boundary is no longer pure Rust. Building now
  requires CMake, Go (>= 1.18) and a C compiler (plus `gcc-aarch64-linux-gnu`
  for aarch64 cross-checks; `make check-linux` falls back to TLS-off without it).
- `deny.toml`: allow `ISC`; `OpenSSL` permitted only for `aws-lc-fips-sys`.
- Version: minor bump at release (pre-1.0, config + log schema breaking).
- **Breaking (config):** `management.tls.allowed_clients` entries must be typed
  (`cn:`, `dns:`, `uri:`, `sha256:<hex>`); bare entries are a validation error.
- **Breaking (config):** a non-loopback `management.listen` requires
  `[management.tls]`; with it the single listener is mTLS only.
- `tls.pq_hybrid` defaults to `true`; NIAP NDcPP evaluated configurations must
  set it to `false`.
- `check-config` (text and env) loads all TLS files and checks key permissions;
  exit 2 on failure.
- Key files with setuid/setgid/sticky bits are rejected; FIFOs and devices at
  any configured TLS/CRL path are rejected instead of blocking.
- Revocation HTTP fetcher rejects non-token header names, whitespace before
  the colon and obs-fold lines (documented deviation from RFC 9112 §5.2).
- `Event` is no longer `Copy` (TLS records carry text behind `Arc`);
  data-plane events are unchanged.
- Workspace builds `plat-audit` without TLS by default for data-plane crates;
  `platd`'s `tls` feature enables it.
- Docs: NIST mapping (AC-17, SC-8, IA-3, IA-5(2), SC-12, SC-13; CM-3 and SA-11
  now Implemented), POA&M (POAM-004/005 closed, POAM-025 added), SIEM schema
  v5, RFC compliance TLS/revocation section, architecture and README.
- **Breaking (config behaviour):** `translation.allow_non_global_destinations`
  defaults to `false`; RFC 6890 non-global IPv4 space (RFC 1918, 100.64/10,
  documentation ranges, ...) is refused as a destination and as an inbound
  source under every prefix. Set it to `true` for NSP deployments that must
  reach such space.
- **Breaking (config validation):** the Well-Known Prefix cannot be combined
  with a non-global pool; `audit.on_overflow = "refuse_new_bindings"` (the
  default) requires `[audit.file]` (syslog-only configs must set
  `"drop_and_alert"`).
- New config keys (all defaulted): `translation.lowest_ipv6_mtu`,
  `icmp_errors_per_sec`, `copy_tos`, `wkp_non_global_icmp_errors`,
  `allow_non_global_destinations`; `nat64.max_subscribers`;
  `audit.file.max_files`, `audit.file.min_free_bytes`.
- **SIEM log schema v4** (`LOG_SCHEMA_VERSION` 1 -> 4): chain-continue header,
  two-phase prune records, CEF `cn4`/nodeId, `cs6`/schema and `outcome`.
  SIEM parser owners must update. Audit files from schema 1 (chain v1) no
  longer verify.
- systemd unit runs with no capabilities (empty `AmbientCapabilities` and
  `CapabilityBoundingSet`); TUN/routing set up beforehand by the setup script.
- Hairpinning works under the default policy with a non-global pool.

### Security

- SEC-201: the CRL disk cache fsyncs the directory after the atomic rename;
  failures are counted in the new `plat_crl_state_dir_sync_failures_total`.
- SEC-202: a rejected regular `crl-numbers` file is moved aside as
  `crl-numbers.rejected.<ts>` (exclusive name, fchmod 0600 via O_NOFOLLOW;
  just-moved plus 2 newest others kept); non-regular entries are left in
  place; a failed move-aside counts in `plat_crl_state_errors_total`. Own
  stale temporary files older than start − 60 s are removed at start.
- Per-subscriber and subscriber-table limits (`nat64.max_subscribers`).
- Expired sessions no longer match on the data path.
- SEC-301: wire IPv4 packets sourced from this node's own pool slice are
  refused (`src_not_allowed`); other nodes' slices are still accepted for
  cross-node hairpin, so the cluster edge must filter the pool prefix as an
  ingress source (POAM-024).
- SEC-302: a deferred port-block release that meets a disconnected audit
  sink is counted once in `plat_audit_lost_total`; new counter
  `plat_pool_releases_deferred_total`.
- `// POAM:` code markers added for POAM-010, 011, 012, 013, 018, 020, 023.
