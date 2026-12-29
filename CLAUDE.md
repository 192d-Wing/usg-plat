# CLAUDE.md

Guidance for AI coding agents working in this repository. Claude Code reads
this file as `CLAUDE.md`; Codex reads the same file through the `AGENTS.md`
symlink. Edit `CLAUDE.md` only.

## Project Overview

usg-plat is a Rust **464XLAT PLAT** (RFC 6877): a multithreaded, stateful
NAT64 translator (RFC 6146) built on SIIT header translation (RFC 7915) and
RFC 6052 address mapping, designed for NIST SP 800-53 Rev 5 ATO readiness and
horizontal scale-out in a cluster. It runs on Linux using multiqueue TUN, with
one run-to-completion worker per CPU.

The data plane is pure Rust. Cryptography is the one exception: TLS
(syslog, management) uses rustls with the **aws-lc-rs FIPS** provider, which
builds AWS-LC's FIPS module from C/assembly. Building therefore needs CMake,
Go and a C compiler (plus `aarch64-linux-gnu-gcc` for `make check-linux` with
TLS on). Keep all C/FFI crypto behind `plat-tls`; never add another crypto
provider. One recorded exception, not a provider: `chacha20` reaches the
shipped binaries through `rand` 0.10 in hickory and is used only as the DNS
query-ID and source-port RNG (non-crypto, outside the FIPS boundary;
`deploy/tests/supply-chain/crypto-allow.toml`, `CRYPTO_INVENTORY.md`). Any
other new cipher, hash or RNG crate in a shipped binary is a blocker
(`make check` runs the CBOM check).

The control plane uses tokio in one place only: the `plat-dns` thread in
`plat-tls` (current_thread runtime, hickory-resolver with
`default-features = false`; no TLS, DNSSEC, HTTPS or QUIC features). Workers,
the sweeper and the packet path never touch it.

See `ARCHITECTURE.md` for the data path, concurrency model and cluster design.

## Multi-Agent Workflow

For features, bug fixes, and reviews that need the full team, use the
`/plat-workflow` skill (`.claude/skills/plat-workflow/SKILL.md`). The main
conversation acts as orchestrator and delegates to the subagents in
`.claude/agents/`: `plat-architect`, `plat-coder`, `qa-engineer`,
`security-reviewer`, `nist-800-53-reviewer`, `rfc-conformance-reviewer`,
`performance-reviewer`, `compliance-scribe`, `release-engineer`.

Codex runs the same workflow: the skill is linked as
`.agents/skills/plat-workflow` (invoke it with `$plat-workflow`), and the
same nine agents are generated into `.codex/agents/*.toml` from
`.claude/agents/*.md` by `make codex-agents` (`make check` fails when they
drift). Edit only the `.claude/` sources.

- `/plat-workflow <task>`: plan → build → test → parallel review → fix loop → docs → release gate
- `/plat-workflow review [base-ref]`: review the current diff only
- `/plat-workflow plan <task>`: plan only

<!-- --8<-- [start:dev] -->
## Workspace

| Crate | Role |
|-------|------|
| `crates/plat-common` | Config (TOML, validated), CIDR types, coarse clock, per-worker counters |
| `crates/plat-packet` | Bounds-checked IPv4/IPv6/L4 parsing, RFC 1071/1624 checksums |
| `crates/plat-xlat` | RFC 6052 mapping, RFC 7915 in-place header translation, ICMP error translation |
| `crates/plat-nat64` | Sharded BIB/session/subscriber tables, port blocks, TCP FSM, sweeper, engine |
| `crates/plat-audit` | Non-blocking SIEM logging: JSON/CEF, RFC 5424 syslog (UDP/TCP/TLS), SHA-256 chained file; `tls` feature |
| `crates/plat-tls` | FIPS provider and start gate, TLS 1.3 policy, key/cert loading, mTLS identity allow-list, OCSP/CRL revocation; `revocation::dns`: bounded hickory resolver for OCSP/CRL host names (one `plat-dns` thread, `[tls.revocation.resolver]`) |
| `crates/plat-io` | `PacketQueue` trait, Linux multiqueue TUN, in-memory queue |
| `crates/plat-cluster` | Deterministic pool partitioning, CIDR cover, rendezvous hashing; HA (sans-IO): fixed slices with weighted rendezvous, lease-based membership/views, config digest, strict peer wire codec |
| `crates/plat-xdp-core` | `no_std`, no `unsafe`: XDP fast-path ABI (map keys, slot/CONTROL/SLICE/CONFIG layouts), fixed-layout classifier, rewrite, RFC 1624 arithmetic and `decide` over an `Env` trait; shared by the eBPF program and the level-1 differential harness |
| `crates/plat-xdp-ebpf` | The XDP program (Aya, `bpfel-unknown-none`; `MIT OR GPL-2.0-only`, object "Dual MIT/GPL"); `unsafe` only in `src/ctx.rs` |
| `crates/plat-xdp` | Userspace XDP (feature `xdp`): loader library, pinned-map writer `XdpMirror` (`impl Mirror`), slot partitions, `plat-xdp-pub` publisher and `plat-xdp-ctl` control threads, stats/metrics |
| `services/platd` | Daemon: FIPS gate, workers, sweeper, clock, mTLS management/metrics, revocation refresher, `check-config`, `verify-log`; with feature `xdp`, the fast-path attach (`src/xdp.rs`) |
| `services/plat-xdp-loader` | Privileged oneshot (`CAP_BPF` + `CAP_NET_ADMIN`): `attach` / `detach` / `status`; creates and pins the maps under `/run/plat/bpf`, refuses kernels below 6.6 |

## Development Commands

```bash
make check        # fmt --check + clippy (host) + check-linux + check-notls
make test         # cargo test --workspace
make bench        # criterion benches (xlat, nat64, audit)
make check-linux  # clippy for aarch64-unknown-linux-gnu (falls back to TLS off without a cross gcc; CI runs it with TLS on)
make check-notls  # clippy with the `tls` feature off (keeps the no-TLS build compiling)
make security     # cargo audit + cargo deny
cargo run -p platd -- check-config -c config/platd.example.toml
cargo run -p platd -- check-config -c config/platd.example.toml --format env
cargo run -p platd -- verify-log /var/log/plat/nat64-audit.jsonl /var/log/plat/nat64-audit.jsonl.*
```

`verify-log` exits 0 when every file verifies and the files link into one
chain, 1 on a verification failure, an unverified tail (unless
`--allow-tail`) or a gap (unless `--allow-gap`), and 2 on an I/O error.

## Non-negotiable rules

1. **Packets are hostile.** Parse only through `plat-packet`. No `unwrap`,
   `expect`, or unchecked indexing on packet bytes; malformed input becomes a
   counted `DropReason`, never a panic. The XDP fast path is the one parser
   outside `plat-packet`: `plat-xdp-core`'s fixed-layout classifier accepts a
   strict subset of what `plat-packet` accepts (property-tested) and passes
   everything else to the slow path (`XDP_PASS`, counted reason). Its controls
   are the differential harness (level 1 runs in `make test` on every change;
   levels 2–3 run in the required `xdp-*` CI jobs and level 4 on a Linux VM)
   and the verifier; no `bpf_printk` or `aya-log` in the object.
2. **Hot path budget.** No heap allocation, no blocking I/O, no global lock on
   the steady-state path. At most one shard lock per table. Audit hand-off is
   `AuditSink::emit` (non-blocking `try_send`). With `[xdp]`, workers and the
   sweeper make no `bpf()` syscall: install/retire only touch the slot record
   under `bib4`; map syscalls run on `plat-xdp-pub` and `plat-xdp-ctl`, off the
   packet path. The program takes no locks and does not allocate.
3. **Bounded everything (SC-5).** Every table, queue and per-subscriber resource
   has a configured limit (including `nat64.max_subscribers`); locally
   generated ICMP errors use a per-worker token bucket
   (`translation.icmp_errors_per_sec`); project hash maps use randomly keyed
   `ahash` (third-party internals such as hickory's cache are bounded by
   configuration instead).
4. **Attribution first (AU-12, AU-5).** A port block or binding is never used
   before its audit record is queued, unless `on_overflow = "drop_and_alert"`.
   A block returns to the pool only after its release record is queued.
   Records the caller retries use `AuditSink::try_emit` (not counted as lost).
5. **Lock order.** `bib6 → subs (→ aggs, leaf) (released) → bib4`; sweeper
   `bib6 → bib4`, then `subs (→ aggs)`. Never take `bib6` or `subs` while holding `bib4`.
   XDP adds the leaf edge `bib4 → xslot` (slot-partition mutex; also
   `publisher → xslot` and `xslot` alone); never take `bib4`, `bib6` or `subs`
   while holding a partition lock or the publisher mutex.
6. **`unsafe` only in `plat-io`** (TUN, credentials, and for XDP `bpf_obj.rs`,
   `bpf_mmap.rs`, `netdev.rs`) **and in `plat-xdp-ebpf/src/ctx.rs`** (packet
   and helper access), each block with a `// SAFETY:` comment. `plat-xdp-core`
   and `plat-xdp` forbid `unsafe_code`.
7. **Annotate controls and RFC sections** with `// COMPLIANCE MAPPING:`; mark
   known gaps `// POAM:` and list them in `docs/compliance/POAM.md`. Cite
   IA-5(2) with its Rev 5 sub-item ((a)(1) key protection, (a)(2) identity
   mapping, (b)(1) path/status validation, (b)(2) revocation cache). Never cite
   SC-17 on code: it is an organisational control.
8. **Log schema is an interface.** Any change to SIEM field names bumps
   `plat_audit::LOG_SCHEMA_VERSION` (currently 8) and
   `docs/compliance/SIEM_LOGGING.md`. Audit fields carry no attacker-controlled
   text except certificate-derived strings, which must go through
   `plat_audit::AuditText` (sanitised, length-capped, escaped for JSON/CEF).
9. **TLS policy is fixed in `plat-tls`.** TLS 1.3 only, FIPS suites and groups,
   no session resumption; every built config is asserted FIPS. Exactly one
   `.dangerous()` call is allowed (`crates/plat-tls/src/policy.rs`, the
   webpki-first verifier wrapper that only adds revocation); any other use is a
   blocker. Never add an insecure or permissive verifier.
10. **FIPS and revocation fail closed.** `tls.require_fips` defaults to true and
    the daemon refuses to start without the FIPS module. Revocation defaults to
    `hard_fail`; stale OCSP/CRL data is never accepted, even in `soft_fail`.
    Files read from config (keys, certs, CRLs, cache) go through
    `plat_tls::load::open_regular` (regular files only).

<!-- --8<-- [end:dev] -->

## NIST 800-53 Rev 5 focus for a boundary translator

| Family | Where |
|--------|-------|
| SC-5 DoS protection | limits in `Nat64Config` (incl. `max_subscribers` and the per-aggregate `max_subscribers_per_aggregate`), `State::admit_session`, `State::bib_for`, per-worker ICMP error token bucket (a quarter reserved for PTB / Frag Needed; rate 0 or ≥ 4), keyed hashing in `shard.rs`; preallocated per-worker fragment table, hold buffer and reassembly slots bounded by `[translation.fragments]` with per-source caps (`frag.rs`); held simultaneous-open SYNs (`held.rs`): per-BIB slots under the `bib4` shard lock, one per remote address, node cap `nat64.max_held_syns`, bounded expiry ring, arrays freed outside the guard when empty; OCSP/CRL name resolution (`revocation/dns.rs`): queue 64, 32 lookups holding a slot, one lookup per host (≤ 64 waiters), ≤ 96 names pending, cache 256 (TTL ≤ 300 s / 60 s negative), every lookup cancelled at the per-chain deadline, no query sent without a slot; steered packets are forwarded at most once (`steer_loop`), without state or an audit record at the sender; TCP session hints at most one per about 61 s and session (`TCP_REHINT_S`, `state.rs`), no per-worker bucket as for UDP (POAM-028) |
| SC-7 boundary protection | client prefix allow-list, RFC 6052 §3.1 checks, non-global IPv4 denied by default (`allow_non_global_destinations`), pool-sourced wire IPv4 refused unless `cross_node_hairpin` with its start-gated nft guard (`services/platd/src/hairpin_guard.rs`), ICMP error validation, ADF filtering, host nftables forward policy (`deploy/systemd/plat-tun-setup.sh`); steered packets (`cluster.members.steer_prefix`) only on `translation.cluster_interfaces`, with start-gated nft rules (`services/platd/src/steer_guard.rs`), checked by interface, sender not authenticated (POAM-049) |
| SC-10 network disconnect | idle timers (RFC 6146 minimums enforced in config) + `State::sweep` |
| AU-2/3/8/12 | `plat-audit` events, UTC µs timestamps, sequence numbers, node identity |
| AU-4/AU-5/AU-5(1) | bounded queue, `on_overflow` policy, degraded state on file failure or low free space (`min_free_bytes`, mandatory, default max(2 × `max_bytes`, 1 GiB)), `/healthz`, `audit_queue_overflow` / `audit_output_failure` / `audit_storage_threshold` records |
| AU-6(3)/(4) | ECS/CEF correlation fields, RFC 5424 syslog export |
| AU-9/AU-11 | SHA-256 chain v2 across files (unkeyed, POAM-003), `platd verify-log`, 0640 file mode, `max_files` retention with `audit_retention_prune` records |
| SI-4 | per-worker counters, Prometheus `/metrics` (incl. `plat_revocation_resolve_failures_total{reason}`, `plat_revocation_resolver_inflight`/`_queued`), periodic counter records |
| SI-10 | `plat-packet` validation, strict OCSP/CRL/HTTP parsing in `plat-tls`, property tests that parsers never panic; DNS responses are parsed by hickory-proto (third party, pinned `=0.26.3`), not by project parsers |
| SC-8/SC-13/AC-17 | TLS 1.3 syslog (RFC 5425) and mTLS management via aws-lc-rs FIPS; FIPS start gate |
| IA-3/IA-5(2)/AC-3 | mTLS client certs with typed allow-list (`cn:`/`dns:`/`uri:`/`sha256:`), full-chain OCSP then CRL revocation; responder/CDP names resolve through hickory, bypassing nsswitch (POAM-045), names looked up as given (no search list, single-label refused), resolved addresses unfiltered (POAM-046) |
| SC-21 | not implemented in product (no DNSSEC validation); compensated by OCSP/CRL signature validation |
| CP-10/SC-5(2) cluster HA | `plat-cluster` membership and slices, `plat-nat64` `repl.rs` rings/shadow and `State::adopt_slice`, `services/platd/src/cluster/`; off unless `[cluster.ha] enabled = true`; POAM-007 Partial (TCP sessions replicated as hints and restored on adoption with `cluster.ha.session_hints = "tcp"` (default; peer `PROTO_VERSION` 2, cluster-wide restart to upgrade), a hint each time a session becomes ESTABLISHED, limited as under SC-5; UDP only with opt-in `"tcp_udp"` (bidirectional and ≥ `udp_hint_after_secs`, per-worker `udp_hints_per_sec` bucket shared by subscribers, restored for `udp_secs` − hint age under ADF/APDF, XDP install after the hint; UDP A ≈ 1.24 s at 4M sessions, host), POAM-028 Partial: un-hinted pickup, restored sessions on `tcp_adopt_secs` until the IPv4 side speaks; three VMs with FRR, v0.5.1, 2026-12-27: crash takeover (F1) PASS with TCP and UDP hints, 2.6–2.9 s, all TCP flows alive; planned failback and growth (F5, F12, L21) FAIL with the default `cluster.steering.mode = "drop"`: subscribers first seen during an outage can lose all connectivity after failback, POAM-017 (b); opt-in `"forward"` (needs `translation.cluster_interfaces` and a routed /96 `steer_prefix` per member) sends their packets on to the slice owner: two data nodes and a witness, 2026-12-28, small tables: F5 PASS in 7 of 8 runs (one flow gap of 1059 ms against 1000 ms; route hooks run one after another, (a)), F12 FAIL only on 6 handovers in flight (> 4, (a)) with all flows alive, three data members (F15): no flow lost with `forward` in 8 runs (one IPv4 address each only once the edge had resolved its next hops), 5 of 16 subscribers cut off with `drop`; F2–F4, F6–F11, F13 last run in round 6, 2026-10-29; new election C1–C7 has a simulated bound excluding adoption time, `leader_crash_bound_holds_across_topologies`, ≤ 5 s for 3 data members only at peer delay ≤ 24 ms with A = 50 ms; VM trials 50 of 50 within 5 s, max 3.7 s, small tables and ≈ 0.5 ms peer round trip, POAM-007 (2) open for scale; adoption chunked (POAM-047 closed, `adopt.rs`, `Ctl::step`), no longer blocks heartbeats, but A still grows with slice size (~1.4 s at 4M BIBs, host; hinted +19 %) against the assumed A = 50 ms; Active-slice release chunked (POAM-048 closed, `release.rs`, `Ctl::step_release`)), POAM-017 (a) open, (b) Partial (default still `drop`) |
| AU-2/AU-12/AU-5 cluster | schema 7 `cluster_*` records and `nat_port_block_adopt` queued before a slice is Active (retried under `refuse_new_bindings`); `cluster_operator_command` for every takeover/restore and refusal |
| SC-8/IA-3/AC-3 cluster | peer channel mTLS 1.3 via `plat_tls::peer_configs`, identity bound to member id, accept-side IP pinning (dialer not pinned, POAM-031), replication only from the slice owner, one trust domain (POAM-032); operator socket admits uid 0 or the daemon uid via peer credentials (`plat_io::cred`); steered client packets are not covered by this channel: clear text between members, so the cluster network must be isolated (POAM-049, accepted risk) |
| SC-24 cluster | lease self-fence, minority never takes over, unsynced takeover holds back unseen blocks |
| SC-7/SC-24/SC-10 XDP | fast path (`[xdp]`, off by default, kernel ≥ 6.6) forwards only exact `LIVE` session matches with slice generation, dead-man deadline, FIB (`FWD_DISABLED`) and egress checks; host filters bypassed (POAM-037); fast-path refresh read back by the sweeper |
| AU-12/SI-4/SI-7 XDP | schema 8 `xdp_fastpath_state` and `service_start` XDP fields; `plat_xdp_*` metrics; object SHA-256 and frozen `CONFIG` digest checked at start and every 10 s; stale pins refused (`stale_maps`) |
| AC-6/SC-39 XDP | `plat-xdp.service` oneshot loader alone holds `CAP_BPF`/`CAP_NET_ADMIN` (`Group=plat`, bound to `platd` so both restart together); `platd` stays capability-free, its drop-in adds only the `bpf` syscall and read-only `/run/plat`; bpffs at `/run/plat/bpf` via `run-plat-bpf.mount`; `plat-fwguard` detaches a swapped program (verified on one Ubuntu 24.04 / 6.8 VM, L26/L28) |
| CM-6/CM-7 | `deny_unknown_fields`, validated ranges, management is loopback-only plaintext or mTLS (never plaintext off-host) |
| CM-3/SA-11/SR-3 | CI (fmt, clippy host + aarch64, tests on Linux, cargo-audit/deny, and the `xdp-*` build, VM and proptest jobs on x86_64 + aarch64) is a required check on `main`; actions pinned by SHA; hickory-resolver pinned exactly, other crates through `Cargo.lock`; CBOM check with `crypto-allow.toml` |
| SI-7/SR-4/SR-11/CM-14 | `v*` tags only: `packages.yml` `release` job signs every file and `SHA256SUMS` with cosign keyless and adds build provenance; `scripts/verify-release.sh`; `v*` tag ruleset (admins only); verified end to end on v0.2.1 and v0.3.0; install-time gate `usg-plat-verify` (`deploy/verify/`, `platd` depends on it): apt hook + dnf4 plugin verify `SHA256SUMS` offline with operator-installed cosign ≥ 3.0.3, pinned `trusted_root.json`, exact tag identity, fail closed; E00–E23/R00–R15 on arm64 containers only (LINUX_VERIFICATION L34; E23 `file:` offline mirror), live installs L35–L38 (v0.4.0–v0.4.2; L37 offline tarball: dnf on v0.4.1, apt on v0.4.2; L38 v0.4.2 on Debian 12 and Rocky 9 aarch64 VMs under systemd, repository and offline tarball); Partial: `dpkg -i`/`rpm -U` bypass, unsigned metadata, dnf5, transaction-wide refusal (POAM-044 (c), (f), (g), (h)) |
| AC-6/SC-39 | systemd unit grants no capabilities and sandboxes the unprivileged `plat` user (verified on one Ubuntu 24.04 Linux VM, `docs/compliance/LINUX_VERIFICATION.md` L1–L4 and L26; not on x86_64 or bare metal) |

## Compliance Documentation

Any code change updates the matching `docs/compliance/*.md` file in the same
change. Never claim a control is implemented without a code location and test.
