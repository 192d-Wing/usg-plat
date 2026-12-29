# usg-plat

Multithreaded **464XLAT PLAT** (RFC 6877): stateful NAT64
(RFC 6146) with SIIT translation (RFC 7915), RFC 6052 address mapping, bulk
port allocation, high-speed SIEM attribution logging, and stateless cluster
scale-out, with FIPS-mode TLS 1.3 for syslog and remote management. The data
plane is pure Rust; cryptography uses the AWS-LC FIPS module through
`aws-lc-rs`. Built for NIST SP 800-53 Rev 5 ATO readiness.

Build requirements: the pinned Rust toolchain plus **CMake, Go ≥ 1.18 and a
C compiler (clang or gcc)** to build the AWS-LC FIPS module
(`aws-lc-fips-sys`); `gcc-aarch64-linux-gnu` for the aarch64 cross-check
(`make check-linux` falls back to a TLS-off lint without it).
`make check-notls` lints the `--no-default-features` build.

<!-- --8<-- [start:quickstart] -->
## Quick start

```bash
make check test
cargo run -p platd -- check-config -c config/platd.example.toml
```

### Packages (.deb / .rpm)

Built natively on Linux for the host architecture (the AWS-LC FIPS module
is never cross-compiled). CI (`.github/workflows/packages.yml`) builds both
on x86_64 and aarch64 runners, inside a Rocky Linux 9 container pinned by
digest, and publishes them as workflow artifacts. The release packages
need glibc 2.34 or later and install on:

| Distribution | glibc | Package |
|--------------|-------|---------|
| RHEL / Rocky / AlmaLinux 9 | 2.34 | `.rpm` |
| Debian 12 (bookworm) | 2.36 | `.deb` |
| Ubuntu 22.04 / 24.04 | 2.35 / 2.39 | `.deb` |

`deploy/build/check-glibc-floor.sh` fails the CI job when a shipped binary
needs a `GLIBC_` symbol version above 2.34 or the `.deb` asks for
`libc6` above 2.36. To build the same way locally (podman or docker; the
image digest is in `packages.yml`):

```bash
podman run --rm -it -v "$PWD":/src -w /src rockylinux/rockylinux:9@sha256:<digest> \
  sh -c 'deploy/build/el9-build-deps.sh && export PATH=$HOME/.cargo/bin:$PATH && \
         deploy/tests/supply-chain/install-cargo-tools.sh && make packages'
```

A build on any other Linux host with the TLS build dependencies (CMake,
Go, clang) and `dpkg-dev` also works, but its packages need that host's
glibc:

```bash
cargo install --locked cargo-deb@3.8.0 cargo-generate-rpm@0.21.1
make packages                                   # or make deb / make rpm
```

Output: `target/debian/platd_<ver>-1_<arch>.deb` and
`target/generate-rpm/platd-<ver>-1.<arch>.rpm`. The packages install
`platd`, `plat-tun-setup.sh`, `plat-fwguard.sh`, the `platd` and
`plat-fwguard` units, the nftables drop-in, the `plat` user and `plat-log`
group (`sysusers.d`), `/var/log/plat` (`tmpfiles.d`) and
`/etc/plat/platd.toml` (a conffile, `root:plat` 0640). The glibc and other
library dependencies come from the build host (glibc 2.34 for CI and
release builds). No unit is enabled, started
or restarted by the package: edit the config, then enable a time-wait unit,
`plat-fwguard.timer` and `platd` as in the manual steps below. The
nftables drop-in is active as soon as the package is installed, so an
nftables start or reload turns forwarding off until `platd` has set up its
policy. Tagged releases are signed with Sigstore cosign keyless; see
"Verifying a release".

`platd` depends on `usg-plat-verify`, so `dpkg -i` or `rpm -i` of the
`platd` package alone fails. Install `usg-plat-verify` first (see
"Install-time verification" below).

### Install-time verification (`usg-plat-verify`)

`usg-plat-verify` (`deploy/verify/`) is a noarch host package. It makes
apt (a `DPkg::Pre-Install-Pkgs` hook) and dnf4 (a plugin) refuse `platd`
and `usg-plat-verify` unless the package's SHA-256 is in the release's
`SHA256SUMS` and that file's cosign keyless signature verifies offline,
against the pinned Sigstore trust root and the exact release identity.
It also installs the apt source and pin, or the dnf repo file, for
<https://192d-wing.github.io/usg-plat-packages/>. That repository has
unsigned metadata by design and is filled by the `publish` job on `v*`
tags, starting with v0.4.0. Short form:

1. Install upstream cosign 3.0.3 or later as `/usr/local/bin/cosign`, and
   check it against the pinned SHA-256.
2. Verify the release with
   `scripts/verify-release.sh --trusted-root trusted_root.json dl vX.Y.Z`,
   then `dpkg -i` / `rpm -i` the `usg-plat-verify` package. This is the
   only ungated install.
3. Run `apt-get update && apt-get install platd`, or `dnf install platd`,
   then `usg-plat-verify selftest`.

`dpkg -i` and `rpm -U` bypass the gate, and dnf5 is not supported. A
refusal aborts the whole apt or dnf transaction, including
unattended-upgrades and dnf-automatic runs. Offline mirrors, downgrades,
alerting and the runbook are in `docs/install-verify.md` (site: "Install
verification"). Residuals are in POAM-044.

### Verifying a release

Download every file of a GitHub Release (for example
`gh release download v0.5.1 -D dl`), then run
`scripts/verify-release.sh dl v0.5.1` (or `make verify-release DIR=dl TAG=v0.5.1`).
It needs cosign v3.0.3 or later (the script checks `cosign version`). It
also needs network access to the public Sigstore trust root, unless you pass
`--trusted-root FILE`, a pinned `trusted_root.json` from
`deploy/verify/trusted-root.sh --out FILE`, which is checked against
`deploy/verify/trusted_root.sha256`. With that flag every `cosign
verify-blob` uses the file and needs no network. For one file it runs:

```sh
cosign verify-blob --bundle <file>.sigstore.json \
  --certificate-identity https://github.com/192d-Wing/usg-plat/.github/workflows/packages.yml@refs/tags/v0.5.1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  <file>
```

Every bundle is checked against the exact tag, and every file against
`SHA256SUMS`. A signature proves the file was built by this repository's
`packages.yml` on a `v*` tag; it relies on GitHub's OIDC issuer and the
public Fulcio/Rekor services. When `gh` is installed the script also checks the build
provenance attestations with `gh attestation verify <file> --repo 192d-Wing/usg-plat
--signer-workflow 192d-Wing/usg-plat/.github/workflows/packages.yml
--source-ref refs/tags/v0.4.0`. From v0.4.0 a release has 15 files. The 4 new ones are the
`usg-plat-verify` and `usg-plat-pin-canary` `.deb` and `.rpm`. Install-time
enforcement comes from `usg-plat-verify`, above. The signing
path is verified end to end on the published v0.2.1 and v0.3.0 releases.

### Manual install

On a Linux host:

```bash
cargo build --release -p platd
sudo install -m 0755 target/release/platd /usr/bin/platd
sudo install -D -m 0755 deploy/systemd/plat-tun-setup.sh /usr/libexec/plat/plat-tun-setup.sh
sudo install -D -m 0755 deploy/systemd/plat-fwguard.sh /usr/libexec/plat/plat-fwguard.sh
sudo install -m 0644 deploy/systemd/platd.service deploy/systemd/plat-fwguard.service \
    deploy/systemd/plat-fwguard.timer /etc/systemd/system/
sudo install -D -m 0644 deploy/systemd/plat.tmpfiles.conf /usr/lib/tmpfiles.d/plat.conf
getent passwd plat >/dev/null || sudo useradd --system --user-group --no-create-home \
    --home-dir /nonexistent --shell /usr/sbin/nologin plat
getent group plat-log >/dev/null || sudo groupadd --system plat-log
sudo install -D -m 0640 -o root -g plat config/platd.example.toml /etc/plat/platd.toml   # then edit
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/plat.conf   # /var/log/plat must exist before the first start
sudo install -D -m 0644 deploy/systemd/nftables.service.d/plat-fwguard.conf \
    /etc/systemd/system/nftables.service.d/plat-fwguard.conf
sudo systemctl daemon-reload
sudo systemctl enable chrony-wait.service    # chrony; with systemd-timesyncd:
# sudo systemctl enable systemd-time-wait-sync.service
sudo systemctl enable --now plat-fwguard.timer   # guards on its own, also while platd is stopped
sudo systemctl enable --now platd
curl -s --retry 10 --retry-connrefused --retry-delay 1 127.0.0.1:9464/healthz   # listener is up a few seconds after start
curl -s 127.0.0.1:9464/metrics
```

Deployment notes:

- `plat-tun-setup.sh` runs as root from `ExecStartPre=+` and takes the config
  path as its argument (the unit passes `/etc/plat/platd.toml`). It needs
  `nft` (nftables) and `platd` at `/usr/bin/platd`, reads the interface, NAT64
  prefix, client prefixes and this node's pool slice from
  `platd check-config --format env`, creates the multiqueue TUN owned by
  `plat:plat`, installs the `table inet plat` forward policy (default drop),
  routes only the NAT64 prefix and this node's slice to the TUN (every other
  route on the TUN, of any protocol, is removed), and enables forwarding
  last. Any mismatch aborts the start. Keys of `check-config --format env`
  it does not use are ignored; a line that is not `PLAT_*=` aborts.
- The forward policy is written to `/etc/nftables.d/plat.nft` and the glob
  line `include "/etc/nftables.d/*.nft"` is added once to
  `/etc/nftables.conf` (an exact `include "/etc/nftables.d/plat.nft"` from an
  earlier version is replaced by it), so `systemctl reload/restart nftables`
  restores the policy, and a missing `plat.nft` cannot break the host
  ruleset. A snapshot of the loaded table is kept in
  `/etc/nftables.d/plat.nft.expected`.
- With `translation.cross_node_hairpin = true` or a `steer_prefix` for this
  node, platd reads that snapshot before it starts, as the `plat` user, and
  refuses to start if it cannot. Only in that case, and only if `plat` cannot
  read it, the setup script gives others search permission on
  `/etc/nftables.d` (`chmod o+x`, normally 0750 to 0751). **This also changes
  a directory you had locked, for example 0700.** Local users can then read
  world-readable files there whose names they know, which includes the policy
  with your client and pool prefixes; they cannot list the directory. To
  avoid it, give `plat` access by group or ACL first. The script takes the
  change back if it does not help. Releases up to v0.5.1 do not do this:
  there platd does not start with `cross_node_hairpin = true` when the service
  created the directory itself; run `chmod o+x /etc/nftables.d` once.
- `plat-fwguard` compares the live `table inet plat` with that snapshot
  (counters ignored; without a snapshot it requires a default-drop forward
  chain) and, if it is missing or different while forwarding is on, turns
  IPv4/IPv6 forwarding off and logs an error to the journal (fail closed).
  It runs every 2 s from `plat-fwguard.timer` (enable it on its own, as
  above, so it also guards while platd is stopped) and at once after
  `nftables.service` starts, reloads or stops (the drop-in above). Restore
  with `systemctl restart platd`.
- Uninstall the forward policy: stop platd; disable the guard first
  (`systemctl disable --now plat-fwguard.timer`, remove
  `/etc/systemd/system/nftables.service.d/plat-fwguard.conf`,
  `systemctl daemon-reload`), otherwise it turns forwarding off when the
  table goes; then `rm /etc/nftables.d/plat.nft
  /etc/nftables.d/plat.nft.expected` and `nft delete table inet plat`.
  The `include "/etc/nftables.d/*.nft"` line can stay.
- Audit logs: `/var/log/plat` is `plat:plat-log` mode 2750, files 0640 group
  `plat-log`. The directory comes from `/usr/lib/tmpfiles.d/plat.conf`
  (not `LogsDirectory=`, which systemd re-applies as `plat:plat` 0750 after
  the setup script); the setup script creates the group, applies that file
  with `systemd-tmpfiles --create` (or sets owner, group and mode itself if
  it is missing) and re-groups existing log files. Log shippers and
  `verify-log` operators join `plat-log`; never add them to `plat`. When
  upgrading from a unit with `LogsDirectory=plat`, install the new unit and
  tmpfiles file, `systemctl daemon-reload`, then restart platd.
  The directory must exist before platd starts: `ReadWritePaths=/var/log/plat`
  is resolved when systemd builds the mount namespace, before `ExecStartPre=`,
  so a missing directory fails the start with `226/NAMESPACE`. Run the
  `systemd-tmpfiles --create` step above (after creating `plat` and
  `plat-log`); at boot `systemd-tmpfiles-setup.service` recreates it.
- Clock: the unit orders after `time-sync.target`. Enable the wait unit of
  your time daemon (`chrony-wait.service` for chrony,
  `systemd-time-wait-sync.service` for systemd-timesyncd);
  `systemd-time-wait-sync` can wait forever under chrony.
- The unit stops restarting after 5 failed starts in 60 s
  (`systemctl reset-failed platd` after fixing the cause).
- The daemon runs with no capabilities. Size `MemoryMax` in the unit for
  your `nat64.max_sessions` (formula in the unit file; the shipped 8G covers
  the default 4 M sessions). `platd check-config` prints the required memory
  (`PLAT_MEMORY_REQUIRED_BYTES` with `--format env`) and warns when the
  installed unit's (or `--unit <file>`'s) `MemoryMax` is lower. `platd run`
  refuses to start when the requirement exceeds its cgroup v2 `memory.max`
  (the smallest along the cgroup path) or 90 % of RAM, so a mis-sized node
  fails its start instead of being OOM-killed under load (POAM-021).
- The Linux-specific behaviour (unit sandbox, forward policy and guard, TUN
  attach, audit lifecycle) was verified on one Ubuntu 24.04 / systemd 255
  host; results and open items are in
  `docs/compliance/LINUX_VERIFICATION.md`.
- Verify the audit log chain (live file and rotated files together):
  `platd verify-log /var/log/plat/nat64-audit.jsonl /var/log/plat/nat64-audit.jsonl.*`
  (exit 0 = verified and linked, including gaps announced with their exact
  size; 1 = verification failure, unverified tail or unaccounted gap; 2 = I/O
  error; 3 = recovery gap after a damaged start, check it against the remote
  copy, `--allow-recovery` accepts it; see `docs/compliance/SIEM_LOGGING.md`).

Configuration changes to note when upgrading from an earlier build:

- OCSP/CRL DNS now uses the built-in resolver (see the TLS notes; nsswitch
  is not consulted, POAM-045). Names are looked up exactly as given: no
  search list, and single-label names are refused. The gauge
  `plat_revocation_resolver_threads` is removed. Alert instead on
  `plat_revocation_resolver_inflight` (max 32), `plat_revocation_resolver_queued`
  (max 64) and `plat_revocation_resolve_failures_total{reason="saturated"|"error"}`.

- `translation.allow_non_global_destinations` defaults to `false`: RFC 1918,
  100.64/10, documentation and other RFC 6890 non-global IPv4 space is
  denied as a destination (and as an inbound data source) under every
  prefix. A network-specific-prefix deployment that must reach such space
  sets it to `true`. The Well-Known Prefix cannot be combined with a
  non-global pool.
- `nat64.aggregate_prefix_len` (default 56) and
  `nat64.max_subscribers_per_aggregate` (default 256) cap the subscribers
  inside one aggregate prefix (a /48 holder gets at most 256 /64
  subscribers; refusals count `aggregate_subscriber_limit` and log a
  `nat_resource_limit` record). `aggregate_prefix_len` must not exceed
  `subscriber_prefix_len`: a config with `subscriber_prefix_len` below 56
  must set it (equal turns the limit off).
- `audit.on_overflow = "refuse_new_bindings"` (the default) requires
  `[audit.file]`; a syslog-only config must set `on_overflow =
  "drop_and_alert"`.
- New keys: `translation.lowest_ipv6_mtu`, `icmp_errors_per_sec`, `copy_tos`,
  `wkp_non_global_icmp_errors`, `allow_non_global_destinations`;
  `nat64.max_subscribers`; `audit.file.max_files`, `audit.file.min_free_bytes`.
- SIEM log schema is version 5 (FIPS status on `service_start`, `plat.reason`
  on `audit_remote_loss`, new management and revocation records); audit
  files written by schema 1 (chain v1) no longer verify.
- **FIPS:** `tls.require_fips = true` is the default: `platd` refuses to
  start unless the AWS-LC FIPS module is active, even with no TLS configured.
  `check-config` and `/metrics` (`plat_fips_mode`) show the status.
  The module is AWS-LC-FIPS 4.2.0 (`aws-lc-fips-sys` ~0.14.4) — submitted to
  NIST (Modules In Process), not yet validated. The `aws-lc-fips-sys` README's
  "3.0.x" statement is out of date. Certificates #5298/#5314 (v3.1) do not
  cover this build (POAM-026).
- **Breaking:** `management.tls.allowed_clients` entries must be typed:
  `cn:<CN>`, `dns:<DNS SAN>`, `uri:<URI SAN>` or `sha256:<64 hex>`
  (certificate fingerprint). Bare entries fail validation.
- A non-loopback `management.listen` requires `[management.tls]` (mutual
  TLS, client certificate required); with it there is no plaintext listener.
  `management.tls.max_connections_per_ip` (default 2, 1..=64, capped at
  `max_connections`) counts IPv4 per address and IPv6 per /64; a ClientHello
  must arrive within 2 s.
- `tls.pq_hybrid = true` (default) offers X25519MLKEM768 first. For an NIAP
  NDcPP evaluated configuration set `pq_hybrid = false` (P-256/P-384 only).
- Revocation checking (`tls.revocation.mode = "hard_fail"` by default)
  rejects a peer whose status cannot be determined: make OCSP responders or
  CRL distribution points reachable, or configure `crl.files`/`crl.urls`.
  Responder and CDP host names are resolved by a built-in DNS resolver
  (hickory, plain UDP/TCP 53, one `plat-dns` thread), bounded by the
  revocation deadline. It reads `/etc/resolv.conf` (re-read on change) and
  `/etc/hosts`, or the nameservers in `[tls.revocation.resolver]`.
  **nsswitch is not consulted** (POAM-045): names served only by sss, mdns,
  nss-resolve, LDAP/NIS or myhostname do not resolve. The systemd-resolved
  stub (127.0.0.53) works. If host output is filtered, allow udp/tcp 53 from
  the `plat` user to the configured nameservers. IP-literal URLs skip DNS.
- The unit now sets `StateDirectory=plat/revocation` (0700) for the optional
  `tls.revocation.cache_dir = "/var/lib/plat/revocation"`, which holds
  verified CRLs and `crl-numbers` (cRLNumber rollback marks).
- `check-config` (both formats) loads every TLS file and exits 2 on a
  missing file or bad key permissions; key files with setuid/setgid/sticky
  bits, or that are not regular files, are rejected.
  Install key files owned by `plat` (mode 0600/0400/0640/0440) or by root
  with group `plat` (mode 0640/0440), e.g.
  `sudo install -D -m 0640 -o root -g plat server.key /etc/plat/tls/server.key`;
  certificates may be 0644.
- TLS syslog collectors must support TLS 1.3 (RFC 5425 TLS 1.2 is not
  offered).
- **Breaking (POAM-020):** `audit.file.min_free_bytes = 0` (and any value
  below 1048576) is refused; the storage-capacity warning (AU-5(1)) can no
  longer be disabled. Remove the key to get the default, max(2 ×
  `max_bytes`, 1 GiB), or set a value ≥ 1 MiB. Configs that omitted it now
  get that default: the volume needs that much free space or new bindings
  are refused. `check-config` prints the effective value.
- Fragments and ICMP generation (branch `feat/protocol-completeness`,
  unreleased):
  - **Breaking:** `translation.icmp_errors_per_sec` must be 0 or at least 4
    (a quarter of the per-worker bucket is reserved for Packet Too Big and
    Fragmentation Needed); a config with 1–3 fails validation.
  - New `[translation.fragments]` (per worker, preallocated at start; the
    defaults use about 1 MiB per worker and `check-config` prints the
    figure, maximum 64 MiB): `max_entries` (4096), `timeout_ms` (2000, below
    the UDP and ICMP timeouts), `max_fragments_per_datagram` (64),
    `max_buffered_fragments` (64, 0 = off), `buffer_slot_bytes` (1536),
    `reassembly_slots` (4), `max_reassembly_bytes` (65535),
    `udp_zero_checksum` (`"reassemble"` or `"drop"`).
  - New ICMP switches under `[translation]`: `send_time_exceeded`,
    `send_unreachable`, `send_param_problem` (default `true`),
    `send_inbound_unreachable`, `send_source_route_failed` (default
    `false`), and optional `icmp_source_v6` (source of locally generated
    ICMPv6 errors; unset = the synthesized destination).
  - Behaviour: non-first fragments are now translated (they were dropped);
    TTL / Hop Limit 1 now gets Time Exceeded (inbound only when the filter
    admits the packet, otherwise counted `no_binding` / `filtered`);
    subscribers get ICMPv6 Destination Unreachable when a limit refuses a
    mapping (not for `port_exhausted` in a cluster slice pool).
  - Fragment state is per worker; keep the kernel's default TUN queue
    selection (fragments of one datagram stay on one queue, verified in
    `docs/compliance/LINUX_VERIFICATION.md` L24).

<!-- --8<-- [end:quickstart] -->

## Cluster and HA install

Two or more translators can share one pool with per-slice failover
(`partition = "slices"`, `[cluster.ha]`; see `ARCHITECTURE.md`). HA is off by
default. On every node, after the single-node install above:

```bash
# Hooks: root-owned, not group/world-writable (platd refuses them otherwise).
sudo install -D -m 0755 -o root -g root deploy/hooks/frr-announce.sh /usr/libexec/plat/frr-announce.sh
sudo install -D -m 0755 -o root -g root deploy/hooks/frr-withdraw.sh /usr/libexec/plat/frr-withdraw.sh
sudo usermod -aG frrvty plat          # the example hooks call vtysh as plat
sudo install -d -m 0700 -o plat -g plat /var/lib/plat/cluster   # cluster.ha.state_dir
# Peer certificate, key and CA (the key root:plat 0640, as for the other TLS keys).
sudo install -D -m 0644 cluster.crt /etc/plat/tls/cluster.crt
sudo install -D -m 0640 -o root -g plat cluster.key /etc/plat/tls/cluster.key
sudo install -D -m 0644 ca.crt /etc/plat/tls/ca.crt
platd check-config -c /etc/plat/platd.toml   # prints the slice table and this node's primary/backup slices
```

- **Peer certificates** are used both to accept and to dial peers (mutual
  TLS), so each node and witness certificate needs **both the `serverAuth`
  and `clientAuth` extended key usages**, and a SAN matching its
  `identity` (e.g. `dns:plat-1.cluster.example`). Every member must have the
  same `[cluster]` and pool settings, `translation.cross_node_hairpin`,
  `nat64.aggregate_prefix_len` and `nat64.max_subscribers_per_aggregate`
  (`cluster_interfaces` is node-local and may differ): a different
  configuration digest is
  refused (`digest_mismatch`), and so is a second node with the same id
  (`duplicate_id`: a second connection for a live id, a peer claiming the
  receiver's own id, or a claim of a connected member's id with another
  member's certificate or from another address; `/healthz` reports degraded
  for 60 s on the node that refused it). The digest does not cover
  `translation.nat64_prefix`, `cluster.steering.mode` and the members'
  `steer_prefix`, so a difference there is not refused: keep them equal
  yourself (the mode may differ during a planned change).
- **Cross-node hairpin**: a subscriber reaching another subscriber's
  mapping in a slice owned by another node arrives from the wire with a pool
  source. That is refused by default (`src_not_allowed`), because an
  external attacker can forge the same source. To allow it, set
  `translation.cross_node_hairpin = true` and list the cluster-internal
  interfaces in `translation.cluster_interfaces`; `plat-tun-setup.sh` then
  drops pool sources on every other interface, and platd refuses to start
  if that rule is missing (POAM-024). Those interfaces must carry only peer
  traffic.
- **Witness**: a two-node cluster needs a third voter for automatic failover.
  Run `platd witness` (same binary, own mTLS certificate, votes only, holds no
  state) on a small third host and set `cluster.ha.witness`. Its file needs an
  `[audit]` section with a file or syslog destination (it refuses to start
  without one). Without a
  witness, `auto_failover` is forced off: state is still replicated, and a
  takeover needs the operator. Clusters of three or more members use a
  majority of members.
- **Hooks**: platd does not speak BGP. On acquire it runs
  `hooks.announce <slice-cidr> <epoch> <reason>`, on release
  `hooks.withdraw` with the same arguments (exec'd with argv, serialized, in
  its own process group, which is killed as a whole after `hook_timeout_ms`),
  and each run is audited as `cluster_hook`. The hook and every directory
  above it must be owned by root (or the plat user) and not group- or
  world-writable; this is checked at start and again before each run.
  The example hooks drive FRR (`network <cidr>`; FRR needs one `router bgp`
  and `no bgp network import-check`) and also maintain
  `<state_dir>/announce.d/<a.b.c.d_len>` for bird/exabgp. Exit codes: 0 ok,
  64 bad arguments, 69 vtysh or `router bgp` missing, 73 announce file error,
  75 vtysh refused. A failing hook leaves the slice active; alert on
  `plat_cluster_hook_failures_total`. Use BFD on the BGP sessions so a
  crashed node's routes go away within about a second.
- **IPv6 prefix announcement (tie it to platd and slice ownership)**: the
  NAT64 IPv6 prefix (e.g. `64:ff9b:1::/96`) must not stay announced from a
  node whose platd is down, or ECMP keeps sending that node its share of
  subscribers (BGP and BFD stay up when only platd dies). With HA it must
  also not be announced by a node that owns no slice (a restarted or
  rejoining standby waiting for failback), which would drop that share as
  `missteered`/`wrong_node` (D-2). Do not use a static FRR `network` for it.
  Install the shipped helper and drop-ins instead:

  ```bash
  sudo install -D -m 0755 -o root -g root deploy/systemd/plat-v6-announce.sh /usr/libexec/plat/plat-v6-announce.sh
  # PLAT_V6_MODE=cluster with [cluster.ha]; omit (standalone) otherwise.
  # PLAT_STATE_DIR only if cluster.ha.state_dir is not /var/lib/plat/cluster.
  printf 'PLAT_BGP_ASN=64513\nPLAT_NAT64_PREFIX=64:ff9b:1::/96\nPLAT_V6_MODE=cluster\n' | sudo tee /etc/default/plat-v6-announce
  sudo install -D -m 0644 deploy/systemd/platd.service.d.example/v6-announce.conf /etc/systemd/system/platd.service.d/v6-announce.conf
  sudo install -D -m 0644 deploy/systemd/frr.service.d.example/plat-v6-announce.conf /etc/systemd/system/frr.service.d/plat-v6-announce.conf
  sudo systemctl daemon-reload
  ```

  Standalone: `ExecStartPost=` announces. Cluster: the prefix follows the
  slices. platd writes `<state_dir>/announce.d/` before each slice hook,
  and the shipped `frr-announce.sh`/`frr-withdraw.sh` then run
  `plat-v6-announce.sh slices`, which announces the prefix while
  `announce.d` holds at least one slice of the current platd lifetime
  (first acquire, 0 → 1) and withdraws it when the last one is released
  (1 → 0). Custom hooks must call `plat-v6-announce.sh slices` the same way.
- **Crash cleanup (D-3)**: with `[cluster.ha]` and the FRR hooks, install
  the drop-in above even without the IPv6 settings. A `kill -9` runs no
  withdraw hook, so FRR would keep every slice `network` and `announce.d`
  would keep stale files. The drop-in handles this:
  - `ExecStopPost=` (`off`) runs after every exit, including SIGKILL. It
    withdraws every slice listed in `announce.d`, plus any FRR IPv4
    `network` inside `PLAT_V4_POOL` (optional, e.g.
    `PLAT_V4_POOL="192.0.2.0/24"`), then empties `announce.d` and withdraws
    the IPv6 prefix. It is idempotent, and safe with FRR down (the files are
    still cleared).
  - `ExecStartPre=` (`prestart`) does the same cleanup before platd starts.
    It then writes platd's `INVOCATION_ID` to `/run/plat-announce.owner`.
    Slice files count only while that file exists and, for the FRR `sync`,
    only while it matches platd's current InvocationID. Files from an
    earlier, crashed platd therefore never cause an announcement.
  - `ExecStartPost=` applies the (empty) state, so nothing is announced
    until a slice hook runs for an Active slice.
  - The FRR drop-in (`sync`) withdraws everything while platd is down.
    While platd runs, it re-announces only the current lifetime's slices,
    and the prefix only while one exists.
- **Subscriber home**: a subscriber (`/64` by default) is homed on every
  node that holds one of its port blocks. The home a node announces to its
  peers (`SubHome`) is the slice of the subscriber's first block in an
  Active slice. Peers re-announce all homes on link up, on every view
  change and on every slice acquisition. A node that holds none of a
  subscriber's blocks, while a peer has announced it, counts new traffic
  for it as `plat_cluster_steer_missteered_total` and, with
  `steering.mode = "drop"`, drops it as `missteered` without allocating.
  With `"forward"` it sends the packet to the owner (below).
  After a takeover or failback a long-lived subscriber can hold blocks in
  slices owned by both nodes. It is then homed on both: each node
  translates with its own blocks, each attributed by that node's
  allocate/adopt records, and no block is ever held by two nodes. Such a
  subscriber is not mis-steered on either node. Its blocks drift back to a
  single home as they idle out and are released.
- **Known issue, failback (POAM-017(b))**: a subscriber that first connects
  while a node is down can lose all connectivity when that node returns: the
  router may send it to the returned node while its port block stays on the
  other, or the reverse. Seen with the default settings on v0.5.1; the one
  outage timed on the test VMs lasted 2 h 19 min, and it can last longer
  while the IPv4 side keeps sending. The same
  can follow a crash with three or more members: in a VM run with `drop`, the
  crash of one of three cut off 5 of 16 subscribers. **`drop` is still the
  default, so this still happens unless you enable `forward`** (next item;
  after v0.5.1).
  Watch `plat_cluster_steer_missteered_total` and
  `plat_drops_total{reason="tcp_no_state"}` after a failback; the first does
  not count TCP segments of existing connections. Without `forward` two
  settings help, neither is a fix:
  - `mode = "count"` under `[cluster.steering]`, on every node: the node that
    receives the subscriber serves its **new** connections. TCP connections
    already open on the other node still die. The subscriber can then have
    one IPv4 address per node, its UDP flows can change address and port, and
    per-subscriber limits apply per node. Both addresses are attributed by
    their own audit records.
  - `failback_delay_secs = 0` (manual failback) lets you choose when it can
    happen.

  Both are read at start, and restarting a node moves its slices, which can
  itself trigger the problem. Change them in a maintenance window, one node
  at a time, waiting until the restarted node is in sync.
- **Forwarding to the owner (`steering.mode = "forward"`, opt-in, after
  v0.5.1)**: a node that receives a packet of a subscriber homed on another
  member sends it there, so failback and growth do not cut subscribers off.
  Tested on arm64 VMs with small tables only: failback and growth with two
  data members, a crash with three. No subscriber was cut off, but some
  checks failed (LINUX_VERIFICATION, "Steering mode `forward`").

  Requirements:
  - **An isolated cluster network that is not the access network.** The
    packets cross it in clear text, and the rules check the interface, not
    the sender (POAM-049).
  - HA, `nat64.paired_pooling = true` (the default; in the digest, so change
    it on all members together), and the same `translation.nat64_prefix` on
    every member. A different prefix is not detected: servers then drop the
    forwarded packets.
  - One /96 `steer_prefix` per member, listed for every member on every node,
    and the cluster interfaces in `translation.cluster_interfaces`. The prefix
    must not contain any cluster address or `icmp_source_v6`.
  - On every node a persistent route for each **peer's** /96 to that peer over
    the cluster network, for example
    `ip -6 route add 2001:db8:5e:2::/96 via <peer cluster address> dev eth1`.
    Do not add the node's own prefix (the setup script routes it to the TUN)
    and do not announce these prefixes to the access edge or upstream.
  - `translation.ipv6_mtu` not above the path MTU between the members. It is
    also the largest packet sent on; longer ones get Packet Too Big. Lowering
    it also lowers the size of **all** translated IPv4 to IPv6 packets. If it
    is too high, large packets are lost silently.
  - No host firewall rule that drops packets conntrack calls invalid;
    forwarded packets are among them. The setup script warns, but does not see
    iptables-legacy rules, jumps to a chain that drops, or rules loaded later.
    A reverse-path filter must accept client sources on the cluster interface
    (not tested).

  Enable it one node at a time, waiting for sync after each restart, in a
  maintenance window (restarts move slices, and the known issue above can
  occur until the last step is done):
  1. Upgrade **every** node, configuration unchanged. v0.5.1 rejects the new
     keys. With an older peer present a node in `forward` can wait up to 30 s
     before it takes its first slice or is ready for failback (5 s if that
     peer announces nothing).
  2. On every node add the prefixes and interfaces and the routes, mode still
     `drop`. The node now accepts forwarded packets.
  3. Set `mode = "forward"` node by node.

  After each restart look for `plat-tun-setup: warning:` and for
  `steering mode ...; steering prefixes: ...` in the journal, and compare the
  latter between nodes. It is a journal line, not an audit record.

  Watch `plat_cluster_steer_forwarded_total` against
  `plat_cluster_steer_received_total` on the other nodes: a broken path between
  the members shows only there. `plat_cluster_steer_missteered_total` rises in
  normal operation in this mode.

  Limits:
  - A subscriber can still get a second home, and so a second IPv4 address,
    when its first packets reach two nodes within milliseconds (a Linux edge
    router does this while the link-layer addresses of its next hops are
    unresolved, so keep them resolved), when a home
    announcement is lost or the directory is full, when the wait for homes at
    start ran out (`plat_cluster_homes_unconfirmed_total`), next to a node on
    `drop`, `count` or an older version, or if `count` gave it two before. It
    lasts until the subscriber is idle on one node.
    `plat_cluster_dual_home_total` reports it; alert on that metric only in
    `forward`, because in the other modes two homes are normal.
  - Packets of **one** forwarded subscriber do not scale across workers: they
    share one lock on the first node. In a bench on a busy macOS host, one
    worker forwarded about 17 million packets/s for a single subscriber and
    eight workers about 3.7 million (engine only, no I/O). Other subscribers
    are affected only on the same table shard.
  - A forwarded packet costs work on two nodes. Allow for it after an outage.
  - A growth step still moves all affected slices at once (POAM-017(a)).
  - In every mode the route hooks run one after another. After a failback of
    10 slices the last route moved 1 to 2 s after the takeover on the test VMs
    (3.8 s once); return traffic of that slice goes to the old owner until
    then, so flows can pause (POAM-017(a)).
- **ECMP hash**: the router must hash the IPv6 side on the source address
  only. On a Linux router the default policy 0 also uses the flow label and
  splits a subscriber across nodes. Use:

  ```bash
  sudo sysctl -w net.ipv6.fib_multipath_hash_fields=0x1 net.ipv6.fib_multipath_hash_policy=3
  ```

- **Do not restart both nodes together**: a node that takes over slices
  without a synced copy holds back their port blocks for
  `takeover_quarantine_secs` (default 600), and new subscribers can be
  refused (`port_exhausted`) until then. Restart one node, wait until it is
  in sync, then the other.
- **Failback** waits for `failback_delay_secs` **and** until the returning
  member reports every slice it backs up in sync (`plat_cluster_slices{state="backup_syncing"} 0`
  on that member). A backup that sees a replication gap asks its primary for
  a new snapshot; an awaited snapshot or reservation ack that does not come
  within 3 s of the queue draining restarts the snapshot
  (`plat_cluster_repl_ack_timeouts_total`). Lost replication is counted in
  `plat_cluster_repl_dropped_total{reason="ring|peer_queue|link|gap"}`.
- **Routing**: with HA, `plat-tun-setup.sh` routes the whole pool to the TUN
  on every node (ownership moves at run time; platd drops traffic for slices it
  does not own), and upstream routing follows only the hook announcements.
- **Manual takeover** (witness-less two-node clusters, or a lost quorum):
  `sudo platd cluster takeover --member <id>` on the surviving node, over the
  local Unix socket (root or the plat user only, by peer credentials), audited
  as `cluster_operator_command`. Only use it once the other node is known to
  be down (powered off or fenced), since the cluster cannot then prevent two
  owners. It is refused while the member's peer link is up; `--force`
  overrides that and serves the slices only after the takeover wait
  (`lease_ms * (1 + drift_margin_pct/100) + 200 ms`). `platd cluster restore
  --member <id>` hands the slices back.
- **Test bed**: `deploy/lima/` (plat-linux-2, plat-edge) and
  `deploy/tests/cluster/` (setup.sh, failure cases F1-F13 via run-all.sh,
  `PLAT_STEERING=drop|count|forward`, `steer-check.sh`,
  attrib-check.sh; `xdp-setup.sh` then `f14-xdp-fence-takeover.sh` for
  the XDP fast path on both nodes, LINUX_VERIFICATION L30). The VMs share the Lima `user-v2` network (no host
  prerequisite beyond Lima; add it to an existing plat-linux with
  `limactl edit plat-linux --network lima:user-v2`), with a VXLAN overlay
  for the test addresses.

## XDP fast path (`[xdp]`, optional, off by default)

An eBPF/XDP program on the physical NICs can forward packets of established
UDP sessions without the TUN (POAM-016 Phase 1; design in
`ARCHITECTURE.md`). It is **off by default**: without an `[xdp]` section,
or with `enabled = false`, the data plane is TUN-only and the section is
not checked. Phase 1 is code-complete, deploy units included (WU6). Packages
built with plain `make packages` carry the loader and the XDP units but not
the `xdp` feature, so the loader refuses to attach; build them with
`make packages XDP=1`. The speed-up has not been measured (no bare-metal
benchmark yet, `docs/performance.md`), and the maximum worker `bib4` hold
(criterion ≤ 20 µs) is not measurable in the VM (0.3–0.9 ms with the
mirror off too, vCPU preemption) and stays open in POAM-016.

Requirements and constraints:

- **Linux 6.6 LTS or later.** The loader refuses older kernels. Native
  (driver) mode; `mode = "generic"` is for testing and is refused unless
  `allow_generic = true`. Not supported on `nohz_full` hosts: `platd`
  keeps the fast path off and records `xdp_fastpath_state` with reason
  `unsupported_host`.
- **Build.** `platd` and `plat-xdp-loader` built with the `xdp` feature
  (`make xdp` builds and checks the eBPF object and the feature builds;
  `make dist XDP=1` builds the release binaries and `make packages XDP=1`
  the packages with the fast path; all need the pinned `bpf-linker` from
  `deploy/tests/xdp/install-bpf-linker.sh`). Without `XDP=1` the loader
  has no embedded object and refuses to attach. A
  `platd` without the feature, or off Linux, refuses to start when
  `[xdp] enabled = true`.
- **Kernel setting.** `kernel.unprivileged_bpf_disabled` must be 1 or 2
  (the Debian and Ubuntu default is 2); the loader refuses otherwise.
- **What stays on the slow path.** The first packets of every flow (until
  its entries are published, about 1 ms), TCP, ICMP, fragments, IPv4
  options, IPv6 extension headers, VLAN-tagged frames, TTL / hop limit
  ≤ 2, packets above the MTU limits, IPv4 UDP with checksum 0, UDP
  datagrams longer than 1536 B, and **UDP whose checksum does not verify**
  (`plat_xdp_pass_total{reason="udp_csum_unverified"}`). Frames from local
  or container senders with TX checksum offload (`CHECKSUM_PARTIAL`, for
  example on a veth) carry an incomplete checksum and therefore always take
  the slow path.
- **`platd` and the loader restart together.** The loader creates fresh
  maps on every attach. A `platd` restarted alone is refused
  (`xdp_fastpath_state` reason `stale_maps`) and runs TUN-only until the
  loader is re-run.
- **Host filters.** Fast-path packets bypass nftables (other than the
  checks the program makes itself), `rp_filter` and tc: put site ACLs
  upstream or in the `platd` configuration (POAM-037).

Deployment (`deploy/systemd/`): a dedicated bpffs mounted at
`/run/plat/bpf` (`run-plat-bpf.mount`; `plat-xdp.tmpfiles.conf`, installed
as `/usr/lib/tmpfiles.d/plat-xdp.conf`, makes the root `2750 root:plat`),
the oneshot `plat-xdp.service` that runs
`/usr/libexec/plat/plat-xdp-loader attach --config /etc/plat/platd.toml`
with `CAP_BPF` and `CAP_NET_ADMIN` only (and `detach` on stop), and a
`platd.service` drop-in that orders `platd` after it and re-adds the `bpf`
system call. `platd` itself keeps no capabilities. The drop-in ships as an
example, `/usr/share/doc/platd/examples/platd.service.d/xdp.conf`; to
enable the fast path copy it to `/etc/systemd/system/platd.service.d/` and
run `systemctl daemon-reload`. `plat-xdp.service` is bound to
`platd.service` (`PartOf=`, `BindsTo=`), so restarting `platd` re-runs the
loader. The drop-in makes `platd` require the loader unit (`Requires=`), so
**stopping `plat-xdp.service` also stops `platd`**: the whole translator,
TUN path included, goes down; it does not fall back to TUN-only. To run
TUN-only, set `[xdp] enabled = false` (or remove the drop-in), run
`systemctl daemon-reload` and restart `platd`. If `plat-fwguard` finds a
program other than the one the loader attached, it detaches it and turns
forwarding off; restore with `systemctl restart platd`. Verified on one
Ubuntu 24.04 / kernel 6.8 aarch64 VM only
(`docs/compliance/LINUX_VERIFICATION.md` L26, L28, L29, L30, L31, L32 PASS; L27 partial
(veth only)).

CI checks the fast path on every change, on x86_64 and aarch64 runners, as
required status checks on `main`: `xdp build` (eBPF object, licence,
helper allow-list, no loops, reproducible build), `xdp vm` (verifier load
with `CAP_BPF` + `CAP_NET_ADMIN` only and the level-2 `BPF_PROG_TEST_RUN`
vectors on kernels 6.6, 6.12 and the latest) and `xdp core proptest`
(1 M differential cases against the full engine). The runtime checks
through the systemd units (L26–L32) are not part of CI and have been run on
the aarch64 VM only.

Manual install (from a source tree, after `make dist XDP=1`, which builds
both `platd` and the loader with the `xdp` feature; packages install the
same files, with the drop-in only as the example above):

```sh
install -m 0755 target/dist/platd /usr/bin/platd
install -D -m 0755 target/dist/plat-xdp-loader \
  /usr/libexec/plat/plat-xdp-loader
install -m 0644 deploy/systemd/plat-xdp.service \
  deploy/systemd/run-plat-bpf.mount /etc/systemd/system/
install -D -m 0644 deploy/systemd/plat-xdp.tmpfiles.conf \
  /usr/lib/tmpfiles.d/plat-xdp.conf
install -D -m 0644 deploy/systemd/platd.service.d.example/xdp.conf \
  /etc/systemd/system/platd.service.d/xdp.conf
systemctl daemon-reload
systemd-tmpfiles --create /usr/lib/tmpfiles.d/plat-xdp.conf
systemctl restart platd
```

```toml
[xdp]
enabled = true
mode = "native"
max_sessions = 1048576      # 4096..=nat64.max_sessions
heartbeat_ms = 250          # 50..=1000
deadline_ms = 1000          # >= 4 x heartbeat_ms; with HA <= the lease self-fence time
[[xdp.interfaces]]
name = "eth0"
role = "access"             # IPv6 -> IPv4
[[xdp.interfaces]]
name = "eth1"
role = "upstream"           # IPv4 -> IPv6
```

`platd check-config --format env` prints `PLAT_XDP`, `PLAT_XDP_IFACES` and
`PLAT_XDP_MAP_BYTES` (kernel map memory, for the loader unit's
`MemoryMax`). Watch `plat_xdp_*` in `/metrics` and the
`xdp_fastpath_state` records (`docs/compliance/SIEM_LOGGING.md`).

<!-- --8<-- [start:performance] -->
## Measured performance

Criterion point estimates from the round-2 performance re-check
(`make bench` with `--warm-up-time 1 --measurement-time 3`) on a macOS Apple
Silicon development host (8 performance + 4 efficiency cores).

| Bench | Result |
|-------|--------|
| `xlat/v6_to_v4_udp_1248B` (header translation only) | 27.8 ns/packet |
| `xlat/v4_to_v6_udp_1228B` | 25.1 ns/packet |
| `nat64/v6_to_v4_udp_existing_session` (parse + policy + state + translate) | 56.9 ns/packet |
| `nat64/v6_to_v4_existing_session_under_new_sub_flood_3t` (3 threads flooding new subscribers) | 55.3 ns/packet |
| `nat64/v4_to_v6_df0_fragmented_1428B` (DF=0 packet → 2 IPv6 fragments) | 74.9 ns/packet |
| `nat64/inbound_unsolicited_large_bib` (ADF miss, 4000 sessions in the BIB) | 29.8 ns/packet |
| `nat64/v6_to_v4_parallel_{1,2,4,8}t_x100k` (shared tables, ~100 k packets per run, includes thread spawn) | 9.36 / 5.13 / 2.98 / 2.12 ms (about 10.7 / 19.5 / 33.5 / 47.1 Mpps) |
| `audit/enqueue_try_send` (data-plane cost of a log record) | 16.7 ns |
| `audit/format_json` (logger thread) | 354 ns/record |
| `audit/format_cef` (syslog sender thread) | 194 ns/record |
| Logger end-to-end, file only (2 M records, review harness) | 641–648 k records/s |

In these engine-only benches, shared-table scaling at high thread counts is
limited by per-packet shard locks (POAM-015); with TUN I/O this cost is
negligible (see below). UDP syslog sends one datagram per record, batched
with `sendmmsg` on Linux: about 580 k records/s per destination on Linux
loopback (`audit_logger/udp_e2e_100k`; 310–360 k before POAM-018).

These are engine numbers without kernel I/O.

### Linux TUN data plane (indicative only)

> **Lima VM on Apple M2 Max, virtio, indicative only; validate on bare-metal
> x86 with a real NIC before sizing.** 6 vCPU, Ubuntu 24.04.5 aarch64, kernel
> 6.8; veth + multiqueue TUN, no NIC/RSS/IRQ cost; kernel pktgen shares the
> vCPUs with `platd`; no hardware PMU; run-to-run noise about ±10%.

Measured 2026-10-29 on `main` @a080417 (release build), UDP, 64 B and 512 B
payloads, 8–49152 flows on one subscriber, `pin_cpus = true`.

| Measurement | Result |
|-------------|--------|
| Per worker, v6→v4, worker at 100% CPU | about 0.45–0.62 Mpps (about 1.6–2.2 µs CPU per packet, kernel TUN work included); 512 B about 8% slower than 64 B |
| Scaling 1 → 2 workers | about 1.75× (0.558 → 0.966 Mpps at 4096 flows; 0.482 → 0.859 at 49152) |
| 4 workers | 1.05–1.60 Mpps; **generator-bound**, not a saturation point |
| Return path v4→v6, 4 workers | 1.20 Mpps translated (workers 95–96%), cost symmetric with v6→v4 |
| Worker CPU split (`perf record`, 1 worker saturated) | kernel 86% (TUN write + synchronous forwarding, TUN read, syscall entry/exit); engine + translation about 10%; lock operations about 0.7%, no futex/slow-path samples |

`platd` drop counters stayed at 0; all loss under overload was counted as
`plat_tun_tx_dropped_total` (kernel TUN queue full). Conclusion: on Linux TUN
the per-packet syscalls dominate (POAM-016), and shard locks are not material
at these rates (POAM-015). Raw results and the harness script are kept as
run evidence (`target/agent-workflow/linux-perf/`), not in the repository.

<!-- --8<-- [end:performance] -->

## Documentation

Browse it as a site with `make docs-serve` (Zensical); it is published to
https://192d-wing.github.io/usg-plat/ from `main`.

- `ARCHITECTURE.md`: data path, concurrency, cluster design
- `docs/compliance/SIEM_LOGGING.md`: log schema and SIEM correlation
- `docs/compliance/NIST_800-53_MAPPING.md`, `RFC_COMPLIANCE.md`, `POAM.md`
- `docs/compliance/LINUX_VERIFICATION.md`: Linux verification results
- `docs/install-verify.md`: install-time signature gate (`usg-plat-verify`) operator guide
- `ROADMAP.md`: current status, next steps and backlog
- `COAs.md`: courses of action for data-plane throughput (XDP hybrid selected)
- `docs/jool-comparison.md`: feature comparison with Jool
- `CLAUDE.md` (also read by Codex as `AGENTS.md`) and
  `.claude/skills/plat-workflow/`: development workflow for Claude Code and
  Codex (`.agents/skills/`, `.codex/agents/`)
