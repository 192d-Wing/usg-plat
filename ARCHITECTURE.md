# usg-plat Architecture

## Role

```mermaid
flowchart LR
    subgraph access["IPv6-only access"]
        clat["host ─ CLAT<br/>(RFC 6877)"]
    end
    subgraph plat["PLAT (this project)"]
        nat64["stateful NAT64 (RFC 6146)<br/>64:ff9b:1::/96 ⇄ pool"]
    end
    subgraph inet["IPv4 Internet"]
        server["server"]
    end
    clat <-- "IPv6" --> nat64
    nat64 <-- "IPv4" --> server
```

A CLAT turns a host's IPv4 traffic into IPv6 addressed to the NAT64 prefix;
the PLAT maps each subscriber's IPv6 transport addresses onto a shared IPv4
pool and translates headers in both directions. The example configuration
uses `64:ff9b:1::/96` (RFC 8215 local-use space); the Well-Known Prefix
`64:ff9b::/96` is also supported and then requires a global pool.

## Data path

```mermaid
flowchart TD
    tun["TUN plat0 (IFF_MULTI_QUEUE)<br/>kernel hashes flows to queues"]
    tun --> w0["worker 0"]
    tun --> w1["worker 1"]
    tun --> w2["worker 2"]
    tun --> wn["… worker N-1"]

    subgraph worker["each worker: one thread per CPU, pinned"]
        direction TB
        read["read into buf[64..]<br/>(64 B headroom for header growth)"]
        parse["parse<br/>(plat-packet, bounds-checked)"]
        frag["fragment table (per worker)<br/>non-first: header rewrite with the first fragment's mapping;<br/>early: hold; ICMP / zero-checksum UDP: reassemble"]
        policy["policy<br/>client prefix, RFC 6052 §3.1, non-global deny,<br/>filtering, ICMP error validation"]
        state["state<br/>sharded BIB/session lookup; create on first packet"]
        rewrite["rewrite in place<br/>(plat-xlat, RFC 1624 incremental checksums)"]
        write["write back to the same queue:<br/>one packet (Verdict::Forward),<br/>fragments (Verdict::ForwardFragments),<br/>nothing for a held fragment (Verdict::Consumed),<br/>or a locally generated ICMP error"]
        read --> parse --> policy --> state --> rewrite --> write
        parse --> frag --> rewrite
    end

    w0 & w1 & w2 & wn --> read
    write --> tx["same TUN queue (TX)"]
    state -- "AuditSink::emit (try_send)" --> logger["logger thread"]
    logger --> sinks["file + syslog"]
```

- **No per-packet allocation.** Each worker owns a 64 KiB packet buffer, a
  scratch area (ICMP errors and reassembly output; at least 2 KiB), a
  72 KiB output-fragment buffer (up to 128 packets), its fragment table and
  its IPv4 Identification table, all allocated once. Translation rewrites the header in front of the payload
  instead of copying it.
- **Fragmentation (RFC 7915 §4).** A DF=0 IPv4 packet whose IPv6 form exceeds
  `translation.lowest_ipv6_mtu` (default 1280) is split into IPv6 fragments
  in the worker's fragment buffer; the worker transmits each in order. A DF=1
  packet that does not fit gets a rate-limited ICMPv4 Fragmentation Needed,
  decided before the session update and only when the read-only
  `State::filter_inbound` admits it. An IPv6 packet of at most 1280 bytes
  whose IPv4 form exceeds `ipv4_mtu` is sent as IPv4 fragments (DF=0); a
  larger one gets an ICMPv6 Packet Too Big. The token bucket
  (`translation.icmp_errors_per_sec`) is per worker and shared by every
  locally generated error; a quarter is reserved for Packet Too Big and
  Fragmentation Needed.
- **Fragments (RFC 6146 §3.4, `crates/plat-nat64/src/frag.rs`).** Each
  worker owns a preallocated, randomly keyed 4-way set-associative table
  keyed by (src, dst, Identification, protocol, direction), sized by
  `[translation.fragments]`. The first fragment of a TCP/UDP datagram takes
  the normal path (filters, mapping, audit) and stores its translation;
  non-first fragments are translated by a header rewrite with that mapping,
  without a shard lock, and are re-checked against the pool slice. Fragments
  that arrive early are held in a bounded slot pool and flushed after the
  first fragment. Fragmented ICMP echo, ICMP errors and zero-checksum IPv4
  UDP are reassembled in a few bounded slots and then run the normal path.
  Entries expire `timeout_ms` after the first fragment (housekeeping every
  64 packets and on an idle receive); overlaps poison the datagram
  (RFC 5722); per-source caps keep one source from filling the table,
  buffer or slots. Locally generated errors quoting fragments we sent are
  mapped through alias entries. State is per worker: a fragment that reaches
  another worker is dropped (POAM-035; Linux multiqueue TUN kept fragments of
  one datagram on one queue in LINUX_VERIFICATION L24). A stored mapping has
  no BIB generation (POAM-034).
- **IPv4 Identification (RFC 7739 §5.3, `crates/plat-nat64/src/ident.rs`).**
  Each worker has 4096 16-bit counters with random initial values; a keyed
  hash of (source, destination, protocol) with a per-engine random key picks
  the counter and a per-flow offset; each packet advances the counter by a
  random 1..=8. A fragmented IPv6 datagram gets one fresh ID for all its
  IPv4 fragments. The key is redacted from `Debug`.
- **Locally generated ICMP errors.** Time Exceeded (both directions),
  Destination Unreachable when no mapping can be created, Parameter Problem
  for an active Routing header, opt-in inbound Unreachable and Source Route
  Failed; never about an ICMP error or a non-first fragment. See
  `docs/compliance/RFC_COMPLIANCE.md` for the deviations.
- **Back-pressure.** A full TUN queue (`EAGAIN`) drops the packet at once and
  counts `tx_queue_full`; the worker never sleeps on transmit.
- **Two shard locks per steady-state packet**: `bib6` (IPv6 key → IPv4 key)
  and `bib4` (session update). Shards are cache-line padded `parking_lot`
  mutexes; the shard count (default 1024) is far above the core count, so
  contention is rare.
- **Coarse clock.** Session timers read one relaxed atomic advanced every
  10 ms by a ticker thread instead of calling the OS per packet.
- **Counters** are per-worker, cache-line padded, relaxed atomics; metrics
  sum them.

### Performance profile on Linux

A TUN measurement in a Lima VM (Apple M2 Max, virtio; indicative only, see
README "Measured performance") showed TUN I/O dominating: about 86% of a
saturated worker's CPU is in the kernel (read and write syscalls, and the
forwarding of the translated packet, which runs synchronously inside
`write()`). The engine and translation take about 10%; shard-lock operations
about 0.7%, with no futex or slow-path samples, so locks are negligible at TUN
rates (about 0.45–0.62 Mpps per worker). Further throughput needs a different
I/O backend (POAM-016), not lock changes (POAM-015).

### XDP fast path (POAM-016 Phase 1, `[xdp]`, off by default)

An optional eBPF/XDP program on the physical NICs forwards packets of
**established UDP sessions** in both directions without entering the TUN.
`platd` stays the only creator of state; every other packet goes to the
slow path above, unchanged. Without `[xdp]` (or with `enabled = false`, or
a `platd` built without the `xdp` cargo feature) the data plane is TUN-only
and none of this runs. Minimum kernel: **Linux 6.6 LTS** (the loader
refuses older kernels, `plat_xdp::load::check_kernel`). Status: code
complete, deploy units included (WU6; verified on one Ubuntu 24.04 /
kernel 6.8 aarch64 VM, LINUX_VERIFICATION L26, L28, L29, L30, L31, L32 PASS; L27 partial (veth only)); the speed-up is
not measured, x86_64 / bare metal are not verified, and the maximum worker `bib4` hold (criterion ≤ 20 µs) is not measurable in the VM (0.3–0.9 ms with the mirror off too, vCPU preemption) and stays open in POAM-016.

```mermaid
flowchart TD
    nic["access / upstream NIC<br/>(XDP plat_xdp, native mode)"]
    nic --> fp{"fixed-layout UDP?<br/>checksum verifies?<br/>OUT6 / IN4 hit, slot LIVE, echo,<br/>slice Active + gen, deadline,<br/>TTL > 2, size, FIB, egress"}
    fp -- "all yes: rewrite (plat-xdp-core),<br/>XDP_REDIRECT (devmap TX)" --> out["other NIC TX"]
    fp -- "any no: XDP_PASS, frame unmodified" --> kern["kernel rx → nft inet plat → route → TUN plat0"]
    kern --> platd["platd worker (unchanged)"]
    platd -- "session create / slow-path hit:<br/>slot PENDING under bib4" --> pub["plat-xdp-pub:<br/>insert IN4, OUT6; PENDING → LIVE"]
```

- **Crates.** `plat-xdp-core` (`no_std`, `forbid(unsafe_code)`): ABI types,
  the fixed-layout classifier, the rewrite and the RFC 1624 arithmetic,
  shared by the program and the host tests. `plat-xdp-ebpf`: the program
  (Aya); all `unsafe` is in `src/ctx.rs`. `plat-xdp`
  (`forbid(unsafe_code)`): loader library, pinned-map writer
  (`XdpMirror`), slot allocator, publisher and control threads, stats.
  `services/plat-xdp-loader`: the privileged `attach` / `detach` /
  `status` binary. `plat-io` adds `bpf_obj.rs` (pin open and map syscalls),
  `bpf_mmap.rs` (shared views of mmapable arrays) and `netdev.rs` (ifindex
  and MTU).
- **What the program forwards.** Ethernet + IPv6 or IPv4 (IHL 5, not a
  fragment) + UDP with fixed offsets, destination MAC of the ingress
  interface, ingress role allowing the direction, UDP length consistent,
  non-zero checksum, TTL / hop limit > 2 (output = input − 2, the same as
  the two kernel hops of the TUN path), an exact `OUT6` / `IN4` key whose
  `SLOT` record is `LIVE` and echoes the packet's addresses and ports, the
  record's slice `Active` with the same generation, `CONTROL` enabled and
  its dead-man deadline in the future, the translated size within the MTU
  limits, `bpf_fib_lookup` from the TUN's ifindex returning `SUCCESS`
  (so `FWD_DISABLED` from `plat-fwguard` stops the fast path) and the
  egress interface in `EGRESS`. Anything else is passed with a counted
  reason (`plat_xdp_pass_total{reason}`). TCP, ICMP, fragments, IPv4
  options, IPv6 extension headers, VLAN, multicast and hairpins never take
  the fast path. The program writes nothing before its last decline
  point; a failed bounds re-check after the head adjustment is
  `XDP_ABORTED` (`plat_xdp_aborted_total`).
- **Checksum verification.** The rewrite updates the UDP checksum
  incrementally, which is only correct for a complete checksum. The
  program therefore verifies the full UDP checksum (pseudo-header, header,
  payload) before it takes a frame and passes frames that do not verify
  (`udp_csum_unverified`), such as `CHECKSUM_PARTIAL` frames from local or
  container senders with TX checksum offload. UDP datagrams longer than
  1536 B (`CSUM_MAX_L4`) always take the slow path.
- **Maps** are created by the loader, sized from `xdp.max_sessions`
  (`SLOT` is ⌈1.25 × max_sessions⌉) and pinned under the dedicated bpffs at
  `/run/plat/bpf`: `OUT6`, `IN4`, `SLOT`, `SLICE`, `CONTROL` read-write for
  group `plat`; `CONFIG` (frozen), `STATS`, `FWD`, `IFACES`, `EGRESS`
  read-only; `TX`, the program and the links root only; `IDENT`,
  `IDENT_KEY` and `SCRATCH` not pinned (`plat-xdp` `maps.rs`,
  `pin_access_is_least_privilege`).
- **Slot states** (`plat-xdp-core::abi`): `FREE` (0), `LIVE` (1, the only
  state the program forwards), `DEAD` (2), `PENDING` (3) and `FAILED` (4).
  - Install, under the `bib4` shard lock of the session, after its
    attribution record was queued (rule 4): take a slot from its partition,
    write the record, store `PENDING`, queue a publish op. No syscall.
  - Publish, on `plat-xdp-pub` (1 ms idle period): insert `IN4` and
    `OUT6` with `BPF_NOEXIST`, then compare-and-swap `PENDING → LIVE`. A
    retire that won the race makes the publisher delete what it inserted;
    any failure stores `FAILED` (map full also sets a global 1 s
    back-off).
  - Retire, under `bib4` (expiry, `drop_expired`, BIB removal, slice
    release): store `DEAD` and queue a retire op. The publisher deletes
    the entries it published (failed deletes are retried each pass) and
    quarantines the slot.
  - Reuse: `plat-xdp-ctl` runs `membarrier(MEMBARRIER_CMD_GLOBAL)` every
    100 ms (a forced RCU grace period) and a quarantined slot returns to
    its free stack only after two epochs. A program run that read a reused
    hash element finds a key echo that does not match and passes.
    `MEMBARRIER_CMD_GLOBAL` is unavailable on `nohz_full` hosts: there
    `platd` keeps the fast path off (`unsupported_host`).
  - `FAILED` slots and entries of a stale slice generation are collected
    under their `bib4` shard (`State::mirror_gc`), so the engine forgets
    the slot and may mirror the session again.
- **Consistency model.** `plat-nat64` is authoritative for every session,
  its attribution and its expiry; the maps are a copy that can only be
  less permissive.
  - Session existence: written only from inside the `bib4` critical
    section that creates or removes the session (invariants I1–I4,
    `plat-nat64` `tests/mirror.rs` and `tests/mirror_qa.rs`).
  - Expiry: the program stores `SLOT.seen_ns` at most once a second; when
    a mirrored session looks expired, the engine reads it back (one mmap
    load), rounds up and adds one coarse tick, so a session lives until one
    timeout after its last packet on either path, then the sweeper
    reclaims it (SC-10).
  - Slice ownership: on a change to a less permissive state `SLICE` is
    written first, then the engine; on a change to `Active` the engine
    first, then `SLICE` with a new generation.
  - Liveness: `plat-xdp-ctl` refreshes `CONTROL.deadline_ns` every
    `heartbeat_ms` only while the sweeper, every worker and the publisher
    make progress, capped by the HA lease self-fence instant. A hung or dead
    `platd` stops the fast path within `deadline_ms`.
  - Configuration: the loader writes `CONFIG` and freezes it; its digest
    binds the object SHA-256, the translation parameters (including the
    RFC 6052 prefix), the map sizes, the interfaces and a per-attach nonce.
    `platd` enables the fast path only when the digest equals its own
    configuration's and the state file `/run/plat/xdp.state` names its
    embedded object; it re-checks pins, `CONFIG` and the program id every
    10 s.
- **Stale-map refusal.** `platd` claims only fresh pins: `CONTROL` all
  zero and every `SLOT` header `FREE`, then it marks `CONTROL` used. A
  `platd` restarted without re-running the loader is refused
  (`xdp_fastpath_state` reason `stale_maps`) and stays TUN-only, so
  `platd` and the loader must restart together.
- **Threads.** `plat-xdp-pub` (all map syscalls) and `plat-xdp-ctl`
  (heartbeat, grace periods, GC, integrity check). Neither is on the packet
  path; workers and the sweeper make no `bpf()` syscall.
- **Privilege split** (plan §7). The loader holds `CAP_BPF` and
  `CAP_NET_ADMIN` only while it attaches; it refuses unless
  `kernel.unprivileged_bpf_disabled` is 1 or 2. `platd` keeps no
  capabilities and needs the `bpf` syscall only to open the pins its group
  can reach. It cannot create maps, load or attach programs, or change
  `CONFIG`, `IFACES` or `EGRESS`.
- **Units** (`deploy/systemd/`). `run-plat-bpf.mount` mounts a dedicated
  bpffs at `/run/plat/bpf` (`mode=0750,nosuid,nodev,noexec`;
  `plat-xdp.tmpfiles.conf` sets the root `2750 root:plat`, `/run/plat`
  `0755 root:root`). `plat-xdp.service` (oneshot, `RemainAfterExit=yes`,
  uid 0, `Group=plat`, bounding and ambient set `CAP_BPF CAP_NET_ADMIN`,
  `NoNewPrivileges`, `SecureBits=noroot-locked`, `ProtectSystem=strict`,
  `IPAddressDeny=any`, `MemoryMax=1G`) runs
  `/usr/libexec/plat/plat-xdp-loader attach --config /etc/plat/platd.toml`,
  and `detach` on stop; it is `PartOf=`, `BindsTo=` and `Before=`
  `platd.service`, so the two restart together. The `platd` drop-in
  (`deploy/systemd/platd.service.d.example/xdp.conf`, installed as an
  example to `/usr/share/doc/platd/examples/platd.service.d/xdp.conf`)
  adds only `SystemCallFilter=bpf`, `ReadOnlyPaths=/run/plat`,
  `Requires=`/`After=plat-xdp.service` and `RequiresMountsFor=/run/plat/bpf`;
  no capabilities. `plat-fwguard` compares the attached program id with
  the loader's state file (`/run/plat/xdp.state`) and, on mismatch, unpins
  the links, detaches the program and turns forwarding off (a program held
  by a foreign `bpf_link` cannot be detached without `CAP_SYS_ADMIN`:
  POAM-037). It also reports an XDP program or `/run/plat/bpf` pins found
  without a loader state file (orphans, reason `xdp-orphan`) and fails closed
  the same way. A mismatch is re-checked after
  `PLAT_FWGUARD_XDP_RECHECK_SECS` (default 1 s, 0..=30) so a slow attach does
  not trip it. `plat-xdp.service` also runs `detach` as `ExecStopPost=`, so an
  attach that fails part-way leaves nothing attached.
- **Not seen by the host filters.** Fast-path packets bypass netfilter,
  `rp_filter` and tc (POAM-037); egress drops of redirected packets are not
  visible to `platd` (POAM-039).

## State

| Table | Key | Value | Lock |
|-------|-----|-------|------|
| `bib6` | (proto, v6 src, sport) | v4 transport address | shard |
| `bib4` | (proto, pool addr, pool port) | BIB + sessions `(remote addr, port) → expiry, TCP state` | shard |
| `subs` | v6 prefix (`subscriber_prefix_len`) | port blocks + per-protocol bitmaps | shard |
| `aggs` | v6 prefix (`aggregate_prefix_len`) | subscriber count (entries only while > 0) | shard (leaf, under `subs`) |
| `pool` | address index | FIFO free list of blocks; round-robin queue of addresses with free blocks | per-address mutex; one padded `avail` mutex taken only on block allocate/release |

- **Endpoint-independent mapping** (RFC 4787 REQ-1), **address-dependent
  filtering** by default (RFC 6146, O(1) through a per-BIB remote-address
  index kept only under ADF), **paired pooling** (REQ-2).
- **Bounded subscribers.** `nat64.max_subscribers` (default 1 000 000); a new
  subscriber is refused before any entry is created when the pool has no
  free block or the table is full. At most
  `nat64.max_subscribers_per_aggregate` (default 256) subscribers share one
  `nat64.aggregate_prefix_len` (default 56) prefix (POAM-013 closed); the
  count changes only on subscriber create and removal.
- **Bulk port allocation** (RFC 7422 style): a subscriber receives blocks of
  `port_block_size` ports on one IPv4 address, up to
  `max_blocks_per_subscriber`. Ports inside a block are chosen randomly
  (RFC 6056). An empty block lingers 60 s before release to avoid log churn,
  and returns to the pool only after its release record is queued.
- **Sweeper** thread runs every `dataplane.sweep_interval_ms`: it expires
  sessions, removes BIBs that have been empty for ≥ 2 s, and releases
  lingering blocks. It is incremental (POAM-012):
  - every `bib4` and `subs` shard carries a due hint, a lower bound of the
    earliest time anything in it needs the sweeper. Creates, a TCP
    transition that shortens a lifetime and a block becoming empty lower it
    (`fetch_min`, only when lower, on the shard mutex's cache line); a
    steady-state refresh never touches it. A pass skips a shard whose hint
    is in the future without locking it, and recomputes the hint of every
    shard it walks;
  - a walk holds a shard lock for at most about 15 µs (or a work cap): the
    first hold walks the table in place, the rest of a larger shard comes
    from a key snapshot processed by key. If the table shrank or was rebuilt
    between holds the walk stops and the shard is walked again next pass. A
    single BIB is never split;
  - each daemon pass is budgeted to half the interval and resumes at the
    next shard (`plat_sweep_resumed_total`); `State::sweep` runs a whole
    cycle;
  - `bib4` has 16 × `table_shards` shards (at most 65 536), so a shard of a
    4 M-BIB table fits about one hold.
- **Held SYNs** (RFC 6146 §3.5.2.2 simultaneous open, POAM-008 closed): a
  refused inbound SYN on a port with a BIB is stored in the BIB inside its
  `bib4` shard (`Option<Box<[HeldSlot; 8]>>`, 32 B slots, allocated on the
  first hold and freed when the last slot clears), under the lock the
  inbound path already holds. Caps: `max_held_syns_per_bib` (one slot per
  remote address) and the node-wide atomic `max_held_syns`. The sweeper
  expires slots after `held_syn_secs`; with `held_syn_unreachable` it
  pushes an expiry entry onto a bounded MPSC ring, and worker housekeeping
  drains up to 8 per call into ICMPv4 3/3 under the per-worker token
  bucket. A subscriber SYN to the held remote promotes the session to
  ESTABLISHED. Held SYNs never keep a BIB alive.

Lock order: `bib6 → subs (→ aggs)` (released) `→ bib4`; sweeper `bib6 → bib4`
(released) then `subs (→ aggs)`. Nothing acquires `bib6` or `subs` while holding `bib4`.
`aggs` is a leaf: taken briefly only while a `subs` shard is held (or alone),
and holds no other lock.

With the XDP fast path, the slot-partition mutexes (`xslot`, 1024 of them)
are leaves below `bib4`: `bib4 → xslot` (install, retire, `mirror_gc`),
`publisher → xslot`, or `xslot` alone. Nothing takes `bib4`, `bib6` or
`subs` while holding a partition lock or the publisher mutex. The program
takes no locks; kernel hash-bucket locks exist only inside a `bpf()`
syscall on `plat-xdp-pub`.

## SIEM logging

See `docs/compliance/SIEM_LOGGING.md` for the schema.

- Data plane builds a ≤ 48 byte plain-data event and calls `try_send` on a
  bounded MPMC queue (default 1 Mi events). It never blocks.
- The logger thread (`plat-audit`) drains up to `batch_max` events, formats
  JSON lines, writes the local file with one buffered write per batch and
  appends a SHA-256 checkpoint (chain v2: each file starts with an
  `audit_chain_continue` header that links it to the previous file). It then
  offers the batch, without blocking, to one sender thread per syslog
  destination (`plat-syslog-<i>`, bounded hand-off of 64 batches) that sends
  RFC 5424 syslog: one UDP datagram per record, or TCP octet-counted framing
  with one write per batch. A slow collector never stalls the file; its
  losses are recorded as `audit_remote_loss`.
- Under `on_overflow = "refuse_new_bindings"` (default; requires
  `[audit.file]`) a new mapping is refused if its attribution record cannot
  be queued, or while the pipeline is degraded (local file not writable, or
  free space below `audit.file.min_free_bytes`); existing mappings keep
  forwarding. Lost records are counted and reported as
  `audit_queue_overflow`; file failures as `audit_output_failure`.
- Files rotate at `max_bytes`; retention (`max_files`, default 0 = keep all)
  deletes the oldest rotated files only after a size rotation, recording each
  deletion first (`audit_retention_prune`).
- Port-block logging keeps volume low: one record per block allocation and
  release covers all of a subscriber's flows on that block.

## TLS, management and revocation

Crate `plat-tls` holds all TLS and PKI code: FIPS provider set-up
(`fips.rs`), the single TLS policy (`policy.rs`: TLS 1.3 only, FIPS suites,
X25519MLKEM768/P-256/P-384), key and certificate loading (`load.rs`), peer
identity and the typed allow-list (`identity.rs`), verifier wrappers that run
webpki and then the full-chain revocation check (`verify.rs`), deadline-bound
blocking TLS I/O (`stream.rs`) and the OCSP/CRL checker (`revocation/`).

**Crypto boundary.** The data plane (packet parsing, translation, NAT64
tables, cluster partitioning) remains pure Rust. Cryptography for TLS, OCSP
and CRL signatures and the DRBG is delegated to the AWS-LC FIPS module (C and
assembly, built by `aws-lc-fips-sys` through `aws-lc-rs`), installed as the
process-default rustls provider. `tls.require_fips = true` (default) makes
`platd` refuse to start unless the module reports FIPS mode. The audit hash
chain still uses the pure-Rust `sha2` crate. Builds with the `tls` feature
off contain no C crypto; they refuse TLS configs and, under the default
`require_fips`, refuse to start.

Additional threads (none touches the packet path):

| Thread | Role |
|--------|------|
| `plat-syslog-<i>` (`transport = "tls"`) | existing per-destination sender; now also performs the TLS handshake and the collector's chain revocation check |
| `plat-mgmt` | mTLS accept loop (non-blocking, 100 ms poll); enforces `max_connections` and `max_connections_per_ip` (IPv4 address / IPv6 /64) before any TLS work |
| `plat-mgmt-conn` | one per accepted connection: ClientHello deadline (2 s), handshake under `handshake_timeout_ms`, revocation, allow-list, one read-only request |
| `plat-revocation` | refresher: pre-fetches configured CRLs, refreshes watched CRLs/OCSP entries before nextUpdate, re-reads `crl.files`, emits `revocation_source_refresh` on transitions |
| `plat-dns` | started on the first OCSP/CRL lookup by name: one tokio current_thread runtime (the only async runtime in the daemon; no blocking pool use) running the hickory resolver. Callers queue jobs on a bounded channel (64) and wait on their own reply channel until their deadline; at most 32 lookups hold a slot and at most 96 names are resolving or waiting, one lookup per host name, each cancelled at the deadline. The serve loop never waits for a slot. Joins are answered with the running lookup. Hosts hits and hits in a local 256-entry result cache (TTL ≤ 300 s, cleared on reload) are answered without a query, and nothing reaches the network without a slot. On exit the runtime is shut down with a 100 ms timeout, so a stuck reload cannot keep the thread alive. Names are looked up as given (no search list, single labels refused), with 0x20 case randomisation. resolv.conf and hosts are re-read on mtime change (checked at most every 30 s) on the runtime's blocking pool (at most one thread), and the result is swapped in by a later lookup; a bad file keeps the last good config. 256 KiB stack. A failed start is retried at most once per second. |

Start-up order: FIPS gate, audit queue, TLS material and revocation checker
(any failure exits before the logger starts), logger with TLS destinations,
`service_start`, data plane, refresher, management listener. Shutdown joins
the management threads before the logger stops so every connection record
is queued. It also joins the refresher, which checks `stop` before each due
source; a fetch in flight is not cancelled, so that join can take up to its
`timeout_ms`. Without `[management.tls]` the old single-thread loopback metrics
listener is used.

## Cluster scale-out

```mermaid
flowchart LR
    subs["subscribers"] --> ecmp{"ECMP<br/>(L3 hash on IPv6 source)"}
    ecmp --> n0["node0"]
    ecmp --> n1["node1"]
    ecmp --> n2["node2"]
    subgraph ann["per-node IPv4 announcements"]
        p0["192.0.2.0/26"]
        p1["192.0.2.64/26"]
        p2["192.0.2.128/25"]
    end
    n0 -- "announces" --- p0
    n1 -- "announces" --- p1
    n2 -- "announces" --- p2
```

Three partition modes, chosen by `cluster.partition` and `[cluster.ha]`
(`service_start` records the mode as `cluster.mode`):

| Mode | Ownership | Failover |
|------|-----------|----------|
| `contiguous` (default, legacy) | each node computes a disjoint contiguous share of `nat64.pool` from `cluster.node_count` and its `node.id` (or `cluster.owned_pool`) | none: a lost node's subscribers re-establish on a survivor with a new mapping |
| `slices` without HA | the pool is cut into fixed slices (`cluster.slice_prefix_len`, default /28, at most 4096); each node takes its weighted-rendezvous primaries of the full member set at start | none |
| `slices` with `[cluster.ha] enabled = true` | primaries and backups come from rendezvous over the **live** members of the current view and move at run time | backup takes over with the same mappings |

Legacy notes (both non-HA modes):

- `platd check-config` prints the prefixes to announce;
  `platd check-config --format env` gives the same data to
  `plat-tun-setup.sh`, which routes only this node's share to the TUN.
- IPv4 return traffic routes to the owning node, so no session state crosses
  nodes on the packet path.
- The IPv6 side must keep a subscriber on one node: ECMP with L3-only
  hashing on the source address, or a load balancer that uses
  `owner_of_subscriber`. Linux's default "L3" policy
  (`fib_multipath_hash_policy=0`) also hashes the IPv6 flow label and splits
  a subscriber across nodes; use policy 3 with source-only fields (README).
- Duplicate `node.id` or overlapping `cluster.owned_pool` is not detected by
  the software (no peer channel); compare `cluster.config_digest` in the
  SIEM (POAM-017(c)).

### Cluster high availability

Tested in-process (loopback mTLS, simulated clocks and links) and on three
VMs (LINUX_VERIFICATION L19–L23). On v0.5.1 crash takeover passes, but a
planned failback can cut off subscribers first seen during the outage: their
block stays on one node while ECMP sends them to the other (POAM-017(b)).
That is still so with the default `steering.mode = "drop"`; the opt-in
`"forward"` (after v0.5.1) sends their packets to the owner.

```mermaid
flowchart LR
    subgraph A["node A (member 0)"]
        wa["workers"] -- "SPSC rings" --> ra["plat-repl"]
        ca["plat-cluster-ctl"]
    end
    subgraph B["node B (member 1)"]
        sb["shadow (backup state)"]
        cb["plat-cluster-ctl"]
    end
    W["platd witness<br/>(votes only)"]
    ra -- "mTLS 1.3 peer channel<br/>blocks, BIBs, directory" --> sb
    ca <-- "heartbeats, views" --> cb
    ca <--> W
    cb <--> W
    ca -- "announce / withdraw hooks" --> frr["FRR / BGP"]
```

- **Membership** (`crates/plat-cluster`, sans-IO): the configured members plus
  an optional witness vote; the leader issues **views** (`epoch`, live
  members, standby) and grants round-trip-anchored leases (`lease_ms` 3000,
  `heartbeat_ms` 500, `drift_margin_pct` 10). A member self-fences at
  `lease × (1 − m)`; a new owner starts no earlier than
  `lease × (1 + m) + 200 ms` after the last grant, or at the old owner's
  `HandoverFence`. Only monotonic clocks are used. Epochs and votes are
  persisted in `state_dir/cluster.state` (fsynced before acting). Automatic
  failover needs a quorum that survives one loss: 3+ members, or 2 members
  plus `platd witness`; otherwise `auto_failover = false` and takeover is an
  operator command.
- **Ownership in the engine**: each slice has an `AtomicU8` state
  (`Inactive`, `Adopting`, `Active`, `Fenced`). The worker path checks it with
  one relaxed load (the BIB stores the pool index); the legacy path is a
  separate monomorphised copy without the check. Non-owned slices drop as
  `wrong_node`, fenced or adopting ones as `cluster_fenced`.
- **Replication** (asynchronous, ordered per slice): workers and the sweeper
  push block, BIB and directory records into bounded per-worker SPSC rings
  (no lock, allocation or syscall; a full ring drops, counts and marks the
  slice dirty). `plat-repl` sends a snapshot then the stream to the slice's
  backup; the backup is **in sync** after the snapshot end is acked. ICMP
  sessions are not replicated; with
  `cluster.ha.session_hints = "tcp"` (default) the primary sends a
  session hint each time a TCP session becomes ESTABLISHED, at most once per
  about 61 s and session, with earlier repeats put off (peer
  `SessHint`, snapshot `Sess` records; at most 4 remotes per BIB in the
  shadow). With the opt-in `"tcp_udp"` it also sends one hint per UDP
  session once the session has seen both directions and is
  `udp_hint_after_secs` old, re-sent once per `udp_secs` (by the worker, or
  by the sweeper for XDP-mirrored flows), through a per-worker token bucket
  (`udp_hints_per_sec`); same messages with proto 17, same shadow entries.
  In that mode a new UDP flow is installed in the XDP fast path only after
  its hint is sent. The peer protocol is version 2 and refuses version 1, so an
  upgrade needs a cluster-wide restart.
- **Block reservation**: while an in-sync backup exists, the primary hands
  out only blocks the backup has acked in a `Reserve` (top-up off the packet
  path, `reserve_ahead_blocks`), so no block is used that the backup cannot
  know about.
- **Takeover**: the gaining node takes the shadow, queues
  `cluster_slice_acquire` and one `nat_port_block_adopt` per block, imports
  blocks and BIBs, rebuilds the free list (unknown reserved blocks held for
  `takeover_quarantine_secs`, recent releases finish their cool-down) and
  only then sets the slice Active and runs the announce hook. Hinted TCP
  sessions are restored during the chunked import in state `Pickup` on the
  `tcp_adopt_secs` window, so they accept inbound-first segments and reach
  TCP_EST when the IPv4 side speaks. After an in-sync, hinted adoption the
  slice is strict: a segment without a session creates one only with FIN
  or on a BIB whose hints were incomplete. Otherwise adopted TCP BIBs
  accept an outbound pickup on the transitory timer for `tcp_adopt_secs`
  (POAM-028 Partial). With `"tcp_udp"` on the adopter (and ADF/APDF),
  hinted UDP sessions are restored too, living `udp_secs` minus the hint's
  age and refreshed by either side; they are exported onward and mirrored
  only after the IPv4 side speaks. A `"tcp"` adopter restores no UDP.
- **Handover** (failback, growth, graceful shutdown): the old owner fences,
  flushes, logs release(`handover`) records, runs the withdraw hook and sends
  `HandoverFence`; the new owner adopts. A view moves every affected slice at
  once (no leader-side batching; POAM-017(a)). Shutdown has no leave message
  (POAM-030).
- **Peer channel** (`services/platd/src/cluster/peer.rs`): mutual TLS 1.3 via
  `plat_tls::peer_configs` (FIPS, no resumption, both EKUs). The accepting
  side pins the source address to `members[id].peer_addr` before TLS
  (the dialer does not bind its source, POAM-031); after TLS a `Hello`
  checks version, identity ↔ claimed id, digest, overlap and duplicate id.
  Control frames go before data; data queues are bounded and lossy (counted,
  resync). Replication is accepted only from the slice's primary or recorded
  handover source. All members share one trust domain (POAM-032).
- **Steering**: every node keeps a subscriber directory (`SubHome`/`SubGone`);
  on subscriber creation a remote home is counted and, by default with HA,
  dropped (`missteered`). With `mode = "count"` the receiving node serves
  new flows itself, from its own blocks. TCP segments without a mapping are
  dropped before this check (`tcp_no_state`) in both modes.
- **Steering mode `forward`** (opt-in): packets without a mapping whose
  subscriber is homed on another member, including TCP without state,
  fragments and unfragmented ICMPv6 errors, are sent to the owner. The first
  node replaces the NAT64 prefix of the destination with the owner's /96
  `steer_prefix` (`Nat64::steer_out`) and keeps no state; the kernel routes
  the packet over the cluster network; the owner restores the prefix and runs
  the normal path with all checks (`Nat64::steered_in`). The mode is read
  only after a missed lookup, and for fragments.
  - One hop is structural: a steered packet runs in its own compile-time mode
    that cannot send it on (`steer_loop`). After 10 s of loops the node sends
    `SubGone`, which removes the stale home at its peers.
  - Homes resolve through the slice owners of the current view, so one view
    change re-targets every subscriber of a moved slice. While a slice changes
    hands nothing is created for its subscribers (`cluster_fenced`).
  - `SnapshotEnd` follows the home announcements due to that peer. A member
    also asks every live member whether it has all its homes, with the existing
    `SyncStatus` message (`in_sync = false` asks, `true` confirms; membership
    ignores both between live members, and the encoding and `PROTO_VERSION` 2
    are unchanged). Without the answers it does not take its first slice or
    report itself ready for failback, for 5 s without a home from an
    unconfirmed member and 30 s in total. After giving up it goes on, and
    stays ready without a new check until it has served a slice.
  - Lock cost for a forwarded UDP packet or SYN: `bib6`, `subs` and the
    directory nested, then the directory once more. All flows of one
    subscriber share the `subs` and directory shard, so one forwarded
    subscriber does not scale across workers.
  - Packets between members are in clear text and checked by interface only
    (POAM-049). Remaining causes of a second home: POAM-017 (b).
- **Routes**: platd does not speak BGP. Serialized out-of-process hooks
  (`<slice-cidr> <epoch> <reason>`, cleared environment, own process group,
  killed on timeout, directory ownership re-checked before each exec) plus
  `state_dir/announce.d/`. With HA `plat-tun-setup.sh` routes the whole pool
  (`PLAT_POOL_ALL`) to the TUN because ownership changes at run time.
- **Operator**: `platd cluster status|takeover --member N [--force]|restore
  --member N` over `state_dir/ctl.sock` (uid 0 or the daemon uid, from peer
  credentials; served one client at a time, POAM-033); every takeover,
  restore and refusal is audited (`cluster_operator_command`). `GET /cluster`
  on the management listener returns the view and slice owners.
- **Threads** (no async runtime): `plat-peer-accept`, `plat-peer-in`,
  `plat-peer-<id>`, `plat-cluster-ctl` (ticks at heartbeat/10),
  `plat-repl`, `plat-cluster-hook`, `plat-cluster-cli`. None is on the
  packet path.
- **Failover time** (simulation, 5 s target): member crash ≤ about 4.7 s.
  Leader crash: simulated bound `B(D, F, k, r)` excluding slice-adoption
  time A (`leader_crash_bound_holds_across_topologies`); ≤ 5 s for 3 data
  members at 10 % drift only for peer delay ≤ 24 ms with A = 50 ms, 4 members
  only at ≤ 1 % drift, 5+ not. Adoption is chunked (POAM-047, `plat-nat64/src/adopt.rs`,
  `Ctl::step`): steps of at most 5 ms between heartbeats, the slice stays
  `Adopting` until done, one slice at a time; an abandon releases only
  logged blocks and leaves the slice Inactive. A still grows with slice
  size (about 1.4 s at 4M BIBs, host only), so the A = 50 ms assumption is
  not met at scale. Active-slice release is chunked too (POAM-048, `plat-nat64/src/release.rs`,
  `Ctl::step_release`): the slice is Fenced at once, steps of about 5 ms alternate with
  adoption steps, blocks return to the pool only after every release record is queued,
  `HandoverFence` follows the last step and the slice ends Inactive; each slice cursor
  scans every `bib4` shard (N slices = N scans). VM trials of the new election:
  50 of 50 leader crashes within 5 s on small tables (POAM-007 (2) open for scale).

## Trust boundaries

| Boundary | Control |
|----------|---------|
| IPv6 access → PLAT | client prefix allow-list, ext-header bound, routing-header rejection, ICMPv6 error validation (live session, subscriber scope, sources inside the NAT64 prefix dropped); client source authenticity relies on access-edge SAVI/uRPF (POAM-014) |
| PLAT → IPv4 Internet | never-translatable destinations always denied; RFC 6890 non-global destinations denied by default under every prefix (`translation.allow_non_global_destinations`; the cluster pool is exempt) |
| IPv4 Internet → PLAT | pool ownership check, filtering, never-translatable and (by default) non-global data sources refused, unexpired source routes dropped; pool-sourced packets refused (own slice always, other slices unless `translation.cross_node_hairpin`, which needs the host `plat-pool-source-guard` rule limiting them to `translation.cluster_interfaces`; POAM-024) |
| Host forwarding | nftables `inet plat` forward chain, default drop, installed by `plat-tun-setup.sh` before forwarding is enabled, persisted in `/etc/nftables.d/plat.nft` (glob include), and guarded by `plat-fwguard` (forwarding off if the table is missing or modified; residual window for direct `nft` changes, POAM-019). Verified on Linux (LINUX_VERIFICATION.md L5, L15) |
| XDP fast path (`[xdp]`, off by default) | runs before netfilter: forwards only exact matches of sessions `platd` created (key echo, `LIVE` slot, slice `Active` and generation, dead-man deadline, FIB result incl. `FWD_DISABLED`, egress allow-list, ingress role); everything else passes unmodified into the host policy above. Host filters other than `inet plat` and the forwarding sysctl, `rp_filter` and tc do not see fast-path packets (POAM-037). Pins reachable only by root and group `plat`; `CONFIG` frozen and digest-checked |
| Cluster peers (HA) | mutual TLS 1.3 with a dedicated peer CA, typed identity bound to the claimed member id, source address pinned on the accepting side, config digest cross-check, duplicate-id refusal, replication accepted only from the slice owner; one trust domain (POAM-032); operator socket limited to uid 0 or the daemon uid |
| Steered packets between members (`cluster.members.steer_prefix`) | nftables rules admit them only on `translation.cluster_interfaces`, by client source (not the ICMPv6 errors) and prefix, checked by platd at start in every steering mode (`steer_guard.rs`); the owner repeats client and destination policy. Not encrypted, and the sending node is not authenticated: the cluster network must be isolated and must not be the access network (POAM-049) |
| Management | read-only metrics and health; plaintext only on loopback, otherwise mutual TLS 1.3 with client certificate, full-chain revocation and typed allow-list, per-IP and global connection caps; every mTLS connection audited |
| Revocation sources (OCSP responders, CRL distribution points) | plaintext HTTP of signed objects; strict DER and HTTP parsing, size caps, per-chain time budget; `hard_fail` by default; name resolution by the built-in hickory resolver (plain UDP/TCP DNS, resolv.conf/hosts, nsswitch bypassed: POAM-045), bounded by the same budget, 64 queued jobs, 32 lookups, one per host, cancelled at the deadline (POAM-025 (a)); DNS answers are not trusted beyond steering the fetch of a signed object |
| Audit destinations | local 0640 file in a `plat:plat-log` 2750 directory with an unkeyed hash chain (POAM-003); best-effort syslog to SIEM collectors; TLS 1.3 (RFC 5425) with CA-pinned, revocation-checked collectors when `transport = "tls"` |
