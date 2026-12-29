#!/bin/sh
# Shared helpers for the cluster/HA failure-injection tests (plan §8.2).
# Sourced by deploy/tests/cluster/f*.sh and setup.sh; runs on the macOS (or
# Linux) host and drives the Lima VMs with `limactl shell`.
#
# Topology (VXLAN overlay `plha0`, VNI 205, over the Lima user-v2 network):
#   plat-linux    node A  id 0  192.168.205.11  fd00:205::11
#   plat-linux-2  node B  id 1  192.168.205.12  fd00:205::12
#   plat-edge     edge + witness 192.168.205.20  fd00:205::20
#     netns cli : 2001:db8:100:<n>::10/64 (IPv6 clients), via the edge
#     netns inet: 203.0.113.10/24 (IPv4 server), via the edge
#   plat-linux-3  node C  id 2  192.168.205.13  fd00:205::13 (three.sh only)
# Pool 192.0.2.0/24, slices /28 (16 slices), NAT64 prefix 64:ff9b:1::/96.
# Steering prefix of member <id>: 2001:db8:5e:<id + 1>::/96.
# All addresses are documentation/ULA ranges; nothing here is routable.

# Caller sets CASE before sourcing.
: "${CASE:=adhoc}"
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
HERE=$ROOT/deploy/tests/cluster

A=${PLAT_A:-plat-linux}
B=${PLAT_B:-plat-linux-2}
E=${PLAT_EDGE:-plat-edge}
A_IP=192.168.205.11
B_IP=192.168.205.12
E_IP=192.168.205.20
A6=fd00:205::11
B6=fd00:205::12
E6=fd00:205::20
PEER_PORT=7946
POOL=192.0.2.0/24
SERVER4=203.0.113.10
SERVER6=64:ff9b:1::cb00:710a
# Must match the generated configs (setup.sh).
LEASE_MS=3000
DRIFT_PCT=10
FAILBACK_SECS=${PLAT_FAILBACK_SECS:-60}
# PLAT_STEERING=drop|count|forward (default drop): cluster.steering.mode of the
# generated configs. With forward every member also gets a steer_prefix, a
# route to each peer's prefix and cluster_interfaces = ["plha0"].
STEERING=${PLAT_STEERING:-drop}
case $STEERING in drop | count | forward) ;; *) echo "PLAT_STEERING must be drop, count or forward" >&2; exit 2 ;; esac
STEER_NET=2001:db8:5e::/48
# translation.ipv6_mtu in forward mode: platd's limit for steered packets. Below
# the overlay's MTU, so that platd and not the edge or a kernel on the way
# answers a packet that is too big for steering, and the answers differ.
OVERLAY_MTU=1450
STEER_MTU=1400
# Takeover budget: lease + margin + BFD (plan F1, target <= 5 s).
TAKEOVER_BUDGET_MS=5000
# Used by the sourcing scripts (setup.sh, f*.sh).
export A6 B6 E6 SERVER4 TAKEOVER_BUDGET_MS

OUT=${PLAT_CLUSTER_OUT:-$ROOT/target/cluster-ha-test}/$CASE-$(date +%Y%m%dT%H%M%S)
mkdir -p "$OUT"

FAILS=0
pass() { echo "ok - $CASE: $1" | tee -a "$OUT/result"; }
fail() {
    echo "FAIL - $CASE: $1" | tee -a "$OUT/result" >&2
    FAILS=$((FAILS + 1))
}
info() { echo "# $CASE: $*" | tee -a "$OUT/result"; }
# The virtual timer of a Lima VM (vz) can jump forward by 2^56 ticks (about
# 95 years at 24 MHz), wall clock and CLOCK_MONOTONIC alike: leases, flow
# timers and certificates in that VM are then meaningless. Prints the VMs
# whose clock is more than 5 s off the host.
bad_clocks() {
    for v in "$A" "$B" "$E" ${C:+"$C"}; do
        vm_up "$v" || continue
        g=$(limactl shell --workdir / "$v" date +%s 2>/dev/null) || continue
        d=$((g - $(date +%s)))
        [ "${d#-}" -le 5 ] || printf '%s(%ss) ' "$v" "$d"
    done
}
# State of every node after a failed check, for the analysis: $OUT/diag-*.txt.
diag() {
    for v in "$A" "$B" ${C:+"$C"}; do
        vm_up "$v" || continue
        vm "$v" "systemctl is-active platd plat-steer-routes; ip -6 route show; nft list table inet plat
            journalctl --no-pager -o short-iso -u platd -n 200" >"$OUT/diag-$v.txt" 2>&1 || true
    done
}
finish() {
    bad=$(bad_clocks)
    if [ -n "$bad" ]; then
        echo "INVALID - $CASE: VM clock jumped: $bad- restart the VM and repeat" | tee -a "$OUT/result" >&2
        exit 3
    fi
    if [ "$FAILS" -eq 0 ]; then
        echo "PASS $CASE (artifacts: $OUT)"
        exit 0
    fi
    diag
    echo "FAIL $CASE: $FAILS check(s) failed (artifacts: $OUT)" >&2
    exit 1
}

# Run a root shell command in a VM. limactl shell quotes each argument.
vm() {
    v=$1
    shift
    limactl shell --workdir / "$v" sudo sh -c "$*"
}
vm_up() { [ "$(limactl list --format '{{.Status}}' "$1" 2>/dev/null)" = Running ]; }

now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }

# wait_until <timeout-ms> <command> [args...]: polls the command (usually a
# predicate below) every 200 ms; prints the elapsed ms, fails on timeout.
wait_until() {
    limit=$1
    shift
    t0=$(now_ms)
    while :; do
        if "$@" >/dev/null 2>&1; then
            echo $(($(now_ms) - t0))
            return 0
        fi
        [ $(($(now_ms) - t0)) -lt "$limit" ] || {
            echo $(($(now_ms) - t0))
            return 1
        }
        sleep 0.2
    done
}

METRICS_CMD='curl -s --max-time 2 127.0.0.1:9464/metrics'
# Prometheus value (summed over matching series) from a node's /metrics.
metric() {
    metric_vm=$1
    metric_name=$2
    vm "$metric_vm" "$METRICS_CMD" 2>/dev/null |
        awk -v m="$metric_name" 'index($0, m) == 1 { s += $NF } END { print s + 0 }'
}
active_slices() { metric "$1" 'plat_cluster_slices{state="active"'; }
fenced_slices() { metric "$1" 'plat_cluster_slices{state="fenced"'; }
# Predicates for wait_until.
slices_eq() { [ "$(active_slices "$1")" -eq "$2" ]; }
all_active_once() { [ $(($(active_slices "$A") + $(active_slices "$B"))) -eq 16 ]; }
pool_free() { metric "$1" plat_pool_blocks_free; }
both_serving() { all_active_once && [ "$(active_slices "$A")" -gt 0 ] && [ "$(active_slices "$B")" -gt 0 ]; }
metric_gt() { [ "$(metric "$1" "$2")" -gt "$3" ]; }
metric_eq() { [ "$(metric "$1" "$2")" -eq "$3" ]; }
# Backup <vm> has no slice still syncing and at least one in sync.
backup_resynced() {
    metric_eq "$1" 'plat_cluster_slices{state="backup_syncing"' 0 &&
        metric_gt "$1" 'plat_cluster_slices{state="backup_in_sync"' 0
}
# <vm> serves at least <n> slices and every slice is active exactly once.
rebalanced_to() { [ "$(active_slices "$1")" -ge "$2" ] && all_active_once; }
# Audit files in chronological order (platd rotates on every start to
# nat64-audit.jsonl.<µs epoch>; the plain glob lists the current file first).
# Files archived by f12 (fresh member) come first.
AUDIT_CAT="cat \$(ls /var/lib/plat-audit-archive/nat64-audit.jsonl.[0-9]* 2>/dev/null | sort) \$(ls /var/log/plat/nat64-audit.jsonl.[0-9]* 2>/dev/null | sort) /var/log/plat/nat64-audit.jsonl 2>/dev/null"
cluster_json() { vm "$1" "curl -s --max-time 2 127.0.0.1:9464/cluster"; }

platd_start() { vm "$1" "systemctl start platd"; }
platd_stop() { vm "$1" "systemctl stop platd"; }
# SIGKILL to the main process only (the cgroup-wide kill fails with EINVAL
# on the Lima kernels and makes systemctl exit non-zero), then cancel the
# Restart=on-failure job so the node stays down as the cases expect.
platd_kill9() { vm "$1" "systemctl kill --kill-whom=main -s KILL platd && systemctl stop platd"; }
platd_running() { vm "$1" "systemctl is-active --quiet platd"; }

# The settings of a config (stdin) that select what a case tests.
cfg_sig() {
    awk '/^\[/ { sec = $0 }
        /^failback_delay_secs = / || /^session_hints = / || /^ipv6_mtu = / || (sec == "[cluster.steering]" && /^mode = /) { print $1, $3 }' | sort
}
# The nodes must run the mode, hint mode and failback delay this script was
# started with, or the case would report on another configuration. If not:
# install the right one and stop both nodes (the caller starts them cold).
ensure_mode() {
    want=$(gen_config 0 "$A_IP" "0 1" | cfg_sig)
    if [ "$(vm "$A" "cat /etc/plat/platd.toml" | cfg_sig)" != "$want" ] || [ "$(vm "$B" "cat /etc/plat/platd.toml" | cfg_sig)" != "$want" ]; then
        info "installed settings differ, cold start with: $(echo "$want" | tr '\n' ' ')"
        restore_configs
        for v in "$A" "$B"; do platd_stop "$v"; done
    fi
}

# Healthy baseline: both nodes up, all 16 slices active exactly once.
ensure_cluster() {
    for v in "$A" "$B" "$E"; do vm_up "$v" || limactl start "$v" >/dev/null; done
    [ -z "$(bad_clocks)" ] || finish
    vm "$E" "systemctl start plat-witness" || true
    ensure_mode
    platd_running "$A" || platd_start "$A"
    platd_running "$B" || platd_start "$B"
    # Both nodes serving (failback after a restart takes failback_delay_secs).
    wait_until $(((FAILBACK_SECS + 90) * 1000)) both_serving >/dev/null ||
        { fail "baseline: slices not all active once on both nodes"; finish; }
    # Product bug (three-VM report, B-2): after a restart/handover the backup
    # can stay backup_syncing and the pool reports 0 free blocks, so every new
    # subscriber is dropped (port_exhausted). Record it and cold-start both
    # nodes so the case starts from a usable baseline.
    if [ "$(pool_free "$A")" -eq 0 ] || [ "$(pool_free "$B")" -eq 0 ]; then
        info "BASELINE-STARVED: pool free A $(pool_free "$A") B $(pool_free "$B"); cold restart of both nodes"
        echo "$CASE $(date -u +%FT%TZ)" >>"${PLAT_CLUSTER_OUT:-$ROOT/target/cluster-ha-test}/starved-baselines.txt"
        for v in "$A" "$B"; do vm "$v" "systemctl kill --kill-whom=main -s KILL platd; systemctl stop platd" || true; done
        sleep 4
        platd_start "$A"
        platd_start "$B"
        wait_until $(((FAILBACK_SECS + 90) * 1000)) both_serving >/dev/null || { fail "baseline after cold restart"; finish; }
        wait_until 60000 backup_resynced "$A" >/dev/null || true
    fi
}

# Event lines with a given action from a node's audit log.
audit_grep() { vm "$1" "$AUDIT_CAT | grep -F '\"event.action\":\"$2\"'" || true; }
audit_count() { audit_grep "$1" "$2" | grep -c . || true; }
audit_mark() { vm "$1" "$AUDIT_CAT | wc -l" | tr -d ' '; }

# Copies both nodes' audit logs and the edge SIEM copy to $OUT and runs the
# attribution checker (with the edge packet capture when present).
attrib() {
    # Counters of this case (hints sent, sessions restored / refused, adoption steps).
    vm "$A" "$METRICS_CMD" >"$OUT/metrics-a.txt" 2>/dev/null || true
    vm "$B" "$METRICS_CMD" >"$OUT/metrics-b.txt" 2>/dev/null || true
    vm "$A" "$AUDIT_CAT" >"$OUT/audit-a.jsonl" || true
    vm "$B" "$AUDIT_CAT" >"$OUT/audit-b.jsonl" || true
    vm "$E" "cat /var/log/plat-siem/siem.jsonl 2>/dev/null" >"$OUT/audit-siem.jsonl" || true
    set -- "$OUT/audit-a.jsonl" "$OUT/audit-b.jsonl" "$OUT/audit-siem.jsonl"
    if [ -n "${C:-}" ]; then
        vm "$C" "$METRICS_CMD" >"$OUT/metrics-c.txt" 2>/dev/null || true
        vm "$C" "$AUDIT_CAT" >"$OUT/audit-c.jsonl" || true
        set -- "$OUT/audit-c.jsonl" "$@"
    fi
    # 5 ms: edge capture clock vs node audit clock (chrony, separate VMs).
    if [ -s "$OUT/pkts.txt" ]; then set -- -p "$OUT/pkts.txt" -t 5 "$@"; fi
    if sh "$HERE/attrib-check.sh" "$@" >"$OUT/attrib.txt" 2>&1; then
        pass "zero attribution overlap ($(tail -n 1 "$OUT/attrib.txt"))"
    else
        fail "attribution overlap: $(grep -c VIOLATION "$OUT/attrib.txt") violation(s), see $OUT/attrib.txt"
    fi
}

# After attrib: attribution counts only if packets were compared with the records.
check_captured() {
    np=$(sed -n 's/^attrib-check: .* \([0-9]*\) packets, .*/\1/p' "$OUT/attrib.txt")
    if [ "${np:-0}" -gt 0 ]; then
        pass "$np translated packets captured and checked"
    else
        fail "no packets captured: attribution checked on records only (see $OUT/cap.txt)"
    fi
}

# --- traffic (deploy/tests/cluster/flows.py on the edge) --------------------
install_flows() { limactl copy "$HERE/flows.py" "$E:/tmp/flows.py" && vm "$E" "install -m 0755 /tmp/flows.py /opt/plat-test/flows.py"; }
# traffic_start <seconds> [flows] [udp-pps] [new-conn/s]
# PUSH_FLOWS / IDLE_FLOWS (default 0) add server-speaks-first and
# idle-then-push TCP flows (POAM-028 session hints); IDLE_SECS (default 20,
# the server's fixed value) is the silence before an idle flow's first push.
# UDP_PUSH_FLOWS / DNS_QPS (default 0) add server-speaks-first UDP flows and
# one-shot UDP exchanges (session_hints = "tcp_udp"). SOURCES (default 8) is
# the number of subscribers (more than 8: add_subs). The traffic server is
# restarted first: it pushes to every UDP peer it ever heard, so peers of an
# earlier case would add stray inbound traffic.
traffic_start() {
    vm "$E" "systemctl stop plat-flows 2>/dev/null; systemctl reset-failed plat-flows 2>/dev/null; rm -f /run/plat-flows.json
        systemctl restart plat-flows-server
        i=0; until ip netns exec inet ss -Hltn 'sport = :5203' | grep -q .; do i=\$((i + 1)); [ \$i -lt 50 ] || break; sleep 0.1; done
        systemd-run --unit plat-flows --collect ip netns exec cli python3 /opt/plat-test/flows.py client \
            --target $SERVER6 --duration $1 --flows ${2:-200} --udp-pps ${3:-200} --cps ${4:-20} \
            --push-flows ${PUSH_FLOWS:-0} --idle-flows ${IDLE_FLOWS:-0} --idle-secs ${IDLE_SECS:-20} \
            --udp-push-flows ${UDP_PUSH_FLOWS:-0} --dns-qps ${DNS_QPS:-0} \
            --sources ${SOURCES:-8} --out /run/plat-flows.json" >/dev/null
}
traffic_wait() {
    wait_until $((${1:-600} * 1000)) vm "$E" "test -s /run/plat-flows.json" >/dev/null ||
        fail "traffic generator produced no result"
    vm "$E" "cat /run/plat-flows.json" >"$OUT/flows.json" 2>/dev/null || true
}
flows_field() { vm "$E" "jq -r '.$1' /run/plat-flows.json"; }
# Names the lost flows of all kinds: a flow without an answer for the last 3 s
# of the run (flows.py END_SILENCE) is lost, even if its client saw no error.
report_lost() {
    vm "$E" "jq -r '.lost // [] | .[:10][] | \"lost: \\(.kind) flow of subscriber \\(.sub), client port \\(.port), silent for the last \\(.silent_ms) ms\"' /run/plat-flows.json" |
        while IFS= read -r l; do info "$l"; done
}
# report_unconnected <kind> <established>: the survival percentages count
# established flows only (UDP flows need no connection: nothing requested).
report_unconnected() {
    flow_kind=$1
    flow_est=${2:-0}
    req=$(flows_field "${flow_kind}_requested")
    case $req in '' | *[!0-9]*) return 0 ;; *) ;; esac
    [ "$req" -le "$flow_est" ] || info "$((req - flow_est)) of $req $flow_kind flows never connected"
}
# check_flows <min-tcp-survival-%> <max-gap-ms or -> [min-new-conn-%]
# The gap is taken over the surviving flows; a lost flow counts in the survival.
check_flows() {
    report_lost
    total=$(flows_field tcp_flows)
    report_unconnected tcp "$total"
    alive=$(flows_field tcp_survived)
    gap=$(flows_field tcp_max_gap_ms)
    [ "${total:-0}" -gt 0 ] || { fail "no TCP flows were established"; return; }
    pct=$((alive * 100 / total))
    if [ "$pct" -ge "$1" ]; then pass "TCP survival $alive/$total ($pct% >= $1%)"; else fail "TCP survival $alive/$total ($pct% < $1%)"; fi
    if [ "$2" != - ]; then
        if [ "$gap" -le "$2" ]; then pass "max flow gap ${gap} ms <= $2 ms"; else fail "max flow gap ${gap} ms > $2 ms"; fi
    else
        info "max flow gap ${gap} ms, also at the end of the run (no limit)"
    fi
    if [ -n "${3:-}" ]; then
        ok=$(flows_field new_ok)
        bad=$(flows_field new_fail)
        npct=$((ok * 100 / (ok + bad + 1)))
        if [ "$npct" -ge "$3" ]; then pass "new connections $ok ok / $bad failed"; else fail "new connections $ok ok / $bad failed (< $3%)"; fi
    fi
}

# check_pushed <min-survival-%>: server-speaks-first and idle-then-push flows
# (only when started with PUSH_FLOWS / IDLE_FLOWS / UDP_PUSH_FLOWS). They survive a takeover
# only through restored session hints (ADF/APDF refuse the server's first
# packet otherwise), so this is the session-hints acceptance check.
check_pushed() {
    min_pct=$1
    for k in push idle udp_push; do
        total=$(flows_field ${k}_flows)
        report_unconnected "$k" "$total"
        [ "${total:-0}" -gt 0 ] || continue
        alive=$(flows_field ${k}_survived)
        pct=$((alive * 100 / total))
        if [ "$pct" -ge "$min_pct" ]; then pass "$k flows $alive/$total ($pct% >= $min_pct%)"; else fail "$k flows $alive/$total ($pct% < $min_pct%)"; fi
        gap=$(flows_field ${k}_max_gap_ms)
        [ "$gap" = null ] || info "$k flows: max gap ${gap} ms (no limit)"
    done
}

# --- edge capture: translated IPv4 leaving the nodes towards the edge --------
# The overlay floods (VXLAN without learning), so the edge also sees the frames
# nodes send each other. Steered packets are IPv6 until the owner translates
# them, so they never match this filter: each translated packet is seen once,
# from the node that translated it.
capture_start() {
    vm "$E" "systemctl stop plat-cap 2>/dev/null; systemctl reset-failed plat-cap 2>/dev/null; rm -f /run/plat-cap.txt
        systemd-run --unit plat-cap --collect --setenv=TZ=UTC sh -c \
            'exec tcpdump -l -n -e -tttt -i plha0 \"ip src net $POOL\" >/run/plat-cap.txt 2>/dev/null'" >/dev/null
    sleep 1
}
capture_stop() {
    vm "$E" "systemctl stop plat-cap" || true
    vm "$E" "cat /run/plat-cap.txt" >"$OUT/cap.txt" 2>/dev/null || true
    # "<date> <time> <src-mac> > ... <src-ip>.<port> > ..." -> pkts.txt for
    # attrib-check (ISO-8601 UTC, microseconds) and macs.txt (epoch-free).
    awk '{
        ts = $1 "T" $2 "Z"; mac = $3
        for (i = 4; i <= NF; i++) if ($i == ">" && $(i - 1) ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
            n = split($(i - 1), o, "."); print ts, o[1] "." o[2] "." o[3] "." o[4], o[5] > "'"$OUT"'/pkts.txt"
            print ts, mac, o[1] "." o[2] "." o[3] "." o[4] > "'"$OUT"'/macs.txt"; break
        }
    }' "$OUT/cap.txt"
}
overlay_mac() { vm "$1" "cat /sys/class/net/plha0/address"; }
# Packets sourced from <mac> at or after <ISO ts> in the capture.
pkts_from_after() {
    [ -f "$OUT/macs.txt" ] || { echo 0; return; }
    awk -v m="$1" -v t="$2" '$2 == m && $1 >= t' "$OUT/macs.txt" | grep -c . || true
}
# Slices (/28) sourced by both MACs within the same second after <ISO ts>.
dual_active_after() {
    [ -f "$OUT/macs.txt" ] || { echo 0; return; }
    awk -v t="$1" '$1 >= t {
        split($3, o, "."); s = o[1] "." o[2] "." o[3] "." int(o[4] / 16) * 16 "/28"
        sec = substr($1, 1, 19); seen[s, sec, $2] = 1; macs[s, sec] = macs[s, sec] (index(macs[s, sec], $2) ? "" : " " $2)
    } END { for (k in macs) if (split(macs[k], x, " ") > 1) n++; print n + 0 }' "$OUT/macs.txt"
}

# --- steering: which node a subscriber is sent to and which one owns it ------
# Nodes are named A, B (and C), subscribers by the hex group <n> of their /64.
node_vm() { case $1 in A) echo "$A" ;; B) echo "$B" ;; *) echo "${C:-}" ;; esac; }
sub_ids() {
    sub_count=$1
    awk -v n="$sub_count" 'BEGIN { for (i = 1; i <= n; i++) printf "%s%x", (i > 1 ? " " : ""), i }'
}
# add_subs <n> / del_subs <n>: subscriber /64s 9..n on the edge (setup.sh makes 1-8).
add_subs() {
    last_sub=$1
    vm "$E" "for s in $(sub_ids "$last_sub" | cut -d' ' -f9-); do ip -6 addr replace 2001:db8:100:\$s::1/64 dev cli0 nodad; ip -6 -n cli addr replace 2001:db8:100:\$s::10/64 dev cli1 nodad; done"
}
del_subs() {
    last_sub=$1
    vm "$E" "for s in $(sub_ids "$last_sub" | cut -d' ' -f9-); do ip -6 addr del 2001:db8:100:\$s::1/64 dev cli0; ip -6 -n cli addr del 2001:db8:100:\$s::10/64 dev cli1; done 2>/dev/null; true"
}

# edge_map <seconds>: which node the edge really sends each subscriber to:
# destination MACs of its packets on the overlay (`ip route get` does not match
# the forwarding hash). Prints
#   mac <mac> <node>          overlay MAC of a node
#   edge <subscriber> <mac>   the edge sent packets of the subscriber there
#   wire <src-mac> <member number> <n>   n packets steered by one node to a member
# Only frames sent by the edge itself to the NAT64 prefix count as its choice:
# a steered packet has the same source address and crosses the same overlay.
edge_map() {
    map_secs=$1
    for sn in A B ${C:+C}; do
        sv=$(node_vm "$sn")
        echo "mac $(overlay_mac "$sv") $sn"
    done
    vm "$E" "timeout $map_secs tcpdump -l -e -n -i plha0 'ip6 and ((ether src $(overlay_mac "$E") and dst host $SERVER6) or dst net $STEER_NET)' 2>/dev/null; true" >"$OUT/edge-ip6.txt"
    sed -n -e '/ > 2001:db8:5e:/d' -e 's/.* > \([0-9a-f:]\{17\}\),.* 2001:db8:100:\([0-9a-f]*\)::10\..*/edge \2 \1/p' "$OUT/edge-ip6.txt" | sort -u
    sed -n 's/^[^ ]* \([0-9a-f:]\{17\}\) > .* > 2001:db8:5e:\([0-9a-f]*\)::.*/\1 \2/p' "$OUT/edge-ip6.txt" | sort | uniq -c | awk '{ print "wire", $2, $3, $1 }'
}
# block_records <ISO ts>: "block <node> <action> <ipv4> <subscriber prefix>" in
# time order, from the current audit file of every node.
block_records() {
    rec_since=$1
    for sn in A B ${C:+C}; do
        sv=$(node_vm "$sn")
        vm "$sv" "cat /var/log/plat/nat64-audit.jsonl" | jq -r --arg n "$sn" --arg t "$rec_since" 'select(."@timestamp" >= $t) | select(."event.action" | test("nat_port_block_(allocate|adopt|release)")) | [."@timestamp", "block", $n, (."event.action" | sub("nat_port_block_"; "")), ."source.nat.ip", (."plat.subscriber.prefix" // "-")] | join(" ")'
    done | sort | cut -d' ' -f2-
}
# predict <file> <subscribers>: "<subscriber> <edge sends to> <owner> ok|lost"
# from edge_map plus block_records (or homes_at) output. With block records the
# owner is the last node to hold the subscriber's first block of this run: the
# test flows were opened on it. A later block (count mode, or a packet during
# the handover) does not carry them.
predict() {
    steer_file=$1
    steer_subs=$2
    awk -v ids="$(sub_ids "$steer_subs")" '$1 == "mac" { mac[$2] = $3 }
        $1 == "edge" { edge[$2] = edge[$2] (($3 in mac) ? mac[$3] : "?") }
        $1 == "home" { own[$2] = $3 }
        $1 == "block" && $3 != "release" { split($5, p, ":"); s = p[4]; if (!(s in first)) first[s] = $4; if ($4 == first[s]) own[s] = $2 }
        END { n = split(ids, id, " "); for (i = 1; i <= n; i++) { s = id[i]; print s, (edge[s] == "" ? "-" : edge[s]), (own[s] == "" ? "-" : own[s]), (own[s] != "" && own[s] == edge[s] ? "ok" : "lost") } }' "$steer_file"
}
# homes_at <ISO ts>: after attrib, "home <subscriber> <nodes>": every node that
# held a block of the subscriber at that time, replayed from the complete audit
# logs. For cases that do not start cold, where the first block is unknown.
homes_at() {
    homes_ts=$1
    for sn in A B ${C:+C}; do
        grep -hE '"event.action":"(nat_port_block_(allocate|adopt|release)|service_start)"' "$OUT/audit-$(echo "$sn" | tr ABC abc).jsonl" |
            jq -r --arg n "$sn" --arg t "$homes_ts" 'select(."@timestamp" <= $t) | [."@timestamp", $n, (."event.action" | sub("nat_port_block_"; "")), "\(."source.nat.ip"):\(."plat.nat.port_start")", (."plat.subscriber.prefix" // "-")] | join(" ")' || true
    done | sort -s -k1,1 | awk '
        $3 == "allocate" || $3 == "adopt" { split($5, p, ":"); node[$4] = $2; who[$4] = p[4] }
        $3 == "release" && node[$4] == $2 { delete node[$4] }
        $3 == "service_start" { for (k in node) if (node[k] == $2) delete node[k] }
        END { for (k in node) if (index(h[who[k]], node[k]) == 0) h[who[k]] = h[who[k]] node[k]; for (s in h) print "home", s, h[s] }'
}

# sub_report <probe.json or "">: one line per subscriber of $OUT/predicted.txt with
# its flows ($OUT/flows.json) and probe connections. Sets
#   bad     number of subscribers whose result differs from the prediction
#   hurt    subscribers that lost at least one flow (or had none)
#   cutoff  subscribers that lost more than 90 % of their flows (or had none)
#   away    number of subscribers the edge sends to a node that is not the owner
sub_report() {
    new_file=$1
    bad=0 hurt='' cutoff='' away=0
    while read -r s e o p; do
        r=$(jq -r --arg s "$s" '(.tcp_by_subscriber[$s] // [0, 0]) | "\(.[0])/\(.[1])"' "$OUT/flows.json" 2>/dev/null) || r=
        r=${r:-0/0}
        if [ "${r#*/}" -eq 0 ]; then a=none; elif [ "${r%/*}" -eq "${r#*/}" ]; then a=ok; elif [ $((${r%/*} * 10)) -lt "${r#*/}" ]; then a=lost; else a=partial; fi
        [ "$a" = "$p" ] || bad=$((bad + 1))
        case $a in ok) ;; partial) hurt="$hurt $s" ;; *) hurt="$hurt $s" cutoff="$cutoff $s" ;; esac
        w="predicted $p"
        case $e$o in
            *-*) [ "$STEERING" != forward ] || w="path unknown" ;;
            *)
                [ "$e" = "$o" ] || away=$((away + 1))
                if [ "$STEERING" = forward ]; then if [ "$e" = "$o" ]; then w="direct"; else w="needs forwarding"; fi; fi
                ;;
        esac
        nc=
        [ -z "$new_file" ] || nc=", new connections $(jq -r --arg s "$s" '(.tcp_by_subscriber[$s] // [0, 0])[1]' "$new_file" 2>/dev/null || true)/2"
        info "subscriber $s: edge sends to $e, mapping on $o, $w, flows alive $r ($a)$nc"
    done <"$OUT/predicted.txt"
}

# probe <subscribers>: two new connections per subscriber (JSON on stdout),
# with forward also a few one-shot UDP exchanges each.
probe() {
    probe_subs=$1
    pq=0
    [ "$STEERING" != forward ] || pq=$probe_subs
    vm "$E" "rm -f /tmp/new.json; ip netns exec cli python3 /opt/plat-test/flows.py client --target $SERVER6 --duration 3 --flows $((probe_subs * 2)) --udp-pps 0 --cps 0 --dns-qps $pq --sources $probe_subs --out /tmp/new.json; cat /tmp/new.json"
}
# refused <probe.json> <subscribers>: subscribers whose two probe connections
# did not both establish (all of them when the probe gave no result).
refused() {
    probe_file=$1
    rn=$2
    jq -e .tcp_by_subscriber "$probe_file" >/dev/null 2>&1 || { sub_ids "$rn"; return; }
    jq -r --arg ids "$(sub_ids "$rn")" '. as $r | [$ids | split(" ")[] | select((($r.tcp_by_subscriber[.] // [0, 0])[1]) < 2)] | join(" ")' "$probe_file"
}
# udp_refused <probe.json> <subscribers>: subscribers without one answered UDP exchange.
udp_refused() {
    probe_file=$1
    rn=$2
    jq -e .dns_by_subscriber "$probe_file" >/dev/null 2>&1 || { sub_ids "$rn"; return; }
    jq -r --arg ids "$(sub_ids "$rn")" '. as $r | [$ids | split(" ")[] | select((($r.dns_by_subscriber[.] // [0, 0])[0]) < 1)] | join(" ")' "$probe_file"
}

# addresses <ISO ts>: after attrib, "<subscriber prefix> <ipv4>" pairs of the
# test subscribers since then, in $OUT/addresses.txt.
addresses() {
    since=$1
    set -- "$OUT/audit-a.jsonl" "$OUT/audit-b.jsonl" ${C:+"$OUT/audit-c.jsonl"}
    jq -r --arg t "$since" 'select(."@timestamp" >= $t) | select(."event.action" | test("nat_port_block_(allocate|adopt)")) | select(."plat.subscriber.prefix" | test("^2001:db8:100:[0-9a-f]{1,2}::/64$")) | [."plat.subscriber.prefix", ."source.nat.ip"] | join(" ")' \
        "$@" | sort -u >"$OUT/addresses.txt"
    info "IPv4 addresses per subscriber in this run: $(cut -d" " -f1 "$OUT/addresses.txt" | uniq -c | awk '{ printf "%s ", $1 }')"
}
# check_one_address <subscribers>: after addresses, exactly one for each.
check_one_address() {
    addr_subs=$1
    odd=$(awk -v ids="$(sub_ids "$addr_subs")" '{ split($1, p, ":"); c[p[4]]++ }
        END { n = split(ids, id, " "); for (i = 1; i <= n; i++) if (c[id[i]] != 1) printf "%s(%d) ", id[i], c[id[i]] }' "$OUT/addresses.txt")
    if [ -z "$odd" ]; then pass "exactly one IPv4 address for each of the $addr_subs subscribers"; else fail "not exactly one IPv4 address for subscriber(count) $odd"; fi
}

# steer_snap <label>: steering counters of every node in $OUT/steer-<label>.txt:
# "<node> <forwarded> <received> <drops: steer_loop> <cluster_fenced> <missteered>".
steer_snap() {
    snap_label=$1
    for sn in A B ${C:+C}; do
        sv=$(node_vm "$sn")
        vm "$sv" "$METRICS_CMD" >"$OUT/metrics-$snap_label-$sn.txt" 2>/dev/null || true
        awk -v n="$sn" 'function is(m) { return index($0, m) == 1 }
            is("plat_cluster_steer_forwarded_total") { f += $NF }
            is("plat_cluster_steer_received_total") { r += $NF }
            is("plat_drops_total{") && /reason="steer_loop"/ { l += $NF }
            is("plat_drops_total{") && /reason="cluster_fenced"/ { c += $NF }
            is("plat_drops_total{") && /reason="missteered"/ { m += $NF }
            END { printf "%s %d %d %d %d %d\n", n, f, r, l, c, m }' "$OUT/metrics-$snap_label-$sn.txt"
    done >"$OUT/steer-$snap_label.txt"
}
# check_steered <start label, or - for a cold start> <away> <0|1>: takes the end
# snapshot, reports the counters since the start label and checks that packets
# were forwarded and received if <away> subscribers needed it. 1: a run in
# which nobody needed forwarding proves nothing and fails.
check_steered() {
    from_label=$1
    misplaced=$2
    need_fwd=$3
    [ "$from_label" != - ] || : >"$OUT/steer--.txt"
    steer_snap end
    # A counter below its start value belongs to a restarted platd.
    awk -v first="$OUT/steer-$from_label.txt" 'FILENAME == first { for (i = 2; i <= 6; i++) b[$1, i] = $i; next }
        { for (i = 2; i <= 6; i++) if ($i >= b[$1, i]) $i -= b[$1, i]; print }' "$OUT/steer-$from_label.txt" "$OUT/steer-end.txt" >"$OUT/steer-delta.txt"
    fwd=0 rcv=0
    while read -r sn f r l c m; do
        info "node $sn: steered packets forwarded $f, received $r; drops steer_loop $l, cluster_fenced $c, missteered $m"
        fwd=$((fwd + f)) rcv=$((rcv + r))
    done <"$OUT/steer-delta.txt"
    if [ "$fwd" -gt 0 ] && [ "$rcv" -eq 0 ]; then
        fail "$fwd packets forwarded, none received: check 'ip -6 route get' of the peer prefix, the plat-steer-* nft rules and the wire lines in $OUT/steer.txt"
    elif [ "$misplaced" -gt 0 ]; then
        if [ "$fwd" -gt 0 ]; then pass "packets of $misplaced misplaced subscriber(s) forwarded ($fwd) and received ($rcv)"; else fail "$misplaced subscriber(s) reach a node that is not the owner, but nothing was forwarded"; fi
    elif [ "$need_fwd" = 1 ]; then
        fail "inconclusive: the edge sent every subscriber to its owner, so forwarding was not needed; repeat the run"
    else
        info "the edge sent every subscriber to its owner; forwarded $fwd, received $rcv"
    fi
}
# check_forward <subscribers> <probe.json>: after sub_report, forward mode only.
check_forward() {
    fwd_subs=$1
    fwd_probe=$2
    if [ -z "$hurt" ]; then pass "forward: 0 of $fwd_subs subscribers lost flows"; else fail "forward: flows lost for subscriber(s)$hurt"; fi
    est=$(jq '[.tcp_by_subscriber[][1]] | add // 0' "$OUT/flows.json" 2>/dev/null) || est=0
    req=$(jq '.tcp_requested + .push_requested + .idle_requested' "$OUT/flows.json" 2>/dev/null) || req=-1
    if [ "${est:-0}" -eq "${req:--1}" ]; then pass "forward: all $est flows were established"; else fail "forward: only $est of $req flows were established"; fi
    cut=$(refused "$fwd_probe" "$fwd_subs")
    if [ -z "$cut" ]; then pass "forward: new connections 2/2 for all $fwd_subs subscribers"; else fail "forward: new connections refused for subscriber(s) $cut"; fi
    ucut=$(udp_refused "$fwd_probe" "$fwd_subs")
    if [ -z "$ucut" ]; then pass "forward: new UDP exchanges work for all $fwd_subs subscribers"; else fail "forward: new UDP exchanges unanswered for subscriber(s) $ucut"; fi
}
# uploads <subscribers>: full-size uploads of every subscriber, one after the
# other (forward mode), result in $OUT/uploads.json. The path MTU the client
# has learnt is forgotten first, as far as the kernel supports it.
uploads() {
    up_subs=$1
    vm "$E" "rm -f /tmp/uploads.json; ip netns exec cli ip -6 route flush cache 2>/dev/null
        ip netns exec cli python3 /opt/plat-test/flows.py upload --target $SERVER6 --sources $up_subs --probe-size $OVERLAY_MTU --out /tmp/uploads.json; cat /tmp/uploads.json" >"$OUT/uploads.json" || true
}
# check_uploads <subscribers>: after predict and uploads. Every upload must
# complete. A subscriber the edge sends to the wrong node must get platd's
# Packet Too Big (MTU $STEER_MTU), and every one must quote the NAT64 address:
# one that quotes a steering address is useless to the client (RFC-001).
check_uploads() {
    cu_subs=$1
    if ! jq -e --argjson n "$cu_subs" 'length == $n' "$OUT/uploads.json" >/dev/null 2>&1; then
        fail "uploads: no result for all $cu_subs subscribers"
        return
    fi
    jq -r 'to_entries[] | "\(.key): TCP \(.value.tcp.got)/\(.value.tcp.sent) bytes in \(.value.tcp.ms) ms, MSS \(.value.tcp.mss_start) -> \(.value.tcp.mss_end), UDP 1500 answered at try \(.value.udp_1500), too big: \(.value.too_big + .value.probe.too_big)"' "$OUT/uploads.json" |
        while IFS= read -r l; do info "upload of subscriber $l"; done
    up=$(jq -r '[to_entries[] | select(.value.tcp.got != .value.tcp.sent) | .key] | join(" ")' "$OUT/uploads.json")
    if [ -z "$up" ]; then pass "full-size TCP uploads complete for all $cu_subs subscribers"; else fail "TCP uploads incomplete for subscriber(s) $up"; fi
    up=$(jq -r '[to_entries[] | select(.value.udp_1500 == 0) | .key] | join(" ")' "$OUT/uploads.json")
    if [ -z "$up" ]; then pass "1500-byte UDP arrives for all $cu_subs subscribers"; else fail "1500-byte UDP lost for subscriber(s) $up"; fi
    up=$(jq -r --arg d "$SERVER6" '[.[] | (.too_big, .probe.too_big) | keys[] | split(" ") | select(.[1] != $d) | .[1]] | unique | join(" ")' "$OUT/uploads.json")
    if [ -z "$up" ]; then pass "every Packet Too Big quotes the NAT64 destination"; else fail "Packet Too Big quotes $up instead of $SERVER6"; fi
    mis=$(awk '$2 != "-" && $3 != "-" && $2 != $3 { printf "%s%s", (n++ ? " " : ""), $1 }' "$OUT/predicted.txt")
    [ -n "$mis" ] || { info "no subscriber at the wrong node: platd's Packet Too Big not needed"; return; }
    up=$(jq -r --arg ids "$mis" --arg k "$STEER_MTU $SERVER6" '. as $r | [$ids | split(" ")[] | select(($r[.].probe.too_big[$k] // 0) == 0)] | join(" ")' "$OUT/uploads.json")
    if [ -z "$up" ]; then pass "platd answers a $OVERLAY_MTU-byte packet at the wrong node with Packet Too Big, MTU $STEER_MTU (subscribers $mis)"; else fail "no Packet Too Big with MTU $STEER_MTU for misplaced subscriber(s) $up"; fi
}
# Per-subscriber result of a case that does not start cold (F5, F12).
# subs_mark: once the slices are placed and while the traffic runs.
# check_subs <counter start label>: after traffic_wait and attrib.
subs_mark() {
    edge_map 12 >"$OUT/steer.txt"
    T_MAP=$(iso_now "$E")
}
check_subs() {
    subs_from=$1
    homes_at "$T_MAP" >>"$OUT/steer.txt"
    predict "$OUT/steer.txt" 8 >"$OUT/predicted.txt"
    sub_report ""
    if [ "$STEERING" = forward ]; then
        check_steered "$subs_from" "$away" 0
    else
        info "$STEERING: edge choice and owner explain $((8 - bad)) of 8 results"
    fi
    if [ -z "$cutoff" ]; then pass "no subscriber cut off"; else fail "subscriber(s) cut off:$cutoff"; fi
}

# --- impairment of the peer link (overlay, port 7946) -----------------------
# Drops cluster traffic between this VM and the given peer address.
block_peer() {
    vm "$1" "nft add table inet plat_test 2>/dev/null; nft 'add chain inet plat_test cut { type filter hook input priority -10; }' 2>/dev/null
        nft 'add chain inet plat_test cuto { type filter hook output priority -10; }' 2>/dev/null
        nft add rule inet plat_test cut ip saddr $2 tcp dport $PEER_PORT drop
        nft add rule inet plat_test cut ip saddr $2 tcp sport $PEER_PORT drop
        nft add rule inet plat_test cuto ip daddr $2 tcp dport $PEER_PORT drop
        nft add rule inet plat_test cuto ip daddr $2 tcp sport $PEER_PORT drop"
}
unblock_all() { vm "$1" "nft delete table inet plat_test 2>/dev/null || true"; }
iso_now() { vm "$1" "date -u +%Y-%m-%dT%H:%M:%S.%6NZ"; }

# --- configuration ------------------------------------------------------------
steer_prefix() { echo "2001:db8:5e:$(($1 + 1))::/96"; } # <node-id>
# gen_config <node-id> <listen-ip> <member ids, e.g. "0 1"> [port_block_size]
# Prints a platd.toml derived from config/platd.example.toml (the shipped
# example stays the single source of the non-cluster settings).
gen_config() {
    gid=$1
    gip=$2
    gmembers=$3
    gpbs=${4:-512}
    gn=$(echo "$gmembers" | wc -w | tr -d ' ')
    awk -v id="$gid" -v name="plat-$((gid + 1))" -v n="$gn" -v pbs="$gpbs" -v ms="${PLAT_MAX_SESSIONS:-1048576}" -v syslog="$E_IP:514" -v steering="$STEERING" -v smtu="$STEER_MTU" '
        /^\[/ { sec = $0 }
        sec == "[node]" && /^id = / { print "id = " id; next }
        sec == "[node]" && /^name = / { print "name = \"" name "\""; next }
        sec == "[cluster]" && /^node_count = / {
            print "node_count = " n; print "partition = \"slices\""; print "slice_prefix_len = 28"; next
        }
        sec == "[nat64]" && /^port_block_size = / { print "port_block_size = " pbs; next }
        # Fits the 4 GiB node: session hints add 112 B per max_sessions (POAM-021 start check).
        sec == "[nat64]" && /^max_sessions = / { print "max_sessions = " ms; next }
        sec == "[[audit.syslog]]" && /^address = / { print "address = \"" syslog "\""; next }
        # The test server 203.0.113.10 is TEST-NET-3 (non-global, SC-7 default deny).
        sec == "[translation]" && /^allow_non_global_destinations = / { print "allow_non_global_destinations = true   # test bed: TEST-NET-3 server"; next }
        # Limits steered packets too; must not exceed the MTU of plha0.
        sec == "[translation]" && steering == "forward" && /^ipv6_mtu = / { print "ipv6_mtu = " smtu; next }
        sec == "[translation]" && steering == "forward" && /^cross_node_hairpin = / { print; print "cluster_interfaces = [\"plha0\"]"; next }
        sec == "[tls.revocation]" && /^mode = / { print "mode = \"off\"   # test PKI without CRL/OCSP"; next }
        { print }' "$ROOT/config/platd.example.toml"
    for m in $gmembers; do
        printf '\n[[cluster.members]]\nid = %s\nname = "plat-%s"\npeer_addr = "192.168.205.%s:%s"\nidentity = "dns:plat-%s.cluster.example"\n' \
            "$m" "$((m + 1))" "$((11 + m))" "$PEER_PORT" "$((m + 1))"
        [ "$STEERING" != forward ] || printf 'steer_prefix = "%s"\n' "$(steer_prefix "$m")"
    done
    printf '\n[cluster.ha]\nenabled = true\nlisten = "%s:%s"\n' "$gip" "$PEER_PORT"
    if [ "$gn" -eq 2 ]; then
        printf 'witness = { addr = "%s:%s", identity = "dns:witness.cluster.example" }\n' "$E_IP" "$PEER_PORT"
    fi
    cat <<CFG
auto_failover = true
lease_ms = $LEASE_MS
heartbeat_ms = 500
drift_margin_pct = $DRIFT_PCT
failback_delay_secs = $FAILBACK_SECS
state_dir = "/var/lib/plat/cluster"
hook_timeout_ms = 5000
session_hints = "${PLAT_SESSION_HINTS:-tcp}"

[cluster.ha.hooks]
announce = "/usr/libexec/plat/frr-announce.sh"
withdraw = "/usr/libexec/plat/frr-withdraw.sh"

[cluster.ha.tls]
cert_file = "/etc/plat/tls/cluster.crt"
key_file = "/etc/plat/tls/cluster.key"
ca_file = "/etc/plat/tls/ca.crt"

[cluster.steering]
mode = "$STEERING"
CFG
    # PLAT_XDP=1 (xdp-setup.sh, f14): the XDP fast path on the overlay, in
    # generic mode (VXLAN has no driver XDP). deadline_ms <= lease_ms x
    # (1 - drift_margin_pct/100) = 2700.
    if [ "${PLAT_XDP:-0}" = 1 ]; then
        cat <<CFG

[xdp]
enabled = true
mode = "generic"
allow_generic = true
max_sessions = 65536
heartbeat_ms = 250
deadline_ms = 1000
[[xdp.interfaces]]
name = "plha0"
role = "both"
CFG
    fi
}

# FRR: node_frr <hostname> <overlay ip>; install_frr <vm> <file>.
node_frr() {
    cat <<EOF
frr defaults traditional
hostname $1
!
bfd
 profile fast
  receive-interval 300
  transmit-interval 300
  detect-multiplier 3
 exit
exit
!
router bgp 64513
 bgp router-id $2
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 no bgp network import-check
 timers bgp 1 3
 neighbor $E_IP remote-as 64512
 neighbor $E_IP bfd profile fast
 neighbor $E6 remote-as 64512
 neighbor $E6 bfd profile fast
 address-family ipv4 unicast
  neighbor $E_IP activate
 exit-address-family
 address-family ipv6 unicast
  neighbor $E6 activate
 exit-address-family
exit
EOF
}
install_frr() {
    frr_vm=$1
    frr_file=$2
    limactl copy "$frr_file" "$frr_vm:/tmp/frr.conf"
    vm "$frr_vm" "install -m 0640 -o frr -g frr /tmp/frr.conf /etc/frr/frr.conf && { systemctl reset-failed frr 2>/dev/null; systemctl restart frr; }"
}
# install_peer_cert <vm>: the peer certificate and key copied to /tmp. The key
# does not stay there, whether or not the installation works (SEC-006).
install_peer_cert() {
    cert_vm=$1
    vm "$cert_vm" "trap 'rm -f /tmp/cluster.key' EXIT
        install -m 0644 /tmp/cluster.crt /etc/plat/tls/cluster.crt && install -m 0640 -o root -g plat /tmp/cluster.key /etc/plat/tls/cluster.key"
}
# install_config <vm> <file>: root:plat 0640 as in the README.
install_config() {
    limactl copy "$2" "$1:/tmp/platd.toml.new" &&
        vm "$1" "install -m 0640 -o root -g plat /tmp/platd.toml.new /etc/plat/platd.toml && rm -f /tmp/platd.toml.new"
}
# install_steering <vm> <node-id> <member ids>: forward mode, after
# install_config. Routes to the peers' steering prefixes over the overlay, kept
# through a reboot (F2) and a restart of the overlay by a unit of their own; the
# own prefix is routed to the TUN by plat-tun-setup.sh. Their MTU is platd's
# limit: a larger packet that platd steers anyway is refused by the kernel,
# with an answer that quotes the steering address, instead of slipping through
# the overlay (RFC-011). "lock", because IPv6 forwarding ignores a route MTU
# without it. Then checks that the installed platd and setup script know the
# mode at all.
install_steering() {
    st_vm=$1
    st_id=$2
    st_members=$3
    {
        printf '#!/bin/sh\n# Generated by deploy/tests/cluster/lib.sh - test bed only.\nset -eu\n'
        for m in 0 1 2; do echo "ip -6 route del $(steer_prefix "$m") dev plha0 2>/dev/null || true"; done
        for m in $st_members; do
            [ "$m" -eq "$st_id" ] || echo "ip -6 route replace $(steer_prefix "$m") via fd00:205::$((11 + m)) dev plha0 mtu lock $STEER_MTU"
        done
    } >"$OUT/steer-routes-$st_vm.sh"
    limactl copy "$OUT/steer-routes-$st_vm.sh" "$st_vm:/tmp/plat-steer-routes.sh"
    vm "$st_vm" "install -m 0755 /tmp/plat-steer-routes.sh /usr/local/sbin/plat-steer-routes.sh
cat >/etc/systemd/system/plat-steer-routes.service <<'UNIT'
[Unit]
Description=usg-plat cluster test: routes to the steering prefixes of the peers
After=plat-overlay.service
PartOf=plat-overlay.service
Before=platd.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/plat-steer-routes.sh

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload && systemctl enable plat-steer-routes 2>/dev/null; systemctl restart plat-steer-routes" ||
        { echo "$CASE: cannot install the steering routes on $st_vm" >&2; exit 2; }
    vm "$st_vm" "platd check-config --config /etc/plat/platd.toml >/dev/null && grep -q PLAT_STEER_PREFIX /usr/libexec/plat/plat-tun-setup.sh" ||
        { echo "$CASE: platd or plat-tun-setup.sh on $st_vm does not support steering mode forward: run setup.sh with the new build" >&2; exit 2; }
}
# Default configs: A = id 0, B = id 1, both members.
restore_configs() {
    gen_config 0 "$A_IP" "0 1" >"$OUT/a.toml"
    gen_config 1 "$B_IP" "0 1" >"$OUT/b.toml"
    install_config "$A" "$OUT/a.toml"
    install_config "$B" "$OUT/b.toml"
    if [ "$STEERING" = forward ]; then
        install_steering "$A" 0 "0 1"
        install_steering "$B" 1 "0 1"
    fi
}

# Back to the healthy baseline after a case (impairments removed, default
# configs, everything running, every slice active exactly once).
restore() {
    for v in "$A" "$B" "$E"; do vm_up "$v" || limactl start "$v" >/dev/null; done
    for v in "$A" "$B"; do
        unblock_all "$v"
        vm "$v" "tc qdisc del dev plha0 root 2>/dev/null; systemctl start chrony frr; true"
    done
    vm "$E" "systemctl stop plat-f13-ka 2>/dev/null; ip -6 rule del pref 207 2>/dev/null; ip -6 route flush table 207 2>/dev/null; systemctl start plat-witness; true"
    restore_configs
    # Cases that installed another config set CONFIG_CHANGED=1.
    if [ "${CONFIG_CHANGED:-0}" = 1 ]; then
        vm "$A" "systemctl restart platd"
        vm "$B" "systemctl restart platd"
    fi
    ensure_cluster
}
