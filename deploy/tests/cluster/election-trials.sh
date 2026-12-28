#!/bin/sh
# Leader-crash takeover timing with three data members and no witness (WU-A5,
# POAM-007 (2)). Adds a third VM to the bed of setup.sh; no edge traffic.
# Usage: election-trials.sh [trials]   (default 30; 0 = only configure)
#
# Prerequisites: setup.sh done, and the third node C as a clone of node B:
#   limactl stop plat-linux-2; limactl clone plat-linux-2 plat-linux-3
#   limactl start plat-linux-2; limactl start plat-linux-3   (PLAT_C)
#
# Per trial: wait until all 16 slices are active exactly once on three live
# members, SIGKILL the view leader's platd, and measure from the kill time
# (victim clock) to the last takeover cluster_slice_acquire record of the
# survivors (their clocks; all chrony-synced). `active` in the audit log is
# written before the slice serves, so the figure excludes the route move.
# failback_delay_secs is 10 here (60 in the f* cases): it only shortens the
# wait between trials. Results: $OUT/trials.txt.
# On exit nodes A and B get the two-member + witness configuration back.
#
# COMPLIANCE MAPPING:
# - NIST 800-53: CP-10, SC-5(2) (recovery time after a leader crash)
set -eu
CASE=election-trials
# shellcheck source=deploy/tests/cluster/lib.sh
. "$(dirname "$0")/lib.sh"
C=${PLAT_C:-plat-linux-3}
C_IP=192.168.205.13
FAILBACK_SECS=10
N=${1:-30}

vm_ip() {
    ip_vm=$1
    vm "$ip_vm" "ip -4 -o addr show | awk '\$4 ~ /^192\\.168\\.104\\./ { split(\$4, a, \"/\"); print a[1]; exit }'"
}
name_of() {
    member=$1
    case $member in
        0) echo "$A" ;;
        1) echo "$B" ;;
        2) echo "$C" ;;
        *) echo "$CASE: unknown member id '$member'" >&2; return 1 ;;
    esac
}

setup_three() {
    vm_up "$C" || limactl start "$C" >/dev/null
    ua=$(vm_ip "$A") ub=$(vm_ip "$B") uc=$(vm_ip "$C")
    [ -n "$uc" ] && [ "$uc" != "$ub" ] && [ "$uc" != "$ua" ] || { echo "$CASE: bad underlay address of $C: $uc" >&2; exit 2; }
    vm "$E" "systemctl stop plat-witness"
    for v in "$A" "$B" "$C"; do vm "$v" "systemctl stop platd; systemctl reset-failed platd 2>/dev/null; true"; done
    # The clone carries node B's overlay, certificate and state, and its
    # machine-id, from which systemd derives the MAC of plha0: set our own.
    vm "$C" "hostnamectl set-hostname lima-$C; systemctl disable --now plat-overlay frr 2>/dev/null; ip link del plha0 2>/dev/null
        ip link add plha0 address 02:00:c0:a8:cd:0d type vxlan id 205 dstport 4789 local $uc nolearning && ip link set plha0 mtu 1450 up
        ip addr add $C_IP/24 dev plha0
        for p in $ua $ub; do bridge fdb append 00:00:00:00:00:00 dev plha0 dst \$p; done
        rm -rf /var/lib/plat/cluster/* /var/log/plat/nat64-audit.jsonl* /var/lib/plat-audit-archive/*"
    for v in "$A" "$B"; do
        vm "$v" "bridge fdb show dev plha0 | grep -q 'dst $uc ' || bridge fdb append 00:00:00:00:00:00 dev plha0 dst $uc"
    done
    if ! vm "$B" "ip neigh flush dev plha0; ping -c 3 -i 0.3 -W 1 $C_IP >/dev/null" ||
        ! vm "$C" "ping -c 3 -i 0.3 -W 1 $A_IP >/dev/null"; then
        echo "$CASE: overlay is not a full mesh" >&2
        exit 2
    fi
    cat >"$OUT/pki3.sh" <<'PKI'
set -e
cd /root/plat-pki
[ -f plat-3.crt ] || {
    openssl ecparam -name prime256v1 -genkey -noout -out plat-3.key
    openssl req -new -key plat-3.key -subj "/CN=plat-3.cluster.example" -out plat-3.csr
    printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:plat-3.cluster.example\n" >plat-3.ext
    openssl x509 -req -in plat-3.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -sha256 -extfile plat-3.ext -out plat-3.crt
}
PKI
    limactl copy "$OUT/pki3.sh" "$E:/tmp/plat-pki3.sh"
    vm "$E" "sh /tmp/plat-pki3.sh" >/dev/null 2>&1
    umask 077
    vm "$E" "cat /root/plat-pki/plat-3.crt" >"$OUT/plat-3.crt"
    vm "$E" "cat /root/plat-pki/plat-3.key" >"$OUT/plat-3.key"
    limactl copy "$OUT/plat-3.crt" "$C:/tmp/cluster.crt"
    limactl copy "$OUT/plat-3.key" "$C:/tmp/cluster.key"
    vm "$C" "install -m 0644 /tmp/cluster.crt /etc/plat/tls/cluster.crt && install -m 0640 -o root -g plat /tmp/cluster.key /etc/plat/tls/cluster.key && rm -f /tmp/cluster.key"
    gen_config 0 "$A_IP" "0 1 2" >"$OUT/a3.toml"
    gen_config 1 "$B_IP" "0 1 2" >"$OUT/b3.toml"
    # No FRR on C: no route hooks (the crash measured is the leader's).
    gen_config 2 "$C_IP" "0 1 2" | awk '/^\[cluster.ha.hooks\]/ { skip = 1; next } /^\[/ { skip = 0 } !skip' >"$OUT/c3.toml"
    install_config "$A" "$OUT/a3.toml"
    install_config "$B" "$OUT/b3.toml"
    install_config "$C" "$OUT/c3.toml"
    for v in "$A" "$B" "$C"; do vm "$v" "platd check-config --config /etc/plat/platd.toml >/dev/null && systemctl start platd"; done
}
teardown_three() {
    trap - EXIT
    for v in "$A" "$B" "$C"; do vm "$v" "systemctl stop platd" || true; done
    FAILBACK_SECS=60
    restore_configs
    vm "$E" "systemctl start plat-witness" || true
    platd_start "$A" || true
    platd_start "$B" || true
}

sum3() { echo $(($(active_slices "$A") + $(active_slices "$B") + $(active_slices "$C"))); }
# shellcheck disable=SC2329  # used through wait_until
healthy3() {
    a=$(active_slices "$A") b=$(active_slices "$B") c=$(active_slices "$C")
    [ "$a" -gt 0 ] && [ "$b" -gt 0 ] && [ "$c" -gt 0 ] && [ $((a + b + c)) -eq 16 ]
}
skews() { for v in "$A" "$B" "$C"; do vm "$v" "chronyc tracking" | awk -v v="$v" '/System time/ { printf "%s %s%s ", v, $4, ($6 == "slow" ? " slow" : " fast") }'; done; echo; }

trap teardown_three EXIT
setup_three
info "peer RTT A-B, A-C: $(vm "$A" "ping -q -c 20 -i 0.05 $B_IP | tail -1; ping -q -c 20 -i 0.05 $C_IP | tail -1" | tr '\n' ' ')"
info "clocks: $(skews)"
i=1
while [ "$i" -le "$N" ]; do
    wait_until 120000 healthy3 >/dev/null || { fail "trial $i: baseline not healthy (active $(sum3))"; break; }
    sleep 2
    leader=$(cluster_json "$A" | sed -n 's/.*"leader":\([0-9]*\).*/\1/p')
    victim=$(name_of "$leader")
    [ -n "$victim" ] || { fail "trial $i: no leader"; break; }
    vslices=$(active_slices "$victim")
    t_kill=$(vm "$victim" "date -u +%s%6N; systemctl kill --kill-whom=main -s KILL platd; systemctl stop platd" | head -n 1)
    sleep 8
    last=0 n_acq=0 total=0 who=
    for s in "$A" "$B" "$C"; do
        [ "$s" != "$victim" ] || continue
        total=$((total + $(active_slices "$s")))
        ts=$(vm "$s" "$AUDIT_CAT | tail -n 3000 | grep -F '\"event.action\":\"cluster_slice_acquire\"' | grep -F '\"cluster.reason\":\"takeover\"' | sed 's/^{\"@timestamp\":\"\\([^\"]*\\)\".*/\\1/' | while read -r t; do date -u -d \"\$t\" +%s%6N; done")
        for t in $ts; do
            [ "$t" -ge "$t_kill" ] || continue
            n_acq=$((n_acq + 1))
            [ "$t" -le "$last" ] || last=$t
        done
        who="$who $s"
    done
    if [ "$total" -eq 16 ] && [ "$last" -gt 0 ]; then ms=$(((last - t_kill) / 1000)); else ms="timeout"; fi
    line="trial $i leader=$leader victim_slices=$vslices acquired=$n_acq active_after=$total audit_ms=$ms"
    info "$line"
    echo "$line" >>"$OUT/trials.txt"
    [ "$ms" != timeout ] && [ "$ms" -le "$TAKEOVER_BUDGET_MS" ] || fail "trial $i: $ms ms (budget $TAKEOVER_BUDGET_MS ms)"
    platd_start "$victim"
    i=$((i + 1))
done
info "clocks: $(skews)"
if [ -s "$OUT/trials.txt" ]; then
    info "$(sed -n 's/.*audit_ms=\([0-9]*\)$/\1/p' "$OUT/trials.txt" | sort -n | awk '{ v[NR] = $1 } END { printf "n=%d min=%d median=%d max=%d ms", NR, v[1], v[int((NR + 1) / 2)], v[NR] }')"
    [ "$FAILS" -gt 0 ] || pass "every leader crash taken over within $TAKEOVER_BUDGET_MS ms"
fi
teardown_three
finish
