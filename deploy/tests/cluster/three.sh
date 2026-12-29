#!/bin/sh
# A temporary third data member C for the two-node bed of setup.sh. Sourced
# after lib.sh by election-trials.sh and f15-three-member-crash.sh.
#
# Prerequisite: node C as a clone of node B, made after the last setup.sh:
#   limactl stop plat-linux-2; limactl clone plat-linux-2 plat-linux-3
#   limactl start plat-linux-2; limactl start plat-linux-3   (PLAT_C)
#
# setup_three gives the clone its own identity (host name, overlay address and
# MAC, certificate, empty state and audit log) and configures three members and
# no witness; teardown_three returns A and B to two members and the witness.
# THREE_ROUTES=1 (set before sourcing): C also announces its slices and the
# NAT64 prefix to the edge, so it carries traffic.
# shellcheck disable=SC2034,SC2153  # variables shared with lib.sh
C=${PLAT_C:-plat-linux-3}
C_IP=192.168.205.13
C6=fd00:205::13
: "${THREE_ROUTES:=0}"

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

# Prerequisites; changes nothing, so call it before setting the teardown trap.
three_ready() {
    for v in "$A" "$B" "$E"; do vm_up "$v" || { echo "$CASE: VM $v is not running" >&2; exit 2; }; done
    limactl list --format '{{.Name}}' 2>/dev/null | grep -qx "$C" || { echo "$CASE: no VM $C: create it as described in three.sh" >&2; exit 2; }
    vm_up "$C" || limactl start "$C" >/dev/null
    [ -z "$(bad_clocks)" ] || finish
    # A clone made before the last setup.sh would run another release.
    [ "$(vm "$B" "sha256sum </usr/bin/platd")" = "$(vm "$C" "sha256sum </usr/bin/platd")" ] ||
        { echo "$CASE: $C runs another platd than $B: make the clone again after setup.sh" >&2; exit 2; }
}
# The SIEM copy must not keep records of C: C's own audit log is not read by
# the two-member cases, and its blocks would look held for ever there.
forget_c() {
    vm "$E" "systemctl stop plat-siem; f=/var/log/plat-siem/siem.jsonl
        [ ! -e \$f ] || { grep -vF '\"observer.name\":\"plat-3\"' \$f >\$f.new; mv \$f.new \$f; }; systemctl start plat-siem"
}
setup_three() {
    ua=$(vm_ip "$A") ub=$(vm_ip "$B") uc=$(vm_ip "$C")
    [ -n "$uc" ] && [ "$uc" != "$ub" ] && [ "$uc" != "$ua" ] || { echo "$CASE: bad underlay address of $C: $uc" >&2; exit 2; }
    vm "$E" "systemctl stop plat-witness"
    for v in "$A" "$B" "$C"; do vm "$v" "systemctl stop platd; systemctl reset-failed platd 2>/dev/null; true"; done
    # The clone carries node B's overlay, certificate and state, and its
    # machine-id, from which systemd derives the MAC of plha0: set our own.
    vm "$C" "hostnamectl set-hostname lima-$C; systemctl disable --now plat-overlay frr 2>/dev/null; ip link del plha0 2>/dev/null
        ip link add plha0 address 02:00:c0:a8:cd:0d type vxlan id 205 dstport 4789 local $uc nolearning && ip link set plha0 mtu 1450 up
        ip addr add $C_IP/24 dev plha0 && ip -6 addr add $C6/64 dev plha0 nodad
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
    if [ "$THREE_ROUTES" != 0 ]; then
        forget_c
        edge_link_c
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
    install_peer_cert "$C"
    gen_config 0 "$A_IP" "0 1 2" >"$OUT/a3.toml"
    gen_config 1 "$B_IP" "0 1 2" >"$OUT/b3.toml"
    gen_config 2 "$C_IP" "0 1 2" >"$OUT/c3.toml"
    if [ "$THREE_ROUTES" = 0 ]; then
        # No FRR on C: no route hooks (the crash measured is the leader's).
        awk '/^\[cluster.ha.hooks\]/ { skip = 1; next } /^\[/ { skip = 0 } !skip' "$OUT/c3.toml" >"$OUT/c3-nohooks.toml"
        mv "$OUT/c3-nohooks.toml" "$OUT/c3.toml"
    fi
    install_config "$A" "$OUT/a3.toml"
    install_config "$B" "$OUT/b3.toml"
    install_config "$C" "$OUT/c3.toml"
    if [ "$STEERING" = forward ]; then
        install_steering "$A" 0 "0 1 2"
        install_steering "$B" 1 "0 1 2"
        install_steering "$C" 2 "0 1 2"
    fi
    for v in "$A" "$B" "$C"; do vm "$v" "platd check-config --config /etc/plat/platd.toml >/dev/null && systemctl start platd"; done
}
# C as the third next hop of the edge: overlay link, return routes, FRR on C
# and, until the edge's FRR restarts, C as a BGP neighbour.
edge_link_c() {
    ue=$(vm_ip "$E")
    vm "$C" "bridge fdb append 00:00:00:00:00:00 dev plha0 dst $ue
        ip -6 route replace 2001:db8:100::/40 via $E6 && ip route replace 203.0.113.0/24 via $E_IP"
    vm "$E" "bridge fdb show dev plha0 | grep -q 'dst $uc ' || bridge fdb append 00:00:00:00:00:00 dev plha0 dst $uc
        ip neigh flush dev plha0; ping -c 3 -i 0.3 -W 1 $C_IP >/dev/null && ping -c 2 -i 0.3 -W 1 $C6 >/dev/null" ||
        { echo "$CASE: $C is not reachable from the edge over the overlay" >&2; exit 2; }
    node_frr plat-3 "$C_IP" >"$OUT/frr-c.conf"
    install_frr "$C" "$OUT/frr-c.conf"
    vm "$E" "vtysh -c 'configure terminal' -c 'router bgp 64512' \
        -c 'neighbor $C_IP remote-as 64513' -c 'neighbor $C_IP bfd profile fast' \
        -c 'neighbor $C6 remote-as 64513' -c 'neighbor $C6 bfd profile fast' \
        -c 'address-family ipv4 unicast' -c 'neighbor $C_IP activate' -c 'maximum-paths 3' -c 'exit-address-family' \
        -c 'address-family ipv6 unicast' -c 'neighbor $C6 activate' -c 'maximum-paths 3' -c 'end'" >/dev/null ||
        { echo "$CASE: the edge's FRR refused $C as a neighbour" >&2; exit 2; }
}
teardown_three() {
    trap - EXIT
    for v in "$A" "$B" "$C"; do vm "$v" "systemctl stop platd" || true; done
    if [ "$THREE_ROUTES" != 0 ]; then
        vm "$C" "systemctl stop frr" || true
        # Back to the two neighbours of its configuration file.
        vm "$E" "systemctl restart frr" || true
        forget_c || true
    fi
    FAILBACK_SECS=${PLAT_FAILBACK_SECS:-60}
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
