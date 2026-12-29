#!/bin/bash
# steer-case.sh [config-only]: steering rules of plat-tun-setup.sh and platd's
# steer_guard start gate on a real kernel with real nft (POAM-017 (b)). Run as
# root in a disposable Linux VM; creates and deletes the namespaces ng-plat,
# ng-ext (access and upstream side, not a cluster interface) and ng-cl
# (cluster network). Exit 1 if any check fails.
# config-only: write the configuration to the work directory and stop.
# Env: NFTGUARD_WORK (default: a new temporary directory), PLAT_SRC
# (repository with target/release/platd), PLAT_RUN_USER (log owner), as in
# run-case.sh.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=${PLAT_SRC:-$(cd "$HERE/../../.." && pwd)}
U=${PLAT_RUN_USER:-${SUDO_USER:-root}}
W=${NFTGUARD_WORK:-$(mktemp -d)}
export NFTGUARD_WORK=$W PLAT_SRC=$SRC
ST=$W/steer
rm -rf "$ST"
mkdir -p "$ST/nftd" "$ST/log" "$ST/ha" || exit 1
chmod 0700 "$ST/ha" || exit 1   # platd refuses a wider cluster state_dir
fails=0
ok() { echo "ok - $1"; }
bad() { echo "FAIL - $1"; fails=$((fails + 1)); }

# --- configuration: node 0 of three HA members, steering mode "drop" ----------
# (accepting does not depend on the mode; cfg-forward.toml is the last step).
(
    cd "$ST" || exit 1
    openssl ecparam -name prime256v1 -genkey -noout -out ca.key
    openssl req -x509 -new -key ca.key -sha256 -days 2 -subj "/CN=nftguard test CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt
    openssl ecparam -name prime256v1 -genkey -noout -out peer.key
    openssl req -new -key peer.key -subj "/CN=plat-01.cluster.example" -out peer.csr
    printf 'subjectAltName=DNS:plat-01.cluster.example\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' >peer.ext
    openssl x509 -req -in peer.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -sha256 -extfile peer.ext -out peer.crt
    chmod 0600 ca.key peer.key
) >"$ST/openssl.txt" 2>&1
[[ -s "$ST/peer.crt" ]] || { echo "test certificates failed: $(cat "$ST/openssl.txt")" >&2; exit 1; }
{
    awk -v log_path="$ST/log/nat64-audit.jsonl" '
        /^node_count = / { print "node_count = 3"; print "partition = \"slices\""; next }
        /^path = "\/var\/log\/plat/ { print "path = \"" log_path "\""; next }
        /^min_free_bytes = / { print "min_free_bytes = 1048576"; next }
        /^listen = "127.0.0.1:9464"/ { print "listen = \"127.0.0.1:19464\""; next }
        /^address = "198.51.100.10:514"/ { print "address = \"127.0.0.1:15514\""; next }
        /^# cluster_interfaces = / { print "cluster_interfaces = [\"cl0\"]"; next }
        /^max_sessions = / { print "max_sessions = 65536"; next }
        /^\[/ { sec = $0 }
        sec == "[tls.revocation]" && /^mode = / { print "mode = \"off\""; next }
        { print }' "$SRC/config/platd.example.toml"
    for n in 1 2 3; do
        printf '\n[[cluster.members]]\nid = %s\nname = "plat-0%s"\npeer_addr = "127.0.0.%s:17946"\nidentity = "dns:plat-0%s.cluster.example"\nsteer_prefix = "2001:db8:5e:%s::/96"\n' \
            "$((n - 1))" "$n" "$n" "$n" "$n"
    done
    printf '\n[cluster.ha]\nenabled = true\nlisten = "127.0.0.1:17946"\nstate_dir = "%s/ha"\n' "$ST"
    printf '[cluster.ha.tls]\ncert_file = "%s/peer.crt"\nkey_file = "%s/peer.key"\nca_file = "%s/ca.crt"\n' "$ST" "$ST" "$ST"
    printf '\n[cluster.steering]\nmode = "drop"\n'
} >"$ST/cfg-drop.toml"
sed '/^\[cluster.steering\]/,$s/"drop"/"forward"/' "$ST/cfg-drop.toml" >"$ST/cfg-forward.toml"
if [[ "${1:-}" = config-only ]]; then
    echo "$ST"
    exit 0
fi

# --- topology -------------------------------------------------------------------
X=(ip netns exec ng-plat)
cleanup() {
    for n in ng-plat ng-ext ng-cl; do ip netns del "$n" 2>/dev/null; done
}
trap cleanup EXIT
cleanup
for n in ng-plat ng-ext ng-cl; do ip netns add "$n" || exit 1; done
"${X[@]}" ip link set lo up
# link <device in ng-plat> <peer namespace> <subnet>
link() {
    local dev=$1 peer_ns=$2 subnet=$3
    ip link add "$dev" netns ng-plat type veth peer name "${dev}p" netns "$peer_ns"
    "${X[@]}" ip addr add "$subnet::1/64" dev "$dev" nodad
    "${X[@]}" ip link set "$dev" up
    ip netns exec "$peer_ns" ip addr add "$subnet::2/64" dev "${dev}p" nodad
    ip netns exec "$peer_ns" ip link set lo up
    ip netns exec "$peer_ns" ip link set "${dev}p" up
    ip netns exec "$peer_ns" ip -6 route add default via "$subnet::1"
}
link ext0 ng-ext fd00:5e:1
link cl0 ng-cl fd00:5e:2

setup() {
    "${X[@]}" env PLAT_TEST_MODE=1 PLATD="$SRC/target/release/platd" PLAT_USER="$U" PLAT_GROUP="$U" \
        PLAT_LOG_GROUP="$U" PLAT_LOG_DIR="$ST/log" PLAT_TMPFILES_CONF="$ST/none" PLAT_NFT_RULES="$ST/nftd/plat.nft" \
        PLAT_NFT_CONF="$ST/none.conf" sh "$SRC/deploy/systemd/plat-tun-setup.sh" "$ST/cfg-drop.toml" >"$ST/setup.txt" 2>&1
}
warns() {
    local what=$1 text=$2
    if grep -q "$text" "$ST/setup.txt"; then ok "$what"; else bad "$what: $(cat "$ST/setup.txt")"; fi
}

# --- route warnings with the real `ip route get` -----------------------------------
setup || { bad "setup failed: $(cat "$ST/setup.txt")"; exit 1; }
warns "missing peer route" 'no route to the peer steering prefix 2001:db8:5e:2::/96'
"${X[@]}" ip -6 route add 2001:db8:5e:2::/96 via fd00:5e:1::2 dev ext0
"${X[@]}" ip -6 route add 2001:db8:5e:3::/96 via fd00:5e:2::2 dev cl0 mtu 1400
setup || bad "setup failed: $(cat "$ST/setup.txt")"
warns "peer route by a non-cluster interface" '2001:db8:5e:2::/96 leaves by ext0, not a cluster interface'
warns "peer route MTU" 'MTU 1400 towards the peer steering prefix 2001:db8:5e:3::/96 (cl0)'

# --- packets ------------------------------------------------------------------------
# probe <expect tun|cl|none> <tag> <from ext|cl|tun> <src> <dst> [icmpv6 type]
# tun: must reach the TUN; cl: must leave by cl0; none: must reach nothing.
want=()
probe() {
    local expect=$1 tag=$2 from=$3 src=$4 dst=$5 icmp_type=${6:-}
    want+=("$expect $tag")
    case "$from" in
        tun) "${X[@]}" python3 -I "$HERE/pkt6.py" tunsend plat0 "$src" "$dst" "$tag" ${icmp_type:+"$icmp_type"} ;;
        *) ip netns exec "ng-$from" python3 -I "$HERE/pkt6.py" send "$src" "$dst" "$tag" ${icmp_type:+"$icmp_type"} ;;
    esac || bad "cannot send $tag"
}
client=2001:db8:100::1
router=2001:db8:ffff::1
own=2001:db8:5e:1::c633:6401
peer3=2001:db8:5e:3::c633:6401
listen() {
    local secs=$1
    "${X[@]}" python3 -I "$HERE/pkt6.py" tunread plat0 "$secs" >"$ST/tun.txt" 2>&1 &
    ip netns exec ng-cl python3 -I "$HERE/pkt6.py" sniff cl0p "$secs" >"$ST/cl.txt" 2>&1 &
    ip netns exec ng-ext python3 -I "$HERE/pkt6.py" sniff ext0p "$secs" >"$ST/ext.txt" 2>&1 &
    sleep 2
}
# results: the probes since the last listen.
results() {
    wait
    for w in "${want[@]}"; do
        at=${w%% *}
        tag=${w#* }
        # A sniffer also sees what its own namespace sends, so where a probe
        # was sent from is not counted.
        got=
        grep -qx "$tag" "$ST/tun.txt" && got=tun
        case "$tag" in *-from-cl) ;; *) grep -qx "$tag" "$ST/cl.txt" && got="$got cl" ;; esac
        case "$tag" in *-from-ext) ;; *) grep -qx "$tag" "$ST/ext.txt" && got="$got ext" ;; esac
        got=${got# }
        if [[ "${got:-none}" = "$at" ]]; then ok "$tag: $at"; else bad "$tag: got ${got:-none}, want $at"; fi
    done
    want=()
}
"${X[@]}" ip -6 route change 2001:db8:5e:3::/96 via fd00:5e:2::2 dev cl0
"${X[@]}" ip -6 route flush cache
listen 20
probe tun client-from-cl cl $client $own
probe none client-from-ext ext $client $own
probe none router-udp-from-cl cl $router $own
probe tun ptb-from-cl cl $router $own 2
probe none ptb-from-ext ext $router $own 2
probe none echo-from-cl cl $router $own 128
probe tun nat64-from-ext ext $client 64:ff9b:1::c633:6401
probe cl client-to-peer-from-tun tun $client $peer3
probe cl ptb-to-peer-from-tun tun $router $peer3 2
probe none router-udp-to-peer-from-tun tun $router $peer3
probe none client-to-peer-by-ext-from-tun tun $client 2001:db8:5e:2::c633:6401
probe none transit-to-peer-from-ext ext $client $peer3
results
echo "### rules after the probes"
"${X[@]}" nft list table inet plat | tee "$ST/live.nft" | grep -E 'steer|counter'

# --- start gate: rc 124 = still running at the timeout, gate passed ------------------
# gate <label> <pass|refuse> <mode> <snapshot>
gate() {
    local label=$1 verdict=$2 cfg_mode=$3 snapshot=$4
    out=$(bash "$HERE/startcheck.sh" "$ST/cfg-$cfg_mode.toml" "$snapshot" "steer-$label")
    if [[ "$verdict" = pass ]]; then rc=124; else rc=1; fi
    if echo "$out" | grep -q "rc=$rc " && { [[ "$verdict" = pass ]] || echo "$out" | grep -q 'cluster.members.steer_prefix'; }; then
        ok "start gate $label ($cfg_mode): $verdict"
    else
        bad "start gate $label ($cfg_mode), want $verdict: $out"
    fi
}
SNAP=$ST/nftd/plat.nft.expected
sed '/"plat-steer-in"/d' "$SNAP" >"$ST/missing.nft"
sed '/plat-steer-in/s/iifname "cl0" //' "$SNAP" >"$ST/any-iface.nft"
sed '/plat-steer-in/s/iifname "cl0"/iifname { "cl0", "ext0" }/' "$SNAP" >"$ST/ext-iface.nft"
sed '/plat-steer-out/s/oifname "cl0" //' "$SNAP" >"$ST/any-out.nft"
for mode in drop forward; do
    gate snapshot pass $mode "$SNAP"
    gate live-counters pass $mode "$ST/live.nft"
    for f in missing any-iface ext-iface any-out; do
        if cmp -s "$ST/$f.nft" "$SNAP"; then bad "$f: edit did not apply (nft rendering changed?)"; fi
        gate "$f" refuse $mode "$ST/$f.nft"
    done
done

[[ "$fails" -eq 0 ]] || { echo "$fails check(s) failed; work directory $W" >&2; exit 1; }
echo "all steering checks passed (work directory $W)"
