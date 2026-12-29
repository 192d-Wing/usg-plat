#!/bin/sh
# F15: crash of one of three data members under traffic (POAM-017 (b)).
# The dead member's slices are split per slice between the two survivors, while
# the edge re-hashes per source address, which can also move subscribers of the
# survivors. A subscriber can so end up at a node that does not own its block.
#
# 16 subscribers with 270 TCP flows, all first seen with three members up. The
# member that serves most of them is killed (F15_VICTIM=A|B|C overrides).
#   drop (default): reproduces the loss. Pass: every subscriber's result follows
#     from the edge's choice and the block's owner; the number cut off is shown.
#   count: as drop, and new connections work for everyone.
#   forward: no subscriber loses a flow or is refused a new connection, each
#     keeps one IPv4 address, packets were forwarded and received.
# Always: zero attribution overlap, checked with captured packets.
#
# Prerequisites: setup.sh, and the clone plat-linux-3 (three.sh). On exit A and
# B get the two-member + witness configuration back.
#
# COMPLIANCE MAPPING:
# - NIST 800-53: CP-10, SC-5(2) (service after the loss of one of three nodes)
set -eu
CASE=f15-three-member-crash
# shellcheck source=deploy/tests/cluster/lib.sh
. "$(dirname "$0")/lib.sh"
# shellcheck disable=SC2034  # read by three.sh
THREE_ROUTES=1
# shellcheck source=deploy/tests/cluster/three.sh
. "$(dirname "$0")/three.sh"
FAILBACK_SECS=10
SUBS=16

three_ready
# shellcheck disable=SC2329  # used in the trap
cleanup() {
    del_subs "$SUBS" || true
    teardown_three
}
trap cleanup EXIT
setup_three
add_subs "$SUBS"
install_flows
# shellcheck disable=SC2329  # used through wait_until
edge_paths() {
    want_paths=$1
    [ "$(vm "$E" "ip -6 route show 64:ff9b:1::/96 | grep -c via")" -eq "$want_paths" ]
}
wait_until 120000 healthy3 >/dev/null || { fail "baseline: slices not active once on three members (A $(active_slices "$A"), B $(active_slices "$B"), C $(active_slices "$C"))"; finish; }
wait_until 20000 edge_paths 3 >/dev/null || { fail "baseline: the edge does not have three paths to the NAT64 prefix"; finish; }
sleep 2
# The edge's kernel spreads the flows of one source over all next hops while it
# has not resolved their link-layer addresses, so the first burst could put a
# subscriber on several nodes at once. Resolve them first. (So this case does
# not cover an edge that splits a subscriber at first contact.)
answered=$(vm "$E" "ip -6 route show 64:ff9b:1::/96 | sed -n 's/.*via \\(fe80[0-9a-f:]*\\) .*/\\1/p' | while read -r nh; do
        ping -6 -c 2 -i 0.2 -W 1 -I plha0 \$nh >/dev/null && echo \$nh; done | wc -l")
[ "$answered" -eq 3 ] || { fail "baseline: $answered of 3 next hops of the edge answered"; finish; }
info "baseline: A $(active_slices "$A"), B $(active_slices "$B"), C $(active_slices "$C") active slices"

# Records from here on belong to this run (all members started cold).
start=$(iso_now "$E")
capture_start
PUSH_FLOWS=50 IDLE_FLOWS=20 SOURCES=$SUBS traffic_start 60 200 50 0
sleep 2
edge_map 3 >"$OUT/steer-before.txt"
# Most subscribers first.
awk '$1 == "mac" { mac[$2] = $3; c[$3] = 0 } $1 == "edge" { c[mac[$3]]++ } END { for (n in c) if (n != "") print c[n], n }' "$OUT/steer-before.txt" |
    sort -k1,1nr -k2,2 >"$OUT/served.txt"
victim=${F15_VICTIM:-$(awk 'NR == 1 { print $2 }' "$OUT/served.txt")}
case $victim in
    A) dead=$A s1=$B s2=$C ;;
    B) dead=$B s1=$A s2=$C ;;
    C) dead=$C s1=$A s2=$B ;;
    *) fail "no victim: bad F15_VICTIM or no traffic seen"; finish ;;
esac
info "subscribers per node before the crash: $(awk '{ printf "%s %s  ", $2, $1 }' "$OUT/served.txt"); killing $victim"
platd_kill9 "$dead"
# shellcheck disable=SC2329  # used through wait_until
survivors_serve() { [ $(($(active_slices "$s1") + $(active_slices "$s2"))) -eq 16 ]; }
if ms=$(wait_until 15000 survivors_serve); then pass "the survivors serve all 16 slices after $ms ms (host poll)"; else fail "slices not taken over after $ms ms"; fi
wait_until 10000 edge_paths 2 >/dev/null || fail "the edge does not have two paths after the crash"
sleep 3
{
    edge_map 12
    block_records "$start"
} >"$OUT/steer.txt"
info "subscribers the edge moved: $(awk '$1 == "mac" { mac[$2] = $3 } $1 == "edge" { if (NR == FNR) was[$2] = mac[$3]; else if (was[$2] != mac[$3]) printf "%s:%s->%s ", $2, was[$2], mac[$3] }' "$OUT/steer-before.txt" "$OUT/steer.txt")"
traffic_wait 120
predict "$OUT/steer.txt" "$SUBS" >"$OUT/predicted.txt"
probe "$SUBS" >"$OUT/new.json" || true
capture_stop
sub_report "$OUT/new.json"
if [ "$STEERING" = forward ]; then
    check_forward "$SUBS" "$OUT/new.json"
    check_steered - "$away" 1
else
    if [ "$bad" -eq 0 ]; then pass "edge choice and owner explain the result of all $SUBS subscribers"; else fail "result of $bad subscriber(s) not explained by edge choice and owner"; fi
    cut=$(refused "$OUT/new.json" "$SUBS")
    info "$STEERING: subscribers that lost their flows:${hurt:- none}; refused new connections: ${cut:-none}"
    [ -n "$hurt" ] || info "loss not reproduced: every subscriber was sent to its owner"
    if [ "$STEERING" = count ]; then
        if [ -z "$cut" ]; then pass "count: new connections work for all $SUBS subscribers"; else fail "count: new connections refused for subscriber(s) $cut"; fi
    fi
fi
attrib
check_captured
addresses "$start"
[ "$STEERING" != forward ] || check_one_address "$SUBS"
finish
