#!/bin/sh
# Failback versus IPv6 steering (POAM-017 (b)). Usage: steer-check.sh before|during
# Cold start, then 8 subscribers with 270 TCP flows across a failback of A:
#   before: every subscriber first connects while both nodes are up
#   during: every subscriber first connects while A is down
# The edge hashes on the source address only, so it never follows a
# subscriber's home. After the failback, a subscriber whose slice is owned by
# the other node than the one the edge picks is predicted to lose its flows;
# the case compares that prediction with the per-subscriber result.
# PLAT_STEERING=count (default drop): new connections of every subscriber must
# then work; established flows on the wrong node still die.
# PLAT_STEERING=forward: there is nothing to predict. No subscriber may lose a
# flow or be refused a new connection, each keeps one IPv4 address, and packets
# must have been forwarded and received (in "before" only if the edge sent a
# subscriber to a node that is not its owner, which is not expected there).
# "during" then also uploads with full-size TCP segments and 1500-byte UDP for
# every subscriber (RFC-001): they must complete, and the Packet Too Big for a
# packet too large to be steered must quote the original destination.
# PLAT_XDP=1 after xdp-setup.sh: the same with the XDP fast path.
# WATCH_SECS=n: afterwards probe once a minute, for at most n seconds, until
# every subscriber can connect again (the default timers need about 2 h).
set -eu
MODE=${1:?usage: steer-check.sh before|during}
CASE=steer-check-$MODE
# shellcheck source=deploy/tests/cluster/lib.sh
. "$(dirname "$0")/lib.sh"
FAILBACK_SECS=20

restore_configs
install_flows
for v in "$A" "$B"; do vm "$v" "systemctl stop platd"; done
for v in "$A" "$B"; do platd_start "$v"; done
wait_until 90000 both_serving >/dev/null || { fail "baseline"; finish; }
sleep 5
# Records from here on belong to this run (the cold start released the rest).
start=$(iso_now "$E")
if [ "$MODE" = before ]; then
    # Both nodes up: each subscriber gets its block on the node the edge picks.
    vm "$E" "ip netns exec cli python3 /opt/plat-test/flows.py client --target $SERVER6 --duration 4 --flows 40 --udp-pps 0 --cps 0 --sources 8 --out /tmp/seed.json"
fi
platd_kill9 "$A"
wait_until 15000 slices_eq "$B" 16 >/dev/null || fail "no takeover"
sleep 3
capture_start
PUSH_FLOWS=50 IDLE_FLOWS=20 traffic_start 60 200 50 0
sleep 5
platd_start "$A"
wait_until 60000 both_serving >/dev/null || fail "no failback"
# Captured from the failback on: a cut-off flow backs off and falls silent.
{
    edge_map 12
    block_records "$start"
} >"$OUT/steer.txt"
traffic_wait 120
predict "$OUT/steer.txt" 8 >"$OUT/predicted.txt"
# New connections, two per subscriber, while the old mappings still exist.
probe 8 >"$OUT/new.json" || true
if [ "$MODE$STEERING" = duringforward ]; then uploads 8; fi
capture_stop
sub_report "$OUT/new.json"
cut=$(refused "$OUT/new.json" 8)
case $STEERING in
    forward)
        check_forward 8 "$OUT/new.json"
        if [ "$MODE" = during ]; then check_uploads 8; check_steered - "$away" 1; else check_steered - "$away" 0; fi
        ;;
    *)
        if [ "$bad" -eq 0 ]; then pass "prediction holds for all 8 subscribers"; else fail "prediction wrong for $bad subscriber(s)"; fi
        if [ "$STEERING" = drop ]; then
            info "drop: new connections refused for subscriber(s) ${cut:-none}"
        elif [ -z "$cut" ]; then
            pass "count: new connections work for all 8 subscribers"
        else
            fail "count: new connections refused for subscriber(s) $cut"
        fi
        ;;
esac
attrib
check_captured
addresses "$start"
[ "$STEERING" != forward ] || check_one_address 8
if [ -n "$cut" ] && [ "${WATCH_SECS:-0}" -gt 0 ]; then
    t0=$(now_ms)
    while :; do
        el=$((($(now_ms) - t0) / 1000))
        probe 8 >"$OUT/watch.json" 2>/dev/null || true
        now_cut=$(refused "$OUT/watch.json" 8)
        echo "$el refused: ${now_cut:-none}" >>"$OUT/watch.txt"
        [ -n "$now_cut" ] || { info "every subscriber can connect again after $el s"; break; }
        [ "$el" -lt "$WATCH_SECS" ] || { info "still refused after $el s: $now_cut"; break; }
        sleep 60
    done
fi
finish
