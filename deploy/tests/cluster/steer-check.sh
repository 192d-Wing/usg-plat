#!/bin/sh
# Failback versus IPv6 steering (POAM-017 (b)). Usage: steer-check.sh before|during
# Cold start, then 8 subscribers with 270 TCP flows across a failback of A:
#   before: every subscriber first connects while both nodes are up
#   during: every subscriber first connects while A is down
# The edge hashes on the source address only, so it never follows a
# subscriber's home. After the failback, a subscriber whose slice is owned by
# the other node than the one the edge picks is predicted to lose its flows;
# the case compares that prediction with the per-subscriber result.
set -eu
MODE=${1:?usage: steer-check.sh before|during}
CASE=steer-check-$MODE
# shellcheck source=deploy/tests/cluster/lib.sh
. "$(dirname "$0")/lib.sh"
FAILBACK_SECS=20

restore_configs
limactl copy "$HERE/flows.py" "$E:/tmp/flows.py" && vm "$E" "install -m 0755 /tmp/flows.py /opt/plat-test/flows.py"
for v in "$A" "$B"; do vm "$v" "systemctl stop platd"; done
for v in "$A" "$B"; do platd_start "$v"; done
wait_until 90000 both_serving >/dev/null || { fail "baseline"; finish; }
sleep 5
if [ "$MODE" = before ]; then
    # Both nodes up: each subscriber gets its block on the node the edge picks.
    vm "$E" "ip netns exec cli python3 /opt/plat-test/flows.py client --target $SERVER6 --duration 4 --flows 40 --udp-pps 0 --cps 0 --sources 8 --out /tmp/seed.json"
fi
platd_kill9 "$A"
wait_until 15000 slices_eq "$B" 16 >/dev/null || fail "no takeover"
sleep 3
PUSH_FLOWS=50 IDLE_FLOWS=20 traffic_start 60 200 50 0
sleep 5
platd_start "$A"
wait_until 60000 both_serving >/dev/null || fail "no failback"
# Captured from the failback on: a cut-off flow backs off and falls silent.
# Which node the edge really sends each subscriber to: destination MACs of its
# packets on the overlay (`ip route get` does not match the forwarding hash).
{
    echo "mac $(overlay_mac "$A") A"
    echo "mac $(overlay_mac "$B") B"
    vm "$E" "timeout 12 tcpdump -l -e -n -i plha0 'ip6 and dst host $SERVER6' 2>/dev/null; true" |
        sed -n 's/.* > \([0-9a-f:]\{17\}\),.* 2001:db8:100:\([0-9a-f]*\)::10\..*/edge \2 \1/p' | sort -u
    for n in A B; do
        eval "v=\$$n"
        vm "$v" "cat /var/log/plat/nat64-audit.jsonl" | jq -r --arg n $n 'select(."event.action" | test("nat_port_block_(allocate|adopt|release)")) | ["block", $n, (."event.action" | sub("nat_port_block_"; "")), ."source.nat.ip", (."plat.subscriber.prefix" // "-")] | join(" ")'
    done
} >"$OUT/steer.txt"
traffic_wait 120
awk '$1 == "mac" { mac[$2] = $3 }
    $1 == "edge" { edge[$2] = edge[$2] (($3 in mac) ? mac[$3] : "?") }
    $1 == "block" { split($5, p, ":"); s = p[4]; k = $2 SUBSEP s; if ($3 == "release") held[k]--; else held[k]++ }
    END { for (s = 1; s <= 8; s++) { o = (held["A", s] > 0 ? "A" : "") (held["B", s] > 0 ? "B" : ""); print s, (edge[s] == "" ? "-" : edge[s]), (o == "" ? "-" : o), (index(o, edge[s]) ? "ok" : "lost") } }' "$OUT/steer.txt" >"$OUT/predicted.txt"
# New connections, two per subscriber, while the old mappings still exist.
vm "$E" "ip netns exec cli python3 /opt/plat-test/flows.py client --target $SERVER6 --duration 3 --flows 16 --udp-pps 0 --cps 0 --sources 8 --out /tmp/new.json; cat /tmp/new.json" >"$OUT/new.json"
bad=0
while read -r s e o p; do
    r=$(jq -r --arg s "$s" '.tcp_by_subscriber[$s] | "\(.[0])/\(.[1])"' "$OUT/flows.json")
    if [ "${r%/*}" -eq "${r#*/}" ]; then a=ok; elif [ $((${r%/*} * 10)) -lt "${r#*/}" ]; then a=lost; else a=partial; fi
    [ "$a" = "$p" ] || bad=$((bad + 1))
    info "subscriber $s: edge sends to $e, mapping on $o, predicted $p, flows alive $r ($a), new connections $(jq -r --arg s "$s" '.tcp_by_subscriber[$s][1] // 0' "$OUT/new.json")/2"
done <"$OUT/predicted.txt"
if [ "$bad" -eq 0 ]; then pass "prediction holds for all 8 subscribers"; else fail "prediction wrong for $bad subscriber(s)"; fi
finish
