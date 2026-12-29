#!/bin/sh
# Leader-crash takeover timing with three data members and no witness (WU-A5,
# POAM-007 (2)). Adds a third VM to the bed of setup.sh; no edge traffic.
# Usage: election-trials.sh [trials]   (default 30; 0 = only configure)
#
# Prerequisites: setup.sh done, and the third node C, a clone of B (three.sh).
#
# Per trial: wait until all 16 slices are active exactly once on three live
# members, SIGKILL the view leader's platd, and measure from the kill time
# (victim clock) to the last takeover cluster_slice_acquire record of the
# survivors (their clocks; all chrony-synced). `active` in the audit log is
# written before the slice serves, so the figure excludes the route move.
# failback_delay_secs is 10 here (60 in the f* cases): it only shortens the
# wait between trials. Results: $OUT/trials.txt.
# On exit nodes A and B get the two-member + witness configuration back.
# PLAT_STEERING=forward: the same trials with a steering prefix per member.
#
# COMPLIANCE MAPPING:
# - NIST 800-53: CP-10, SC-5(2) (recovery time after a leader crash)
set -eu
CASE=election-trials
# shellcheck source=deploy/tests/cluster/lib.sh
. "$(dirname "$0")/lib.sh"
FAILBACK_SECS=10
N=${1:-30}

# shellcheck source=deploy/tests/cluster/three.sh
. "$(dirname "$0")/three.sh"

three_ready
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
