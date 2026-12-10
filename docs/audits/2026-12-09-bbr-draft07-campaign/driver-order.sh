#!/bin/sh
# The registered after-first order for the even pairs (PR #1816 RAS C-004), on minimax, unattended,
# sequential, under taskset -c 1-3, after driver.sh's campaign ran before first in every pair.
# Per condition: host facts, `matrix.py order` (pairs 2 and 4, same seeds, the quiet-host gate before
# each pair, under observations-order), host facts; then analyze.py twice, for summary.json (registered
# order) and summary-before-first.json (the original pairs). ORDER.DONE at the worktree root marks the end:
# "complete" only when every stage and both analyses succeeded, otherwise "failed", with a nonzero exit.
set -u
cd "$(dirname "$0")"
W=$(cd ../../.. && pwd)
T="taskset -c 1-3"
rm -f "$W"/ORDER.DONE
touch "$W"/RUNNING
trap 'rm -f "$W"/RUNNING; [ -e "$W"/ORDER.DONE ] || echo "stopped $(date -u +%FT%TZ)" > "$W"/ORDER.DONE' EXIT
echo "ORDER-START $(date -u +%FT%TZ)"
failed=0
for s in c1-taildrop c2-random c3-steady c4-burst; do
	$T python3 matrix.py hostfacts "order-$s-start"
	echo "STAGE-START order-$s $(date -u +%FT%TZ)"
	$T python3 matrix.py order "$s" || { failed=1; echo "STAGE-FAILED order-$s $(date -u +%FT%TZ)"; }
	$T python3 matrix.py hostfacts "order-$s-end"
	echo "STAGE-END order-$s $(date -u +%FT%TZ)"
done
$T python3 analyze.py main || { failed=1; echo "ANALYZE-FAILED $(date -u +%FT%TZ)"; }
QUIC1809_BEFORE_FIRST=1 $T python3 analyze.py main || { failed=1; echo "ANALYZE-BEFORE-FIRST-FAILED $(date -u +%FT%TZ)"; }
if [ "$failed" -ne 0 ]; then
	echo "failed $(date -u +%FT%TZ)" > "$W"/ORDER.DONE
	echo "ORDER-FAILED $(date -u +%FT%TZ)"
	exit 1
fi
echo "complete $(date -u +%FT%TZ)" > "$W"/ORDER.DONE
echo "ORDER-DONE $(date -u +%FT%TZ)"
