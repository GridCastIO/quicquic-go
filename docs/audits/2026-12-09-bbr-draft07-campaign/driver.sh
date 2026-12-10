#!/bin/sh
# #1809's order on minimax, unattended, sequential, under taskset -c 1-3.
# Started by a systemd user timer (or systemd-run); stdout goes to .local/bbr-1809-campaign/driver.log.
# Copied from #808's readiness driver.sh with recorded changes: the paths; the four #1809 condition
# stages, each followed by `matrix.py follow` (one same-seed rerun of each contaminated or unusable
# pair) instead of follow.py and resume.py (a failed observation is recorded by matrix.py and does
# not stop its stage); a binary check before anything runs; no perf, attribution, conditional or side
# stages; and analyze.py last. The RUNNING and STAGE.DONE markers at the worktree root are #808's
# (agreed with the wiremux sessions that share the host). The driver first checks that no
# observation, host-fact snapshot, decision or summary file exists yet.
set -eu
cd ~/agents/quic-1809/docs/audits/2026-12-09-bbr-draft07-campaign
T="taskset -c 1-3"
W=../../..
A=$W/.local/bbr-1809-campaign
stage() {
	$T python3 matrix.py hostfacts "$1-start"
	echo "STAGE-START $1 $(date -u +%FT%TZ)"
	$T python3 matrix.py "$1" || echo "STAGE-FAILED $1 $(date -u +%FT%TZ)"
	$T python3 matrix.py hostfacts "$1-end"
	echo "STAGE-END $1 $(date -u +%FT%TZ)"
	$T python3 matrix.py follow "$1" || echo "FOLLOW-FAILED $1 $(date -u +%FT%TZ)"
	echo "FOLLOW-END $1 $(date -u +%FT%TZ)"
}
echo "DRIVER-START $(date -u +%FT%TZ)"
for p in "$A"/observations* "$A"/hostfacts "$A"/follow-decisions.json "$A"/failures.json "$A"/*-summary.json "$A"/summary*.json "$W"/STAGE.DONE; do
	if [ -e "$p" ]; then echo "PRESTART-NOT-EMPTY $p"; exit 1; fi
done
echo "PRESTART-EMPTY $(date -u +%FT%TZ)"
touch "$W"/RUNNING
# On any exit: remove RUNNING, and if the order stopped early, say so in STAGE.DONE (the host is free).
trap 'rm -f "$W"/RUNNING; [ -e "$W"/STAGE.DONE ] || echo "stopped $(date -u +%FT%TZ)" > "$W"/STAGE.DONE' EXIT
trap 'exit 1' HUP INT TERM
$T python3 matrix.py binaries
$T python3 matrix.py hostfacts prereq-start
$T python3 matrix.py smoke
$T python3 matrix.py hostfacts prereq-end
echo "PREREQ-DONE $(date -u +%FT%TZ)"
for s in c1-taildrop c2-random c3-steady c4-burst; do stage $s; done
$T python3 analyze.py main || echo "ANALYZE-FAILED $(date -u +%FT%TZ)"
echo "DRIVER-DONE $(date -u +%FT%TZ)"
echo "complete $(date -u +%FT%TZ)" > "$W"/STAGE.DONE
