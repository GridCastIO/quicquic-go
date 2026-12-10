#!/bin/sh
# Sync this worktree to minimax without ever deleting retained measurement output.
# Copied from #808's readiness sync.sh (itself slice 6's and #739's) with recorded changes: the paths
# (~/agents/quic-1809 and this record's .local/bbr-1809-campaign); the Mac-only development artifact
# directory (.local/bbr-1809-dev) and the exported source trees (.local/bbr-1809-campaign/src/, which
# only build.py on the Mac reads) are never sent; and the markers are RUNNING, STAGE.DONE and ORDER.DONE (driver-order.sh).
# SYNC_TARGET overrides the destination, for testing the exclusions against a local directory.
# Every host-written path is excluded, so --delete never removes it and the Mac never overwrites it:
# observations and reruns, host-fact snapshots, top-level JSON (stage summaries, follow decisions,
# failures, summary.json) and logs, credentials, and the markers. The Mac-built bin/ is sent.
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
art=.local/bbr-1809-campaign
rsync -a --delete --exclude='.git' --exclude='/.local/bbr-1809-dev/' --exclude="/$art/src/" \
	--exclude="/$art/observations*/" --exclude="/$art/hostfacts/" --exclude="/$art/dev/" \
	--exclude="/$art/*.json" --exclude="/$art/*.log" --exclude="/$art/*.pem" \
	--exclude='/RUNNING' --exclude='/STAGE.DONE' --exclude='/ORDER.DONE' \
	"$root/" "${SYNC_TARGET:-minimax:agents/quic-1809/}"
