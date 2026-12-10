# BBRv3 draft-07 campaign: Startup loss-event count and ProbeRTT (#1809)

**Date:** December 9, 2026, America/New_York. **Scope:** the measurement harness for [Move BBRv3 to draft-07: Startup loss-event count and ProbeRTT (#1809)](https://github.com/GridCastIO/quicquic-go/issues/1809), comparing BBRv3 before and after [PR #1813](https://github.com/GridCastIO/quicquic-go/pull/1813) on Linux loopback through the frozen Q1 packet-model relay. Measurement only: no product code change, no gate, no default change. The results are reported to the owner; there is no pass/fail rule.

**Status: the campaign ran on `minimax` on December 10, 2026, and the owner decided to merge PR #1813 as draft-07 specifies; see [Campaign](#campaign-minimax-december-10-2026) and [Owner decision](#owner-decision).** The sections from Arms to Development smoke are the registration, unchanged apart from this line.

## Arms

Both arms run BBRv3 (`Config.SetCongestionControlV1("bbrv3")`) in the same fixture, each built from a pinned SHA by `git archive`:

| Arm | Revision | Startup loss exit | ProbeRTT schedule | qlog policy identity |
| --- | --- | --- | --- | --- |
| `before` | `a32d6e03b75f5d9f83cfe9fd68a0a7825a5c5af2` (`main`) | six discontiguous packet-number ranges, loss above 2%, a completed recovery round | 5 s `probeRTTMinimum` scheduling filter beside the 10 s model filter; cap ratchets down | `bbrv3-draft06-classic-ecn-v1` |
| `after` | PR #1813's head, default `ac2deb613b62db5950684e0f98634a773ef5e029` (`QUIC1809_AFTER` overrides it) | six lost QUIC packets, loss above 2%, a completed recovery round | one 10 s `minimumRTT` filter; cap `min(saved, current)`, no ratchet; the cap is re-saved on each expiry ACK during a probe | `bbrv3-draft07-classic-ecn-v1` |

`build.py` asserts each arm's identity in its exported `bbr_diagnostics.go`. Both arms carry the same measurement-only trace overlay, so its cost is the same in each; there are no untraced builds.

## Conditions

Linux loopback through the frozen Q1 model (`docs/audits/2026-09-25-bbrv3-q1-campaign/model`), stream workload, warmup 0 so the measured window starts at the bulk start and includes Startup:

| Stage | Condition | Path | Measured run | Seeds |
| --- | --- | --- | --- | --- |
| `c1-taildrop` | Tail-drop burst loss | S5 with `-capacity-bdp 0.25`: 100/100 Mbit/s, 100 ms RTT, FIFO 215 packets (313,900 bytes) both directions, no random loss | 30 s | 18101–18105 |
| `c2-random` | README random loss (S6) | 100/100 Mbit/s, 100 ms, 1-BDP FIFO, 0.1% forward loss | 60 s | 18201–18205 |
| `c3-steady` | Steady bulk (S5) | same path, no loss, continuous BBR-paced STREAM | 120 s | 18301–18305 |
| `c4-burst` | One-off burst | S7 (4-BDP FIFO) with `-drop-after 200 -drop-count 8`: forward packets 201–208 counted from the bulk start are dropped | 30 s | 18401–18405 |

Each condition is one stage of five pairs. A pair is one block: the quiet-host gate, then both arms with the same seed, `before` first in odd pairs and `after` first in even pairs.

## Metrics (`analyze.py`)

Per run, written to `summary.json` with per-pair values, per-arm medians and the median after − before difference:

- Startup exit time from the bulk start and its cause (loss, plateau, ECN, or no exit), every later Startup exit, and every Startup loss-round close with its exit-test inputs (count, lost packets, loss bytes, loss flight, recovery eligibility).
- Peak RTT inflation during Startup: the largest forward FIFO wait of a packet admitted before the first Startup exit, and up to Drain's end. The relay records the wait of every admitted forward packet (peak, and the maximum per 10 ms). The reverse path carries only ACKs, so the forward wait is the RTT inflation.
- ProbeRTT entries per minute, the intervals between entries, and each pause (entry to exit).
- Goodput over the whole run and after the first 10 s.
- Time to 90% of the link rate: the end of the first 100 ms window whose forward delivered IP bytes reach 90 Mbit/s (computed for every condition; the plan asks for it on `c4-burst`).

## Aids

Reused from the frozen, proven records, with every change recorded here and in each file's header:

- **Copied unchanged:** `relay/linux-ecn.patch`, `model-overlay/next.go` and `launch/main.go` from [#808's readiness record](../2026-10-19-bbr-808-readiness/README.md); the fixture and model from the Q1 campaign, exported from each arm's own tree as before, with the heap-diagnostics fixture patch (`798f4998`).
- **[build.py](build.py)** (from the readiness and L6 `build.py`):
  - two arms instead of `reno` and `cand`, and the relay; no `relay-v3`, `calibrate` or EXPECTED/REGISTERED hashes;
  - **module path port:** the frozen campaign module still requires and replaces `github.com/quic-go/quic-go`, but the root module is now `github.com/GridCastIO/quicquic-go`, so `export()` rewrites the campaign `go.mod` require and replace lines and the fixture's imports, and asserts that no old path remains. The relay is built from the same frozen tree as before (`e4f322cb`), whose root module is still `quic-go`, so it needs no port;
  - the trace hooks reach the compiler only through `go build -overlay` (the exported tree is never edited), each hook text asserted to occur once;
  - `QUIC1809_ART` and `QUIC1809_GOARCH` select a development artifact directory and `linux/arm64` for the Docker smoke; the campaign uses `.local/bbr-1809-campaign` and `linux/amd64`.
- **[relay/main.go](relay/main.go)** (the readiness relay) adds `-capacity-bdp` (both directions' FIFO as a fraction of the BDP, in whole 1460-byte packets, at least two), `-drop-after`/`-drop-count` (deterministic consecutive forward drops, counted from model time zero, before the model sees the packet), the forward FIFO wait of every admitted packet (`PeakForwardWaitNS` and the per-10 ms `ForwardWait` series with delivered IP bytes) and the forward datagram counts before and after model time zero. The propagation limit keeps the scenario's value; it only bounds storage. [model-overlay/wait.go](model-overlay/wait.go) is a new read-only accessor, `QueueWait`, beside `next.go`.
- **[trace/](trace/)** is #792's BBR trace (as #808's L6 record carried it), narrowed: one row per phase change with its cause, one per Startup loss-round close that had loss, and one per ProbeRTT entry and exit, in a fixed 16,384-row array written once at fixture exit. The hooks take no address of the feedback event and allocate nothing (`-gcflags=-m` shows only the exit dump allocating). The common recorder is [bbr_trace.go](trace/bbr_trace.go); the arm-specific accessors are [bbr_trace_before.go](trace/bbr_trace_before.go) (`lossRanges` via `discontiguousLosses`, `probeRTTMinimum`/`probeRTTStamp`) and [bbr_trace_after.go](trace/bbr_trace_after.go) (`lossEvents`, `minimumRTT`/`minimumStamp`); `build.py` installs the chosen one as `bbr_trace_variant.go` (an `_arm.go` suffix would be a GOARCH constraint). The two exit hooks are #792's with the module path ported. Hook sites (`build.py` `TRACE_SITES`): `Feedback` entry with a deferred end (after Feedback's own deferred recovery and CE steps), the loss-round close, the loss exit, the plateau exit, the CE exit, the spurious-loss undo to Startup, the end of the ProbeRTT entry block, the passed ProbeRTT exit gate, and the fixture's record write.
- **[run.py](run.py)** (the readiness `run.py`, byte-identical there to #712's): this record's artifact directory, the four conditions with warmup 0, the relay's scenario and options per condition, `BBR_TRACE_OUTPUT` for every sender, the before fixture for credentials, and `socket_facts` tolerating a host without `ss`. Run identifiers of the form `<stage>@<ms>` shorten a run for the development smoke only.
- **[matrix.py](matrix.py)** (the readiness `matrix.py`): `host_facts`, `wait_quiet` (#738's gate) and `rotated` verbatim; #712's contamination rule copied verbatim from `localize.py`; the four stages of five pairs; a failed observation is recorded in `failures.json` and does not stop its stage; `follow <stage>` reruns, once with the same seed under `observations-rerun`, every pair with a contaminated or unusable observation (replacing `follow.py` and `resume.py`); `binaries` checks every binary against its receipt; `smoke` runs a short development pair of each condition without the gate.
- **[driver.sh](driver.sh)** (the readiness `driver.sh`): clean-start check, `RUNNING` and `STAGE.DONE` markers at the worktree root (#808's names, agreed with the wiremux sessions), binary check, smoke, the four stages each followed by `follow`, then `analyze.py`. No perf, attribution, conditional or side stages.
- **[sync.sh](sync.sh)** (the readiness `sync.sh`): targets `minimax:agents/quic-1809/`; excludes every host-written path (observations and reruns, `hostfacts/`, top-level JSON and logs, credentials, markers) from `--delete`, and never sends the Mac-only development directory or the exported source trees. A sync to a local target holding each host-written path kept all of them.
- **[analyze.py](analyze.py)** is new.
- **Builds:** a `linux/amd64` build on the Mac (go1.27.0) gave `before-fixture` `e905c1eb4c98…`, `after-fixture` `8490f542b741…` (at `ac2deb613`), `relay-linux` `47602cfe4e6c…` and `launch` `a6146d62e163…`; `launch` is byte-identical to the readiness record's pinned binary.
- **Not copied:** the readiness `harness.py` and `receiver.py` hold #736's and #735's CPU-attribution rules, which this campaign does not use; `art.py`, `stages.py`, `follow.py` and `resume.py` are replaced as above.

## Order

On the Mac: `build.py` (cross-compiles `linux/amd64` into `.local/bbr-1809-campaign`), then `sync.sh`. On `minimax`, unattended under `taskset -c 1-3` with the harness on CPUs 1–3, the relay on 4 and 5, the sender on 8–11 and the receiver on 12–15: [driver.sh](driver.sh). Contamination triggers one same-seed rerun of the pair and never decides an outcome.

## Development smoke (excluded from every statistic)

On the Mac, in Docker Linux (`golang:1.27.1`, `linux/arm64`, 16 vCPUs, the Mac otherwise busy, no quiet-host gate): one 25 s pair of each condition, `before` then `after`, seeds 18101, 18201, 18301 and 18401. It checks the harness, not the arms.

| Condition | Arm | Startup exit | Startup peak wait | ProbeRTT entries (s) | Goodput | Time to 90% |
| --- | --- | --- | --- | --- | --- | --- |
| c1 | before | loss at 1,123 ms (121 ranges, 691 packets) | 25.1 ms | 5.7, 14.6, 20.6 | 83.3 Mbit/s | 886 ms |
| c1 | after | loss at 1,129 ms (707 packets) | 25.3 ms | 22.4 | 84.5 Mbit/s | 894 ms |
| c2 | before | loss at 1,384 ms (18 ranges, 62 packets) | 99.9 ms | 8.4, 17.6 | 69.7 Mbit/s | 885 ms |
| c2 | after | loss at 1,383 ms (74 packets) | 100.0 ms | none | 70.2 Mbit/s | 896 ms |
| c3 | before | loss at 1,393 ms (15 ranges, 50 packets) | 100.0 ms | 10.7, 23.3 | 83.9 Mbit/s | 906 ms |
| c3 | after | loss at 1,386 ms (56 packets) | 100.0 ms | 15.7 | 84.5 Mbit/s | 897 ms |
| c4 | before | plateau at 3,341 ms; the 8 drops were 1 range at 676 ms | 107.1 ms | 5.7, 13.5, 22.4 | 84.1 Mbit/s | 905 ms |
| c4 | after | loss at 675 ms (8 packets) | 0.3 ms | 12.2 | 68.4 Mbit/s | 10,636 ms |

Every pause lasted 237–283 ms. No trace overflowed. The relay dropped forward packets 201–208 at 465–479 ms of model time in both `c4` runs, after 6 forward datagrams before model time zero.

## Campaign (`minimax`, December 10, 2026)

`driver.sh` ran unattended from 05:05:32 to 06:58:25 UTC on an idle host. The `after` arm was built with `QUIC1809_AFTER=4dd74d92c36a69fe4c5da8826cdcb01f4acd1468`, PR #1813's head at launch, not the registration's default. Its fixture is `be493334786c…`; it differs from the registered `8490f542b741…` only in line numbers. PR #1813's later commits, through `909e87a29`, and the merge of `main` at `5bcec59dc` change only tests, comments and documents, with no non-test Go line, so the measured code is the merged code (`dfe1e4be1`). `before` is `e905c1eb4c98…`, as registered; the relay and `launch` match the registered hashes ([binaries.json](results/binaries.json)).

### Executed order and the order rerun

The registration says even pairs run `after` first. They did not: the copied `rotated()` also reversed even blocks, which over two arms cancels the rotation, so `driver.sh` ran `before` first in all 20 pairs (PR #1816 review, C-004; visible in `driver.log` and each run's `started_unix_ns`). The reversal is now removed. [driver-order.sh](driver-order.sh) then reran pairs 2 and 4 of every condition in the registered `after`-first order, with the same seeds and the quiet-host gate before each pair, under `observations-order` (07:15–08:38 UTC). Two of those eight blocks were contaminated (`c1` pair 2 and `c3` pair 2, foreign load on the `before` run) and were rerun once under `observations-order-rerun` (08:39–08:46 UTC). The `c1` rerun was clean; the `c3` rerun was contaminated again, so under the one-rerun rule `c3` pair 2 keeps its clean before-first original.

The accepted pairs are: odd pairs before first (main run, or for `c2` pair 1 its contamination rerun); even pairs after first, except `c3` pair 2. So seven of the eight even pairs run in the registered order. [summary.json](results/summary.json) holds the accepted pairs and records each pair's source and executed order; [summary-before-first.json](results/summary-before-first.json) is the same analysis over the original before-first pairs only, for comparison. No accepted observation is contaminated or unusable, and no trace overflowed.

### Results

Medians of five seed-paired runs; the difference is the median of the per-pair after − before differences, with its range:

| Condition | Startup exit, before → after | Goodput (after − before) | Goodput after 10 s | ProbeRTT entries per minute | Time to 90% of link rate |
| --- | --- | --- | --- | --- | --- |
| `c1-taildrop` | loss 1,077 ms → loss 1,080 ms (5/5 loss in both) | +0.68 Mbit/s (0.00 to +1.65) | +0.38 (−0.05 to +1.82) | 4 → 2 | 844 → 843 ms (paired +1) |
| `c2-random` | 2 plateau, 3 loss → 2 plateau, 3 loss; paired −1 ms (−3 to +220) | +0.29 Mbit/s (−1.16 to +0.66) | +0.66 (−1.39 to +1.07) | 6 → 3 | 844 → 843 ms (paired −2) |
| `c3-steady` | 4 loss, 1 plateau → 5 loss; median 1,332 → 1,333 ms | +0.95 Mbit/s (+0.88 to +1.14) | +0.91 (+0.82 to +1.25) | 7.5 → 4 | 843 → 852 ms (paired +9) |
| `c4-burst` | plateau 1,553 ms → loss 667 ms (5/5 each) | −5.38 Mbit/s (−6.39 to −4.57) | +0.79 (+0.03 to +1.55) | 8 → 4 | 854 → 4,211 ms (paired +3,357; +3,161 to +3,830) |

Completed ProbeRTT pauses lasted 253–344 ms in both arms; one `c3` pause entered in the window and had not exited when the run ended. The peak forward FIFO wait before the first Startup exit was the same in both arms (25 ms in `c1`, 100 ms in `c2` and `c3`), except in `c4`, where `after` left Startup before any queue formed (0.3 ms against 105 ms).

Against the before-first pairs alone, the `c2` goodput difference was +0.06 Mbit/s (−1.16 to +1.39), the `c1` goodput difference after 10 s +0.65 (0.00 to +1.17), and the `c4` delay to 90% of link rate +3,699 ms. Whole-run goodput kept its direction in all four conditions (higher in `c1`, `c2` and `c3`, lower in `c4`), and so did the `c4` delay to 90% of link rate. Not every median did: the `c1` paired time to 90% went from −1 to +1 ms and the `c2` paired median pause from +15.9 to −0.8 ms. Individual pairs did move: `c2` pair 4 went from −0.91 to +0.66 Mbit/s, and its `before` run exited by loss instead of plateau. The after-first runs also came from a later block, so the comparison changes run time as well as order, and the size and direction of any order effect remain open.

### Reading

- **Random loss (`c2`): no regression.** In both arms two runs exit Startup by plateau and three by loss. Paired goodput differences are −1.16 to +0.66 Mbit/s, and both after-first pairs are positive (+0.42 and +0.66). The count unit's part in the exit flips is open. In pair 2, `before` had no Startup round above 2% loss and exited by plateau; `after` exited by loss on a round with 39 lost packets at 2.17%. In pair 5, `before` exited by loss at 2.39% with 16 ranges; `after` had no round above 2% and exited by plateau. The `after` trace records lost packets but not ranges, so whether `after`'s 39 packets formed six ranges is not known; the trajectories also differ before that round.
- **ProbeRTT and goodput.** With the single 10 s filter, ProbeRTT entries fall by about half in every condition. Goodput rose in tail drop (+0.68 Mbit/s over the run, +0.38 after 10 s) and steady bulk (+0.95 and +0.91, every pair positive). Fewer pauses are a plausible contributor, but this design does not separate them from the cap change, so no share of the gain is assigned to either.
- **Burst (`c4`): the per-packet count's cost.** The eight consecutive drops were one range to `before` and eight loss events to `after`, at 8.1% of the round's flight. In every `after` run Startup exits on that round at about 667 ms, before any queue forms. ProbeBW then needs 3.2–3.8 s more to reach 90% of the link rate, costing 5.9% of 30 s goodput; after 10 s it is ahead. This is the behavior draft-07 specifies (one event per `HandleLostPacket`, upstream #128). The plan made this condition a report, not a gate.

### Metric limits

- **Peak forward FIFO wait** is the relay's forward queue only, a proxy for queue-induced RTT inflation. The reverse FIFO also carries the fixture's 32-byte control replies, which are not measured. The Startup and Drain windows use the relay's nominal 10 ms buckets that end before the cutoff, so a larger wait inside the bucket spanning the cutoff is not counted (review C-008, deferred).
- **Time to 90% of link rate** uses ten consecutive buckets and their real elapsed time, from the previous bucket's timestamp, because the relay stamps buckets when its sampler runs. Values are resolved to about 10 ms.
- **ProbeRTT entries** count entries inside the measured window only; a pause that ends after the window keeps its observed exit.

### Owner decision

Given the original before-first results, the owner chose to merge PR #1813 as draft-07 specifies, accepting the `c4` cost (follow-up #1817). PR #1813 was then held until the `c2` order rerun confirmed no random-loss regression, and was merged as `dfe1e4be1`.

### Results files

[results/](results/) holds `summary.json` (accepted pairs, per-arm medians and paired differences; `complete` is true for every condition, and `unusable` is empty), `summary-before-first.json`, `driver.log` and `driver-order.log`, `binaries.json` and `follow-decisions.json`. The per-stage files (`c1-taildrop-summary.json` and the like, and the `order-*` files) list each stage's own observations as first run, with their goodput only; `c2-random-summary.json` holds the contaminated original of pair 1, which `summary.json` replaces with its rerun.

### Raw evidence

The raw observations and host facts (1,208 files: `observations`, `observations-rerun`, `observations-order`, `observations-order-rerun` and `hostfacts` from `.local/bbr-1809-campaign`) are archived as `docs/audits/2026-12-09-bbr-draft07-campaign/raw.tar.gz` (9,378,104 bytes, SHA-256 `995f73d2101ba327bbb2218107f3c5c6b5b78c79a2625b22f92e6a5b60da3ca1`) in a record commit outside every ordinary branch:

- Ref `refs/records/claude/bbr-1809-raw`, commit [`4a7a778c69330bb48f1b52bbbfbae59c33601dc2`](https://github.com/GridCastIO/quicquic-go/commit/4a7a778c69330bb48f1b52bbbfbae59c33601dc2). Its parent is the measured `after` revision `4dd74d92c36a69fe4c5da8826cdcb01f4acd1468`, so the same ref also keeps that revision fetchable after PR #1813's squash merge.
- Bundle `/Volumes/data/archive/github/GridCastIO/quicquic-go/bbr-1809-raw/bbr-1809-raw.bundle` (93,459,903 bytes, SHA-256 `4cdd249aba294ceccfe7195ac9aafa93a1e3cfc7b383fc9e03cbc4d13efded81`), restored and checked with `git fsck` before the ref was published.

Retrieve and check it:

```sh
(
  set -eu
  ref=refs/records/claude/bbr-1809-raw
  tip=4a7a778c69330bb48f1b52bbbfbae59c33601dc2
  artifact=docs/audits/2026-12-09-bbr-draft07-campaign/raw.tar.gz
  d=$(mktemp -d)
  git init --bare "$d/repo"
  git -C "$d/repo" fetch --no-tags https://github.com/GridCastIO/quicquic-go.git "$ref"
  test "$(git -C "$d/repo" rev-parse 'FETCH_HEAD^{commit}')" = "$tip"
  git -C "$d/repo" show "FETCH_HEAD:$artifact" > "$d/raw.tar.gz"
  shasum -a 256 "$d/raw.tar.gz"   # 995f73d2…
  mkdir "$d/raw" && tar -xzf "$d/raw.tar.gz" -C "$d/raw"
  (cd "$d/raw" && shasum -a 256 -c "$OLDPWD/docs/audits/2026-12-09-bbr-draft07-campaign/results/raw-SHA256SUMS")  # run from a checkout of this record
)
```

To reanalyze, extract the archive into `.local/bbr-1809-campaign` (or set `QUIC1809_ART`) and run `python3 analyze.py` and `QUIC1809_BEFORE_FIRST=1 python3 analyze.py` in this directory; both reproduce the committed summaries.

### Rebuilding the measured `after` fixture

`build.py` still defaults to the registration's `ac2deb613`, which only the smoke used. The measured `after` revision `4dd74d92c` is not an ancestor of `main` after PR #1813's squash merge; fetch it through the record ref, then build with the recorded settings (Go 1.27.0, `linux/amd64`, as for the campaign):

```sh
git fetch --no-tags origin refs/records/claude/bbr-1809-raw
git cat-file -e 4dd74d92c36a69fe4c5da8826cdcb01f4acd1468^{commit}
QUIC1809_AFTER=4dd74d92c36a69fe4c5da8826cdcb01f4acd1468 python3 build.py after
shasum -a 256 ../../../.local/bbr-1809-campaign/bin/after-fixture   # expect be493334786c2210bc6fbceb1682c934755895802376284bdeeb36ccef75d80a
```

On the original build host (macOS arm64, Go 1.27.0 cross-compiling `linux/amd64`, `-trimpath -buildvcs=false`), this rebuild reproduced `be493334…` exactly on December 10, 2026. An independent Linux amd64 build by the PR #1816 verifier, with the same Go version, produced different digests for both arms (`after` `b7137612…`), so the digests are host-specific; the cause was not diagnosed. The revision in `binaries.json` and the record ref identify the measured source either way.
