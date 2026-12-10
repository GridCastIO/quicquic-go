# BBRv3 draft-07 campaign: Startup loss-event count and ProbeRTT (#1809)

**Date:** December 9, 2026, America/New_York. **Scope:** the measurement harness for [Move BBRv3 to draft-07: Startup loss-event count and ProbeRTT (#1809)](https://github.com/GridCastIO/quicquic-go/issues/1809), comparing BBRv3 before and after [PR #1813](https://github.com/GridCastIO/quicquic-go/pull/1813) on Linux loopback through the frozen Q1 packet-model relay. Measurement only: no product code change, no gate, no default change. The results are reported to the owner; there is no pass/fail rule.

**Status: harness built and smoke-tested on the Mac (Docker Linux); the campaign has not run.** This README is the registration. Results, when the campaign runs on `minimax`, go in a section added after the data, without changing the sections above it.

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
