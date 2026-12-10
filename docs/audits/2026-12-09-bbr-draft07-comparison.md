# BBR draft-07 comparison with the draft-06 port

Research for [#1806](https://github.com/GridCastIO/quicquic-go/issues/1806), "Compare BBR draft-07 with the draft-06 port and decide what to adopt". Evidence inspected on 2026-12-09. The local repository baseline is `78036f9309d5767b2505ed8522bfc2140363f427` (main and this worktree's HEAD). This document compares the published `draft-ietf-ccwg-bbr-07` with `draft-ietf-ccwg-bbr-06`, the algorithm authority of our experimental BBRv3 sender, and maps each behavior difference to our code and design decisions. It is research for an owner decision. It is not a recommendation to port, it records no disposition, it changes no code, and no controller, simulation, test or network measurement was run for it.

## Summary

| Change | Upstream PR | -07 sections | Classification | Touches our code |
| --- | --- | --- | --- | --- |
| ProbeRTT: single 10 s `BBR.min_rtt` filter replaces the 5 s scheduling filter; a half-BDP cap saved from the pre-expiration minimum; `SaveCwnd()` moved before `EnterProbeRTT()`; next probe scheduled through `BBR.min_rtt_stamp` | [upstream #125][pr125] | 2.16, 3.8, 5.2.1, 5.3.4.1–5.3.4.3, 5.3.4.4, 5.5.7.2, 5.6.4.5, A.10, A.11, A.20 | **Behavior-changing** | Yes: ProbeRTT filters, cadence, cap, exit stamp |
| Startup loss exit: `CheckStartupHighLoss()` defined; count unit changes from "discontiguous sequence ranges" to per-lost-packet loss events (`BBR.loss_events_in_round`) | [upstream #128][pr128] | 2.13, 5.3.1.3, 5.5.10.2, 5.5.10.3, 5.5.11.2 | **Behavior-changing** (count unit); the rest newly specifies what -06 left as prose | Yes: `lossRanges` counting and its predicates |
| `BBR.ack_phase` replaced by `BBR.is_bw_probe_stopping`; `BBR.is_bw_probe_sample` renamed `BBR.check_probe_loss` | [upstream #5][pr5] | 2.14, 5.2.1, 5.3.3.9, 5.3.4.3, 5.5.10.2 | **Behavior-preserving refactor** (proof below) | Representation only |
| `QuantizationBudget()` described in prose; unused `RS.newly_lost` removed | [upstream #127][pr127] | 2.3, 5.6.4.2 | **Editorial** | No |
| Normative paragraph: the 5.1–5.6 state machine and pseudocode MUST be included | [upstream #122][pr122] | 5.1 | **Normative clarification, no algorithm change**; already in our pinned tuple | No |
| "round-trip" to "round trip" | [upstream #120][pr120] | 2.5, 5.3.2, 5.3.3.6, 5.5.9, 5.5.10.3 | **Editorial**; already in our pinned tuple | No |
| `ProbeRTTCwnd()` call `BDPMultiple(BBR.bw, gain)` corrected to the defined one-argument `BDPMultiple(gain)` | inside [upstream #125][pr125] | 5.6.4.5 | **Editorial** (signature consistency) | No |

No numeric constant changed value. `BBR.ProbeRTTInterval` (5 s) was removed and `BBR.StartupFullLossCnt` (6) gained a formal definition.

Pseudocode excerpts below are IETF Code Components from the pinned draft sources, quoted for precision under the [Trust Legal Provisions][tlp].

## Frozen source inventory

| Source | Immutable revision | Role |
| --- | --- | --- |
| Published draft-06 | [`draft-ietf-ccwg-bbr-06`][draft06]; [source `6db913f5ec575a8852bea926bd6001884e579496`][src06] | Our algorithm authority. The repository tag `draft-ietf-ccwg-bbr-06` is a lightweight tag that resolves directly to this commit, so our pinned SHA matches the tag. |
| Editor clarification | [`4ce5e87d5f58c34c8fae283367b41913d110b73a`][src-editor] | Our pinned editorial interpretation. It is the squash merge of [upstream #122][pr122] and contains [upstream #120][pr120]. |
| Published draft-07 | [`draft-ietf-ccwg-bbr-07`][draft07] (2 November 2026); [source `db2f34fe96707c17d1d5ba4666d40c8f93f5e853`][src07] | Comparison target. The tag `draft-ietf-ccwg-bbr-07` is a lightweight tag that resolves to this commit, the merge of [upstream #128][pr128]. The [release][release07] targets `main` and was published 2026-11-02T22:24:06Z. |
| Source diff | [`6db913f5…db2f34fe`][diff0607] | Authority for this comparison. Only `draft-ietf-ccwg-bbr.md` changes (156 insertions, 143 deletions). |
| [Upstream #125][pr125] | Audited head [`fe9a2c9cd06c46cf92d19ee275e22d06f7f413b4`][pr125-audited]; final head `661132623a26bcc08268dd6bc13967902ee38d80`; squash [`e9f76ba57c6f7de6f68e515daeb35e2e922505b7`][c125] | Merged 2026-11-02. The audited head is no longer on the PR branch but is fetchable by SHA. |
| [Upstream #5][pr5] | Audited head [`ee98c12ad6f0e93153656218a7df1b1ef92618d7`][pr5-audited]; final head `c8d9061d8985b47973d29a62435c26de9c536857`; squash [`bc468e591170aaf1961c2b5d2656118ecfb1496c`][c5] | Merged 2026-11-02. The branch was rewritten on top of -07's base. |
| [Upstream #128][pr128] | Head `ca83e665336062f09c1a51ec07172d504157ec67`; merge `db2f34fe…` | Merged 2026-11-02. |
| [Upstream #127][pr127] | Head `a27fa4fd9c216207b4b003f097bd7347ac2e5b72`; merge `d5551da13a436992f12694ee17660e5955b05e56` | Merged 2026-09-30. |
| [Upstream #56][pr56] | Audited head `5ba2408e4f4cbc0fb71a888cb67196302cfbd0bd`; merge `8a25a1b5fe946091bc805abdaa66565c8027a8db` | Merged 2026-11-09, **after** -07. Not part of this comparison. |
| Upstream main at inspection | `43c3250d7b6b031a6be40b4e67b860ddf08d0d16` | Dated observation only; post-07 changes are listed under open questions, not analyzed. |
| Local code | [`78036f9309d5767b2505ed8522bfc2140363f427`][local] | Port at current main. Reports policy identity `bbrv3-draft06-classic-ecn-v1` ([`bbr_diagnostics.go:23`][identity]). |

## Upstream history between -06 and -07

Every commit in `git log 6db913f5..db2f34fe` belongs to one of the six PRs named in the [-07 release notes][release07]. No merged commit is missing from the notes.

| First-parent commit | Date | Upstream PR | Other commits in the range |
| --- | --- | --- | --- |
| `4b5923db823cf5cd999e1fffd4325334ba622041` | 2026-07-07 | [upstream #120][pr120] (merge) | `b9bb1ee6654bbbc1ec9f85c2155ebe3aa913f989` |
| `4ce5e87d5f58c34c8fae283367b41913d110b73a` | 2026-08-03 | [upstream #122][pr122] (squash) | — |
| `d5551da13a436992f12694ee17660e5955b05e56` | 2026-09-30 | [upstream #127][pr127] (merge) | `a27fa4fd9c216207b4b003f097bd7347ac2e5b72` |
| `e9f76ba57c6f7de6f68e515daeb35e2e922505b7` | 2026-11-02 | [upstream #125][pr125] (squash) | — |
| `bc468e591170aaf1961c2b5d2656118ecfb1496c` | 2026-11-02 | [upstream #5][pr5] (squash) | — |
| `db2f34fe96707c17d1d5ba4666d40c8f93f5e853` | 2026-11-02 | [upstream #128][pr128] (merge) | `fdb88c8f86aed4a20d85e925066919929417bfd6`, `ca83e665336062f09c1a51ec07172d504157ec67` |

Because our pinned editor commit `4ce5e87d` is the [upstream #122][pr122] squash and descends from the [upstream #120][pr120] merge, those two PRs were already part of our pinned tuple. The new material relative to our tuple is [upstream #127][pr127], [upstream #125][pr125], [upstream #5][pr5] and [upstream #128][pr128].

The published [-07 text][draft07-txt] was fetched and spot-checked against the source at the lines that carry the behavior changes: `UpdateMinRTT()`'s `probe_rtt_cwnd` assignment and strict `<`, `CheckProbeRTT()`'s `SaveCwnd()` before `EnterProbeRTT()`, the `min(probe_rtt_cwnd, BBR.probe_rtt_cwnd)` line, `BBR.loss_events_in_round++`, `CheckStartupHighLoss()`, and `BBR.is_bw_probe_stopping = true`. All match. Section numbering is identical between the published -06 and -07 texts. The source diff remains the authority.

## Change analysis

### ProbeRTT single filter and saved cap (upstream #125)

**Classification: behavior-changing.**

Draft-06 ran two filters ([-06 §5.3.4.3 `UpdateMinRTT()`][s06-updateminrtt]):

```
UpdateMinRTT()
  BBR.probe_rtt_expired =
    Now() > BBR.probe_rtt_min_stamp + BBR.ProbeRTTInterval
  if (RS.rtt >= 0 &&
      (RS.rtt < BBR.probe_rtt_min_delay ||
       BBR.probe_rtt_expired))
     BBR.probe_rtt_min_delay = RS.rtt
     BBR.probe_rtt_min_stamp = Now()

  min_rtt_expired =
    Now() > BBR.min_rtt_stamp + BBR.MinRTTFilterLen
  if (BBR.probe_rtt_min_delay < BBR.min_rtt ||
      min_rtt_expired)
    BBR.min_rtt       = BBR.probe_rtt_min_delay
    BBR.min_rtt_stamp = BBR.probe_rtt_min_stamp
```

Draft-07 has one ([-07 §5.3.4.3 `UpdateMinRTT()`][s07-updateminrtt]):

```
UpdateMinRTT():
  BBR.min_rtt_expired =
    Now() > BBR.min_rtt_stamp + BBR.MinRTTFilterLen
  if (BBR.min_rtt_expired)
    BBR.probe_rtt_cwnd = BDPMultiple(BBR.ProbeRTTCwndGain)
  if (RS.rtt >= 0 &&
      (RS.rtt < BBR.min_rtt || BBR.min_rtt_expired))
    BBR.min_rtt       = RS.rtt
    BBR.min_rtt_stamp = Now()
```

`BBR.ProbeRTTInterval`, `BBR.probe_rtt_min_delay`, `BBR.probe_rtt_min_stamp` and `BBR.probe_rtt_expired` are removed. `BBR.min_rtt_expired` and `BBR.probe_rtt_cwnd` are added, and initialization sets `BBR.min_rtt_expired = false` and `BBR.probe_rtt_cwnd = Infinity` ([-07 §5.2.1][s07-init]). `BBR.probe_rtt_done_stamp` and `BBR.probe_rtt_round_done` were already initialized in -06 and are now also defined in §2.16.2. The MUST in the design rationale moves from the 5 s `BBR.ProbeRTTInterval` to the 10 s `BBR.MinRTTFilterLen` ([-06 L2580][s06-must], [-07 L2592][s07-must]). The rationale's throughput estimate changes from `0.98 * BBR.bw` over a 5 s period to `0.99 * BBR.bw` over 10 s, and the time-in-ProbeBW figure from 96% to 98% (§5.3.4.2, §3.8).

**Entry condition and ordering (uncertain item 1).** Entry in [-07 `CheckProbeRTT()`][s07-checkprobertt]:

```
CheckProbeRTT():
  if (BBR.state != ProbeRTT &&
      BBR.min_rtt_expired &&
      !BBR.idle_restart)
    SaveCwnd()
    EnterProbeRTT()
    BBR.probe_rtt_done_stamp = 0
    BBR.is_bw_probe_stopping = true
    StartRound()
```

[-06 `CheckProbeRTT()`][s06-checkprobertt] tested `BBR.probe_rtt_expired` and called `EnterProbeRTT()` before `SaveCwnd()`. Per-ACK order is unchanged in both versions: `UpdateModelAndState()` runs `CheckStartupDone()`, `CheckDrainDone()` and `UpdateProbeBWCyclePhase()` first, then `UpdateMinRTT()`, then `CheckProbeRTT()` ([-07 §5.2.3][s07-perack]). On the ACK where the 10 s filter has expired, the sequence is therefore:

1. `UpdateMinRTT()` sets the stored field `BBR.min_rtt_expired = true`.
2. It saves `BBR.probe_rtt_cwnd = BDPMultiple(BBR.ProbeRTTCwndGain)` from the old, not yet replaced `BBR.min_rtt`.
3. If the ACK has an RTT sample (`RS.rtt >= 0`), that single sample replaces `BBR.min_rtt` and restamps it.
4. `CheckProbeRTT()` still sees the stored `BBR.min_rtt_expired`, so it calls `SaveCwnd()`, then `EnterProbeRTT()`.

So both saves happen before `EnterProbeRTT()`; the cap save happens earlier, inside `UpdateMinRTT()`. If the expiring ACK has no RTT sample, `BBR.min_rtt` is not replaced, `BBR.min_rtt_expired` stays true on later ACKs, and the cap is recomputed from the still-old minimum on each of them. Entry happens on the first such ACK unless `BBR.idle_restart` suppresses it.

**`SaveCwnd()` reordering is behavior-changing.** `SaveCwnd()` overwrites `BBR.prior_cwnd` only when `!InLossRecovery() && BBR.state != ProbeRTT`; otherwise it keeps `max(BBR.prior_cwnd, C.cwnd)` ([-07 §5.6.4.4][s07-savecwnd], unchanged from -06). In -06 `EnterProbeRTT()` had already set the state, so `SaveCwnd()` always took the `max` branch. In -07, outside loss recovery, it takes the overwrite branch. The two differ whenever a stale `BBR.prior_cwnd` (for example, left by an earlier recovery) exceeds `C.cwnd` at entry: -06's `RestoreCwnd()` at exit restores the stale larger value, and -07 restores the current one. Inside loss recovery the two orders behave the same.

**What `BDPMultiple(gain)` uses.** [-07 §5.6.4.2][s07-bdpmultiple] defines it as `C.InitialCwnd` when `BBR.min_rtt == Infinity`, otherwise `BBR.bdp = BBR.bw * BBR.min_rtt` and `gain * BBR.bdp`. In `UpdateMinRTT()` the minimum is the pre-replacement value. `BBR.bw` is only recomputed by `BoundBWForModel()` at the end of `UpdateModelAndState()`, so (inference from that order) the saved cap uses the previous ACK's `BBR.bw = min(BBR.max_bw, BBR.bw_shortterm)`. -06's `ProbeRTTCwnd()` called a two-argument `BDPMultiple(BBR.bw, BBR.ProbeRTTCwndGain)` against the one-argument definition; -07 corrects the call, which is editorial.

**`ProbeRTTCwnd()` keeps the minimum.** [-07 §5.6.4.5][s07-probecwnd]:

```
ProbeRTTCwnd():
  probe_rtt_cwnd = BDPMultiple(BBR.ProbeRTTCwndGain)
  probe_rtt_cwnd = min(probe_rtt_cwnd, BBR.probe_rtt_cwnd)
  probe_rtt_cwnd = max(probe_rtt_cwnd, BBR.MinPipeCwnd)
  return probe_rtt_cwnd
```

[-06][s06-probecwnd] had only the first and third lines. The `min` is recomputed on every call against the current estimate; it is not a ratchet. Within one probe the effective cap can fall when the current half-BDP falls, and rise again up to the saved value if the current half-BDP later rises. `BBR.probe_rtt_cwnd` is never cleared; it is recomputed on every expiry ACK, and entry only follows such an ACK, so it is always fresh at entry. The prose definition of `BBR.ProbeRTTDuration` changes from holding flight to `BBR.MinPipeCwnd` to holding it to at most `ProbeRTTCwnd()`, which aligns the prose with the existing pseudocode.

**Idle restart.** The suppression gate `!BBR.idle_restart` and `HandleRestartFromIdle()` are textually unchanged ([-07 §5.4.1][s07-idle]). What the gate suppresses changes: it now suppresses entry on expiry of the 10 s minimum filter rather than the 5 s scheduling filter. On that ACK, the first post-idle RTT sample replaces `BBR.min_rtt` directly. In -06 it replaced only `BBR.probe_rtt_min_delay`, and reached `BBR.min_rtt` only if lower or if the 10 s filter had also expired. The cap is computed on that ACK but is unused.

**Exit, next-probe scheduling and filter stamps.** `HandleProbeRTT()` and `ExitProbeRTT()` are unchanged: the 200 ms hold starts once `C.inflight <= ProbeRTTCwnd()`, a packet-timed round must also complete, and exit goes to ProbeBW (DOWN then CRUISE) or Startup. The only change in [`CheckProbeRTTDone()`][s07-checkdone] is the stamp: `BBR.probe_rtt_min_stamp = Now()` becomes `BBR.min_rtt_stamp = Now()`. Consequences, read from the pseudocode:

- Under continuous backlog with no new minimum, entry occurs 10 s after the previous exit (-07) instead of 5 s (-06). Both periods add the probe's own duration.
- The exit restamps the minimum's age. The minimum held after a probe is the lowest sample since the expiry ACK, kept for 10 s from exit unless a lower sample arrives.
- Restamping requires a strictly lower sample in both versions. In -06 a sample only had to beat the minimum of the current 5 s window, which is usually at least `BBR.min_rtt`, so -06 postpones the scheduling filter more readily than -07 postpones its single filter. "Half as often" is therefore exact for constant-RTT bulk traffic, not for every RTT trace (inference).
- At expiry, -06 replaced `BBR.min_rtt` with the minimum of the last scheduling window. -07 replaces it with the single current sample, which may be queued, and relies on `BBR.probe_rtt_cwnd` to keep that sample from enlarging the probe. This is the risk discussed in [upstream issue #109][issue109], which was closed on 2026-11-09, after -07.

**Merged form versus the head our baseline audit analyzed.** Comparing [`fe9a2c9c`][pr125-audited] with the merged `e9f76ba5` shows four substantive differences in addition to prose:

| Point | Audited head `fe9a2c9c` | Merged (-07) |
| --- | --- | --- |
| Restamp comparison | `RS.rtt <= BBR.min_rtt` (equal samples refresh and postpone ProbeRTT) | `RS.rtt < BBR.min_rtt` |
| Cap assignment | Inside the `RS.rtt >= 0` branch, so an expiring ACK without an RTT sample left the cap stale | Unconditional on expiry |
| Cap initial value | `0` | `Infinity` |
| Entry order | `EnterProbeRTT()` then `SaveCwnd()` | `SaveCwnd()` then `EnterProbeRTT()` |

The [PR #125 thread][pr125] also records a later edit making `ProbeRTTCwnd()` "more conservative" by allowing the cap to fall within a probe. That edit was already present at `fe9a2c9c`.

### Startup loss exit (upstream #128)

**Classification: behavior-changing in the count unit. The rest is new normative pseudocode for -06 prose.**

-06 called `CheckStartupHighLoss()` from `CheckStartupDone()` ([-06 L1836][s06-checkstartupdone]) but never defined it; §5.3.1.3 specified it in prose, including "at least BBRStartupFullLossCnt=6 discontiguous sequence ranges lost in that round trip" ([-06 §5.3.1.3][s06-startuploss]). [-07 §5.3.1.3][s07-startuploss] keeps the three criteria, changes the third to "Fast Recovery loss events", and defines:

```
CheckStartupHighLoss():
  if (BBR.full_bw_reached || !BBR.loss_round_start || !InLossRecovery())
    return
  if (BBR.loss_events_in_round < BBR.StartupFullLossCnt &&
      C.has_selective_acks)
    return
  if (!IsInflightTooHigh())
    return
  BBR.undo_state = Startup
  BBR.full_bw_reached = true
  BBR.inflight_longterm = max(BBR.bdp, BBR.inflight_latest)
```

**What one count represents (uncertain item 2).** The counter increments in `NoteLoss()` ([-07 §5.5.10.2][s07-noteloss]):

```
NoteLoss()
  if (!BBR.is_loss_in_round)   /* first loss in this round trip? */
    BBR.loss_round_delivered = C.delivered
    SaveStateUponLoss()
  BBR.is_loss_in_round = true
  BBR.loss_events_in_round++
```

`NoteLoss()` is called from `HandleLostPacket(P)`, which §5.2.4 says runs on every loss event where the transport marks some packet P lost. So the count is **per lost packet**, not per recovery entry and not per round. The draft's "packet" may itself be an offload burst, per the `InflightAtLoss()` comment in the same section. The upstream review confirms this intent. A reviewer [noted the counter does not enforce discontiguity][pr128-jb]. The editor [replied][pr128-nc] that the -06 wording is his "bug in the text", and that Linux TCP BBR counts loss-marking events per TSO/GSO burst (skb), not discontiguous ranges.

**Where it resets.** It resets in `AdvanceLatestDeliverySignals()` at the end of an ACK that started a loss round ([-07 L3291][s07-advance]), in `ResetCongestionSignals()` (called from initialization and `StartProbeBW_DOWN()`), and in `HandleSpuriousLossDetection()` ([-07 L3390][s07-spurious]). `CheckStartupHighLoss()` runs in `CheckStartupDone()`, after `UpdateLatestDeliverySignals()` has set `BBR.loss_round_start` and before `AdvanceLatestDeliverySignals()` clears the count, so it sees every loss noted since the previous loss-round boundary. Because `NoteLoss()` moves `BBR.loss_round_delivered` to `C.delivered` at the first loss in a round, the next `loss_round_start` is at least one packet-timed round after that first loss (inference from the pseudocode).

**Is the `IsInflightTooHigh()` guard new?** As pseudocode, yes; as a criterion, no. -06 already required the loss rate over a full round to exceed `BBR.LossThresh` (2%) in prose. -07 realizes it with the existing `IsInflightTooHigh()` (unchanged; defined in -06 §5.5.10.2 for ProbeBW), evaluated on the current ACK's rate sample: `RS.lost > RS.tx_in_flight * BBR.LossThresh`, or any loss without selective ACKs. `C.has_selective_acks` is true for all QUIC connections (§2.2). Whether losses since the ACKed packet's transmission, over its transmission flight, are the same as "loss rate over a full round" is a translation question the draft does not settle (open question 3).

**Exit flow.** -07 sets `BBR.undo_state = Startup`, `BBR.full_bw_reached = true` and `BBR.inflight_longterm = max(BBR.bdp, BBR.inflight_latest)`. `CheckStartupDone()` then sees `BBR.state == Startup && BBR.full_bw_reached` and calls `EnterDrain()` on the same ACK. In Startup this has the same outcome as -06's prose "exits Startup and enters Drain". One case is new. The guard does not test `BBR.state`, so the function can also fire in ProbeRTT that was entered before `BBR.full_bw_reached`; it then latches full bandwidth, and `ExitProbeRTT()` goes to ProbeBW instead of Startup. That is a reading of the pseudocode; this audit found no upstream discussion of it (open question 2).

**Behavioral effect of the unit change.** Every set of six discontiguous lost ranges contains at least six lost packets, so -07's count reaches 6 whenever -06's did, and also on a contiguous burst of six or more lost packets (or offload bursts) in one loss round. Startup can therefore exit on loss in cases -06 did not allow.

### ack_phase replaced by booleans (upstream #5)

**Classification: behavior-preserving refactor (uncertain item 3).**

-06 defined five `BBR.ack_phase` values ([-06 §2.14][s06-ackphase]). Its only read that affects anything is `BBR.ack_phase == ACKS_PROBE_STOPPING && BBR.round_start` in `AdaptLongTermModel()`. The `ACKS_PROBE_STARTING` read only writes `ACKS_PROBE_FEEDBACK`, and `ACKS_PROBE_FEEDBACK` is never read. Map each -06 value to `f(phase) = (phase == ACKS_PROBE_STOPPING)` and compare every write:

| Site | -06 write | f | -07 write |
| --- | --- | --- | --- |
| Initialization (§5.2.1) | `ACKS_INIT` | false | `is_bw_probe_stopping = false` |
| `StartProbeBW_DOWN()` | `ACKS_PROBE_STOPPING` | true | `= true` |
| `StartProbeBW_REFILL()` | `ACKS_REFILLING` | false | `= false` |
| `StartProbeBW_UP()` | `ACKS_PROBE_STARTING` | false | no write |
| `AdaptLongTermModel()`, STARTING at round start | `ACKS_PROBE_FEEDBACK` | false to false | removed |
| `AdaptLongTermModel()`, STOPPING at round start | `ACKS_INIT` | true to false | `= false` |
| `CheckProbeRTT()` entry | `ACKS_PROBE_STOPPING` | true | `= true` |

The one row without a -07 write is safe. `StartProbeBW_UP()` has a single call site: in ProbeBW_REFILL at a round start ([-07 L2428][s07-refill-up]). REFILL is entered only through `StartProbeBW_REFILL()`, which writes false. The only writers of true (`StartProbeBW_DOWN()` and ProbeRTT entry) also move the state out of REFILL, so the flag is false whenever `StartProbeBW_UP()` runs. Every read and every write therefore produces the same decisions. `is_bw_probe_sample` and `check_probe_loss` have identical write and read sites (initialization false, REFILL-to-UP true, stopping-round end false, `HandleInflightTooHigh()` false, read in `HandleLostPacket()`), so that change is a rename. The max-bandwidth filter still advances only at the round start that ends the stopping phase, in a ProbeBW state, on a non-app-limited sample ([-07 L2507][s07-adapt]). The [PR #5 description][pr5] says the same and notes that an earlier version advanced the filter on entering ProbeBW_DOWN, which "changed behavior, so this version keeps the existing timing".

### Non-behavioral changes

- **QuantizationBudget() and RS.newly_lost ([upstream #127][pr127]), uncertain item 4.** `RS.newly_lost` was defined in -06 §2.3 ([-06 L414][s06-newlylost]) and referenced nowhere else in either version. The `BDPMultiple()`/`QuantizationBudget()`/`Inflight()`/`UpdateMaxInflight()` pseudocode block is byte-identical between -06 and -07 (§5.6.4.2). Only the paragraph after it changes, to name `QuantizationBudget()` ([-07 L3638][s07-quanta]). Editorial.
- **Section 5.1 normative paragraph ([upstream #122][pr122]), uncertain item 4.** It states that the state machine and pseudocode from §5.1 through §5.6 define BBRv3 and "MUST be included in any BBRv3 implementation", except where marked optional or recommended or out of scope, and that lower-case descriptive text there is normative ([-07 L1582][s07-normative]). It changes no algorithm, but it makes every deviation of ours from those sections a deviation from required behavior. It is already in our pinned editor commit, so it adds no new obligation relative to our tuple. The same PR rewords the precautionary-probing prose in §5.3.3.6 without changing its meaning.
- **Wording ([upstream #120][pr120]).** "round-trip" becomes "round trip" in prose and one pseudocode comment. Editorial; already in our tuple.

### Constants (uncertain item 5)

Comparing every definition paragraph in §2 and every changed line of the diff that contains a number shows that no constant changed value. `BBR.ProbeRTTInterval` (5 s) is removed. `BBR.StartupFullLossCnt` (6) was previously written `BBRStartupFullLossCnt` in prose and now has a §2.13 definition with "Fast Recovery loss events" as its unit. `BBR.ProbeRTTDuration` keeps 200 ms; only its prose meaning changes, as above. Unchanged: `BBR.StartupPacingGain` (4 ln 2 ≈ 2.77), `BBR.DrainPacingGain` (0.5), `BBR.DefaultCwndGain` (2), `BBR.PacingMarginPercent` (1%), `BBR.LossThresh` (2%), `BBR.Beta` (0.7), `BBR.Headroom` (0.15), `BBR.MinPipeCwnd` (4 SMSS), `BBR.MaxBwFilterLen` (2), `BBR.ExtraAckedFilterLen` (10), `BBR.MinRTTFilterLen` (10 s), `BBR.ProbeRTTCwndGain` (0.5), plus the pseudocode literals not touched by any hunk (ProbeBW_DOWN 0.9, UP 1.25 and 2.25, 2–3 s probe wait, 63-round cap, 25% plateau growth, three plateau rounds).

## Comparison with our earlier reading

- **[Upstream #125][pr125].** Our [baseline audit][baseline] and design decision D02 analyzed head `fe9a2c9c`. The merged form differs in the four ways tabled above. Our [ProbeRTT prototype][prototype] modeled that head's equal-sample refresh (its README says "Proposal equal RTT samples refresh the timestamp"); the merged rule does not refresh on equal samples. The baseline audit's description of the cap ("may decrease further if the estimated BDP falls") still holds.
- **[Upstream #5][pr5].** The baseline audit called it an "Unmerged max-bandwidth filter advancement proposal" that "advances on entering ProbeBW_DOWN". That was correct for head `ee98c12a`, which removed the stopping-round advance and called `AdvanceMaxBwFilter()` in `StartProbeBW_DOWN()`. The merged version is a rewrite that keeps -06 timing. The design sentence "Do not adopt the unmerged ACK-phase removal proposal" ([design L121][design-121]) refers to the earlier head, not to what merged.
- **[Upstream #56][pr56].** Merged 2026-11-09, one week after -07, so it is in neither -06 nor -07. Its title's change from `C.inflight == 0` to `C.unacked == 0` for the sampling epoch is in the direction our D06 already chose (reject reset on empty loss-adjusted flight), but that comparison belongs to a future -08 review.

## Mapping to our code

All links are pinned to `78036f93`.

### ProbeRTT

| Aspect | Our code today | -06 | -07 |
| --- | --- | --- | --- |
| Scheduling filter | Separate 5 s filter, strict `>` and strict-lower restamp ([`bbr_probe_rtt.go:15-18`][rtt-15]) | Same | Removed |
| Minimum filter | 10 s; on expiry or lower, takes the 5 s window minimum ([`bbr_probe_rtt.go:19-21`][rtt-19]) | Same | Single 10 s filter; on expiry takes the single current sample |
| Entry gate | `phase != ProbeRTT && expired && !idleRestart` on the 5 s signal ([`bbr_probe_rtt.go:30`][rtt-30]) | Same shape, 5 s signal | Same shape, 10 s signal |
| Saved cap | `oldProbeCap = probeRTTTarget()` computed before any model update in the event ([`bbr_sender.go:189-194`][snd-189]), from pre-update `min(bandwidth, bandwidthShort)` and minimum ([`bbr_sender.go:412-417`][snd-412]); stored at entry ([`bbr_probe_rtt.go:34`][rtt-34]) | No cap | `BBR.probe_rtt_cwnd` from pre-replacement minimum and previous `BBR.bw` |
| Cap during the probe | Ratchet: `probeRTTCap = min(probeRTTCap, probeRTTTarget())` on every bound ([`bbr_sender.go:356-361`][snd-356]); cleared on exit ([`bbr_probe_rtt.go:88`][rtt-88]) | Current half-BDP | `min(current, saved)` each call, no ratchet |
| Floor placement | Floor inside the saved value and each target ([`bbr_probe_rtt.go:25-27`][rtt-25]) | Floor after | Floor after `min` |
| Saved window | Overwritten with the current window at entry ([`bbr_probe_rtt.go:33`][rtt-33]); recovery exit or undo during the probe raises it ([`bbr_recovery.go:57-61`][rec-57]) | `max(prior_cwnd, cwnd)` (state already ProbeRTT) | Overwrite outside recovery, `max` inside |
| Hold and exit | Hold once flight and pending work fit the window; time plus completed round ([`bbr_probe_rtt.go:46-55`][rtt-46], [`bbr_probe_rtt.go:80-101`][rtt-80]) | Time plus round | Time plus round (unchanged) |
| Next-probe stamp | `probeRTTStamp = now` on exit ([`bbr_probe_rtt.go:84`][rtt-84]) | `probe_rtt_min_stamp` | `min_rtt_stamp` |
| Idle restart | `BeforeSend` sets `idleRestart` and runs the exit check ([`bbr_probe_rtt.go:107-121`][rtt-107]) | Same | Same gate, applied to 10 s expiry |

Notes on the mapping:

- **D02 and -07.** D02 ([design L123][design-123], [L237][design-237]) kept -06 timing and selected the pre-expiration cap from `fe9a2c9c` "without selecting its single-filter scheme or cadence". -07 now makes that single filter and 10 s cadence the draft's behavior. D02's cap and -07's cap save the same quantity on the same ACK. Our floor placement is equivalent to -07's (`min(max(4M, a), max(4M, b)) = max(4M, min(a, b))` for a fixed M). The remaining difference is the ratchet: ours never rises within a probe, and -07's can rise back toward the saved value.
- **D02's exit rule is not a deviation from either draft.** Time plus a completed round is -06's and -07's rule; D02 rejected QUICHE's timed-only exit.
- **`SaveCwnd()` order.** Our overwrite at entry already gives -07's outcome outside recovery and differs from -06's literal order. The design records it only as restoring "the draft's saved window" ([design L125][design-125]), not as a deviation. Inside recovery we keep the probe's saved window and recovery's saved window separately and merge them at recovery exit or undo, whereas the draft shares one `BBR.prior_cwnd`. That pre-existing translation is not changed by -07 (inference; no test isolates it).
- **Tests that encode -06 cadence.** [`bbr_probe_rtt_test.go:161-187`][test-rising] (5 s steps, "five-second scheduling boundary is strict"), [`bbr_conformance_test.go:200-216`][test-idle] (idle suppression of the five-second filter while the ten-second minimum holds), and the timing note at [`bbr_sender_test.go:285`][test-note].

### Startup loss exit

| Aspect | Our code today | -06 | -07 |
| --- | --- | --- | --- |
| Unit | One record per lost QUIC packet ([`bbr_sender.go:474-478`][snd-474]) merged into discontiguous packet-number ranges per space at the round boundary ([`bbr_sender.go:484-502`][snd-484]) | Discontiguous ranges (prose) | One count per `HandleLostPacket(P)` |
| Threshold | `discontiguousLosses() >= 6` ([`bbr_sender.go:242`][snd-242]) | 6 | 6 |
| Loss rate | Round aggregate: lost bytes `> lossFlight/50`, where `lossFlight` is the largest post-send flight among the lost packets ([`bbr_sender.go:471-472`][snd-471]) | 2% over a round (prose) | `IsInflightTooHigh()` on the ACK's rate sample |
| Recovery condition | `recoveryEligible`: the episode has passed its boundary, or recovery has exited and no loss round has started since ([`bbr_sender.go:237-239`][snd-237], [`bbr_sender.go:443-452`][snd-443], [`bbr_sender.go:261-263`][snd-261]) | In fast recovery for a full round (prose) | `InLossRecovery()` at the loss-round boundary |
| Exit actions | `inflightLong = max(bdp(1), latestVolume)`, `noteLossExit()`, Drain ([`bbr_sender.go:244-247`][snd-244]; [`bbr_recovery.go:71-75`][rec-71]) | Same (prose) | Same outcome through `full_bw_reached` and `CheckStartupDone()` |
| State guard | Only in Startup ([`bbr_sender.go:242`][snd-242]) | Startup (prose) | `!full_bw_reached`; reachable in ProbeRTT before full bandwidth |
| Reset | Loss-round boundary ([`bbr_sender.go:258-260`][snd-258]), `startProbeDown` ([`bbr_probe.go:42-44`][prb-42]), undo ([`bbr_recovery.go:41-43`][rec-41]) | — | Loss-round boundary, `ResetCongestionSignals()`, undo |

The design's range rule ([design L97][design-97]: "Six callbacks do not establish six discontiguous ranges") and its Startup "six-range" condition ([design L117][design-117]) follow -06's text, which the editor now calls a bug. The test case "contiguous burst" ([`bbr_sender_test.go:203`][test-burst]) asserts that six contiguous lost packets keep Startup running; under -07's unit, with the other criteria met, they would exit. Two of our translation choices (the round-aggregate loss rate and the `recoveryEligible` window that extends past recovery exit) predate -07 and were translations of -06 prose. -07's pseudocode now defines both points differently.

A QUIC mapping is needed under -07. In Linux the counted "packet" is an skb, which can be a GSO burst, while our loss records are per QUIC packet ([`bbr_sender.go:459-479`][snd-459]). Counting per QUIC packet would count a lost GSO batch of N packets as N events; counting per send batch would follow Linux more closely but needs batch identity in loss records. The draft does not choose (open question 1).

### ACK phase

Our port has the five-value `bbrAckPhase` ([`bbr_probe.go:11-19`][prb-11]) and `probeSample`. Like -06, it reads only `bbrAcksStarting` (to write `bbrAcksFeedback`) and `bbrAcksStopping` ([`bbr_probe.go:66-82`][prb-66]); writes are at [`bbr_probe.go:46`][prb-46], [`:58`][prb-58], [`:114-115`][prb-114], [`bbr_probe_rtt.go:35`][rtt-35] and [`bbr_sender.go:303-306`][snd-303]. The proof above therefore applies to our code: moving to `is_bw_probe_stopping` and `check_probe_loss` would change representation, not decisions. Tests that assert enum values would need rewriting, including one that asserts the never-decisive `bbrAcksStarting` ([`bbr_conformance_test.go:304`][test-starting], [`:355-362`][test-stopping], [`bbr_sender_test.go:96-100`][test-drain], [`bbr_probe_test.go:153-167`][test-aging]).

## Disposition options

ADR 0009 says upstream changes require an explicit design revision rather than silently changing the selected profile ([ADR 0009 L17][adr9-17]). The [Q2 preflight][q2] pins candidate `23c83b98…` with identity `bbrv3-draft06-classic-ecn-v1` and requires that later main commits receive "a bounded diff and applicability decision, not a moving-HEAD selection". Q2 is deferred under [#599](https://github.com/GridCastIO/quicquic-go/issues/599), and no platform has applicable advancement for the pinned candidate. Any behavior change below therefore creates a new candidate that needs its own bounded diff, applicability decision, and readiness and advancement evidence before it could stand in for the pinned one.

### ProbeRTT (upstream #125)

- **Adopt -07 ProbeRTT.** Replace the two filters with one 10 s filter, replace the minimum with the current sample at expiry, stamp `min_rtt` at exit, and recompute the cap as `min(current, saved)`. Consequences: behavior changes for every BBR connection, so the policy identity at [`bbr_diagnostics.go:23`][identity] and its test ([`congestion_control_test.go:72`][identity-test]) change; D02, design L123–L125 and the ProbeRTT row of the qualification invariants ([design L220][design-220]) need revision; the cadence tests listed above change. Evidence needed: the design's ProbeRTT fixtures (expired queued sample, stale inflated cap, real RTT increase, long RTT, supply pause and resume, CE during probing) rerun against the new rules; an applicability statement for the [ProbeRTT prototype][prototype], which modeled `fe9a2c9c`'s equal-sample refresh rather than the merged strict rule; and, under the Q2 rule, a bounded diff and applicability decision plus fresh readiness. Removing the ratchet means the cap may rise within a probe, which the current invariant "cap cannot grow from the triggering sample" still allows but which existing tests ([`bbr_probe_rtt_test.go:189-205`][test-inflated]) assert against for later samples.
- **Adopt part of it.** For example, take the 10 s cadence while keeping two filters, or keep the ratchet. Each partial form is neither -06 nor -07 and would be a new recorded deviation needing its own fixtures. `SaveCwnd()` ordering needs no code change outside recovery (see mapping).
- **Keep -06 as a recorded deviation.** No code or identity change. The record would note that -07 moved the coordination MUST to a 10 s cadence, so a flow using our port probes at roughly twice the cadence of a -07 flow on constant-RTT bulk paths (inference); that our cap is now an upstream mechanism differing only in its ratchet and trigger; and that §5.1 makes this a deviation from required behavior in both versions. Evidence needed: none new beyond the existing D02 basis.
- **Defer.** Keep the -06 pin until a later draft. Upstream main has already changed ProbeRTT prose after -07 (`8add09f`, [upstream #129][pr129]), so a later comparison would repeat this one.

### Startup loss exit (upstream #128)

- **Adopt -07's unit.** Requires choosing the QUIC event (per lost QUIC packet, or per send batch), and deciding whether to also adopt -07's per-ACK `IsInflightTooHigh()` rate test, `InLossRecovery()` at the boundary, and the state-independent guard. Consequences: Startup can exit on contiguous loss bursts; the policy identity changes; design L97 and L117 and the "contiguous burst" test change. Evidence needed: Startup-exit fixtures under the design's algorithm-authority invariant ([design L217][design-217]) for bursty tail-drop and random loss, and the Q2 bounded diff, applicability decision and readiness. Its effect on Startup overshoot and on coexistence (#808's adverse L6 result) is unmeasured.
- **Keep -06's range unit as a recorded deviation.** No code change. The record should state that the draft's editor describes the -06 wording as a text bug and that Linux counts per-burst events, so our exit is stricter than the reference intent: Startup continues through contiguous loss bursts that -07 treats as sufficient (inference on effect, not measured).
- **Defer.** Same as ProbeRTT; also note that post-07 [upstream #131][pr131] changes when `SaveStateUponLoss()` saves undo state, which touches the `undo_state` that this exit sets.

### ACK phase (upstream #5)

- **Adopt the booleans.** Representation change only. Inference: because decisions are unchanged, this does not by itself require a new policy identity or new behavioral evidence; it rewrites enum assertions in tests. The design sentence at L121 needs correcting under any option, because it rejects a proposal that is not what merged.
- **Keep the enum.** No behavioral deviation exists, so only a note is needed that our five-value enum is equivalent to -07's booleans.
- **Defer.** No consequence beyond the stale design sentence.

### Re-pinning

Re-pinning the authority to -07 requires a disposition for all three behavior items. Re-pinning while keeping -06 behavior for some items turns those items into recorded deviations from -07. Keeping the -06 pin while adopting selected items turns the adopted items into recorded deviations from -06. Either way, any behavior change needs a new identity in place of `bbrv3-draft06-classic-ecn-v1`, and the Q2 rule above applies.

## Relation to #1210

[#1210](https://github.com/GridCastIO/quicquic-go/issues/1210) reports that ProbeRTT pauses of about 200 ms cost a paced wiremux sender schedule slots. Its 2026-11-05 investigations concluded that no production correction is justified, and its labels were reset to `needs-triage` on 2026-11-29.

What -07 does not change: the depth and length of each pause. `BBR.ProbeRTTCwndGain` (0.5), the `BBR.MinPipeCwnd` floor, `BBR.ProbeRTTDuration` (200 ms), the completed-round requirement, pacing gain 1 and `MarkConnectionAppLimited()` during ProbeRTT are all unchanged ([-07 §5.3.4.3][s07-checkprobertt], [§5.6.4.5][s07-probecwnd]). The saved cap bounds the window from above; it does not deepen or soften the half-BDP target. Nothing in -07 addresses the gap #1210's investigations found between window ÷ minimum RTT and the actual feedback cycle.

What -07 changes: how often the pauses happen. On constant-RTT bulk paths entry moves from about 5 s to about 10 s after the previous exit, and the draft's own throughput-cost estimate moves from about 2% to about 1%. If #1210's per-minute schedule misses scale with the number of pauses, adopting -07 would roughly halve them; that is inference and unmeasured. A cap without our ratchet could also allow a slightly larger window late in some probes (inference). Whatever #1806 decides should be recorded on #1210, as the issue body asks.

## Whether the evidence forces a choice

**Assessment (labeled):** the sources do not force any of the three behavior dispositions. Two facts narrow them. First, the ACK-phase change has no behavioral consequence, so no behavior evidence bears on it, and the design sentence at L121 is inaccurate under every option. Second, for the Startup loss unit, the draft's own editor states that the -06 text our port implements was a wording error. Keeping it is still a coherent choice, but its record should say it keeps wording the authors have withdrawn, not a different design intent. ProbeRTT is a genuine trade-off between cadence, cost and queue-draining behavior, which the existing evidence (a model of a different head and #1210's quiet-path traces) does not settle.

## Open questions

1. **QUIC unit for a Startup loss event.** -07 counts per `HandleLostPacket(P)`, where P may be an offload burst. Whether our port should count per QUIC packet or per send batch is not settled by the draft. Resolve by an owner choice plus a fixture showing each option on a lost GSO batch.
2. **`CheckStartupHighLoss()` outside Startup.** Its guard allows it to fire in ProbeRTT entered before full bandwidth, changing where ProbeRTT exits. Resolve by asking upstream whether this is intended. Open upstream PRs [#144](https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/144) and [#145](https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/145) ("Fix small errors in the pseudocode", "Fix prose that disagrees with the pseudocode") were not inspected.
3. **Per-ACK rate sample versus round loss rate.** The prose criterion is loss rate over a full round; the pseudocode uses the current ACK's rate sample. Resolve by upstream clarification or by recording our translation.
4. **Post-07 upstream changes.** Main at `43c3250d` adds [upstream #56][pr56] (sampling epoch on unacknowledged data), [upstream #129][pr129] (ProbeRTT cap prose), [upstream #131][pr131] (undo state saved once per episode), [upstream #133](https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/133), [upstream #142](https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/142) and [upstream #143](https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/143). They are outside this comparison and would be covered by a -08 comparison.
5. **Prototype applicability.** The [ProbeRTT prototype][prototype] modeled `fe9a2c9c`, including equal-sample refresh. Whether its expired-queue and rising-base conclusions transfer to the merged strict rule is inference. Rerunning the frozen model with the merged rule would resolve it.
6. **Effect sizes.** The effects of the cadence change on #808 coexistence and on #1210's schedule misses, and of the loss-unit change on Startup overshoot, are unmeasured. Resolving them needs the measurements named under each option.
7. **Untracked local analysis.** #1210's 2026-11-29 comment names an untracked `docs/audits/2026-11-12-bbrv3-probertt-analysis.md` in a local workspace. It is not in the repository, and this audit neither verified nor relied on it.

## Validation and limits

The draft repository was cloned into a scratch directory and read only; none of its build tooling was run. Tag resolution, the commit range, per-PR first-parent diffs and the cumulative source diff were checked directly with Git. The audited PR heads were fetched by SHA. PR metadata, release notes and review comments came from the GitHub API. The published -06 and -07 `.txt` files were fetched and spot-checked as described above. Local code and tests were read at `78036f93`, and each cited line was checked in that revision. No code was built or run, no test was executed, and no model or network measurement was made. Statements marked as inference follow from reading the pseudocode or code and were not demonstrated by execution.

[tlp]: https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/
[draft06]: https://www.ietf.org/archive/id/draft-ietf-ccwg-bbr-06.html
[draft07]: https://www.ietf.org/archive/id/draft-ietf-ccwg-bbr-07.html
[draft07-txt]: https://www.ietf.org/archive/id/draft-ietf-ccwg-bbr-07.txt
[release07]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/releases/tag/draft-ietf-ccwg-bbr-07
[src06]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/6db913f5ec575a8852bea926bd6001884e579496/draft-ietf-ccwg-bbr.md
[src-editor]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/4ce5e87d5f58c34c8fae283367b41913d110b73a/draft-ietf-ccwg-bbr.md
[src07]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md
[diff0607]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/compare/6db913f5ec575a8852bea926bd6001884e579496...db2f34fe96707c17d1d5ba4666d40c8f93f5e853
[pr120]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/120
[pr122]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/122
[pr125]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/125
[pr127]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/127
[pr128]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/128
[pr128-jb]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/128#discussion_r4383184061
[pr128-nc]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/128#discussion_r4444348907
[pr129]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/129
[pr131]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/131
[pr5]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/5
[pr56]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/pull/56
[issue109]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/issues/109
[pr125-audited]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/fe9a2c9cd06c46cf92d19ee275e22d06f7f413b4/draft-ietf-ccwg-bbr.md
[pr5-audited]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/ee98c12ad6f0e93153656218a7df1b1ef92618d7/draft-ietf-ccwg-bbr.md
[c125]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/commit/e9f76ba57c6f7de6f68e515daeb35e2e922505b7
[c5]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/commit/bc468e591170aaf1961c2b5d2656118ecfb1496c
[s06-ackphase]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/6db913f5ec575a8852bea926bd6001884e579496/draft-ietf-ccwg-bbr.md#L635
[s06-newlylost]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/6db913f5ec575a8852bea926bd6001884e579496/draft-ietf-ccwg-bbr.md#L414
[s06-checkstartupdone]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/6db913f5ec575a8852bea926bd6001884e579496/draft-ietf-ccwg-bbr.md#L1836
[s06-startuploss]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/6db913f5ec575a8852bea926bd6001884e579496/draft-ietf-ccwg-bbr.md#L1898
[s06-must]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/6db913f5ec575a8852bea926bd6001884e579496/draft-ietf-ccwg-bbr.md#L2580
[s06-updateminrtt]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/6db913f5ec575a8852bea926bd6001884e579496/draft-ietf-ccwg-bbr.md#L2616
[s06-checkprobertt]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/6db913f5ec575a8852bea926bd6001884e579496/draft-ietf-ccwg-bbr.md#L2641
[s06-probecwnd]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/6db913f5ec575a8852bea926bd6001884e579496/draft-ietf-ccwg-bbr.md#L3722
[s07-normative]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L1582
[s07-init]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L1715
[s07-perack]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L1771
[s07-startuploss]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L1906
[s07-refill-up]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L2428
[s07-adapt]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L2507
[s07-must]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L2592
[s07-updateminrtt]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L2626
[s07-checkprobertt]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L2645
[s07-checkdone]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L2681
[s07-idle]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L2741
[s07-noteloss]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L3209
[s07-advance]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L3291
[s07-spurious]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L3390
[s07-bdpmultiple]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L3609
[s07-quanta]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L3638
[s07-savecwnd]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L3710
[s07-probecwnd]: https://github.com/ietf-wg-ccwg/draft-ietf-ccwg-bbr/blob/db2f34fe96707c17d1d5ba4666d40c8f93f5e853/draft-ietf-ccwg-bbr.md#L3731
[baseline]: 2026-09-23-bbrv3-algorithm-baseline.md
[prototype]: 2026-09-23-probertt-prototype/README.md
[q2]: ../adr/2026-10-28-bbrv3-q2-execution-preflight.md
[local]: https://github.com/GridCastIO/quicquic-go/tree/78036f9309d5767b2505ed8522bfc2140363f427
[identity]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/bbr_diagnostics.go#L23
[identity-test]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/congestion_control_test.go#L72
[adr9-17]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/docs/adr/0009-opt-in-bbrv3.md#L17
[design-97]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/docs/designs/bbrv3.md#L97
[design-117]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/docs/designs/bbrv3.md#L117
[design-121]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/docs/designs/bbrv3.md#L121
[design-123]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/docs/designs/bbrv3.md#L123
[design-125]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/docs/designs/bbrv3.md#L125
[design-217]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/docs/designs/bbrv3.md#L217
[design-220]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/docs/designs/bbrv3.md#L220
[design-237]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/docs/designs/bbrv3.md#L237
[rtt-15]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L15-L18
[rtt-19]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L19-L21
[rtt-25]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L25-L27
[rtt-30]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L30
[rtt-33]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L33
[rtt-34]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L34
[rtt-35]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L35
[rtt-46]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L46-L55
[rtt-80]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L80-L101
[rtt-84]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L84
[rtt-88]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L88
[rtt-107]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt.go#L107-L121
[snd-189]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L189-L194
[snd-237]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L237-L239
[snd-242]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L242
[snd-244]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L244-L247
[snd-258]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L258-L260
[snd-261]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L261-L263
[snd-303]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L303-L306
[snd-356]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L356-L361
[snd-412]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L412-L417
[snd-443]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L443-L452
[snd-459]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L459-L479
[snd-471]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L471-L472
[snd-474]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L474-L478
[snd-484]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender.go#L484-L502
[prb-11]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe.go#L11-L19
[prb-42]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe.go#L42-L44
[prb-46]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe.go#L46
[prb-58]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe.go#L58
[prb-66]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe.go#L66-L82
[prb-114]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe.go#L114-L115
[rec-41]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_recovery.go#L41-L43
[rec-57]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_recovery.go#L57-L61
[rec-71]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_recovery.go#L71-L75
[test-rising]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt_test.go#L161-L187
[test-inflated]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_rtt_test.go#L189-L205
[test-idle]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_conformance_test.go#L200-L216
[test-starting]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_conformance_test.go#L304
[test-stopping]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_conformance_test.go#L355-L362
[test-drain]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender_test.go#L96-L100
[test-aging]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_probe_test.go#L153-L167
[test-burst]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender_test.go#L203
[test-note]: https://github.com/GridCastIO/quicquic-go/blob/78036f9309d5767b2505ed8522bfc2140363f427/internal/congestion/bbr_sender_test.go#L285
