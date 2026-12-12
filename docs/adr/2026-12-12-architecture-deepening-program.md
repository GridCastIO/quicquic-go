# Architecture deepening program — December 12, 2026

**A12-2026-12** is accepted for planning. The three linked plans own the implementation contracts. GitHub and OmniFocus hold current issue numbers, availability and completion. The handoff starts no implementation.

## Order and dependencies

Take [publish target ECN capability at path transitions (#1539)](https://github.com/GridCastIO/quicquic-go/issues/1539) first, then S1, R1 and P1 in that order. The [existing R4 contract](2026-11-19-windows-multipath-implementation-plan.md#r4--publish-target-ecn-capability-at-path-transitions) stays in its original program. It addresses a reachable correctness concern. Review the remaining path-change duplication only after that work.

| Priority after #1539 | Track | Contract | Parent | Size | Requires | Initial frontier |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | S — Stream acknowledgments | [S1](2026-12-12-stream-acknowledgments-plan.md#s1--share-send-stream-feedback-completion) | pending | 1 slice | None | S1 |
| 2 | R — Issued connection ID ownership | [R1](2026-12-12-issued-cid-routes-plan.md#r1--select-issued-routes-for-each-transport) | pending | 1 slice | None | R1 |
| 3 | P — Short-header packet construction | [P1](2026-12-12-short-header-retry-plan.md#p1--share-the-single-retry-after-a-datagram-discard) | pending | 1 slice | None | P1 |

The sequence is the operator’s priority. There are no technical blocking edges. S1, R1 and P1 can proceed independently in separate worktrees. S1 finishes stream feedback, R1 derives incoming route membership for locally issued IDs and P1 handles outgoing packets using peer-issued IDs. None requires the ECN target interface or a change from another track. Give S1 priority for repeated maintenance across three handlers, R1 for cross-connection cleanup consequences and P1 last for its per-packet sensitivity. A change in one area still calls for checking the current base before integrating another.

## Outcomes without a new track

| Direction to avoid | Reason | Revisit if |
| --- | --- | --- |
| Broader path-change coordinator | Creation, rebinding, applied switch and size-only reset have different publication points. Keep the existing R4 scope. | The same obligation still occurs at the same point in multiple transitions after R4. |
| Server PATH_RESPONSE consolidation | A queue scan must preserve a spare that sending may consume. The two paths still agree. | Eligibility or identity rules change. |
| Client writer switch extraction | One run loop owns different close ordering for draining and native writers. | Another caller needs the same ordering or the writer contract changes. |
| Incoming queue extraction | Admission, unread DATAGRAM capacity and shutdown still belong together under the [incoming queue decision](2026-10-20-architecture-decisions.md). | An accepted incoming lifetime change alters those obligations. |
| BBR loss abstraction | Sample membership, recovery authority and model eligibility differ. Preserve [draft-07](0009-opt-in-bbrv3.md) and leave [early Startup loss (#1817)](https://github.com/GridCastIO/quicquic-go/issues/1817) separate. | Sampling changes or another consumer needs ordered loss evidence. When touching it, characterize two losses in one report, with the first at the threshold and the second over it. |

## Binding rules

Each slice maps to one child issue, intended PR and OmniFocus task. Use the verified default-branch plan commit from the child with `$implement-architecture-slice`. Keep public behavior, single mutation owners, evidence limits and the [glossary](../../GLOSSARY.md) intact. Follow the shared review-loop and contract-closure protocols, [execution overlay](../REVIEW-LOOP.md) and [maintained-code conventions](../agents/conventions.md). After merge, record the dev-journal completion account and reconcile the issue and task pointers. Clear context between children.
