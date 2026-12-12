# Stream acknowledgments implementation plan

**December 12, 2026 · Accepted for implementation · Track S (1 of 3) in [A12-2026-12](2026-12-12-architecture-deepening-program.md).**

**Dependencies and scope.** No implementation prerequisite. Follow the [program order](2026-12-12-architecture-deepening-program.md#order-and-dependencies). This plan owns the current S1 contract. Audit history belongs in the publication discussion. No unresolved predecessor review or prior plan applies.

**Related decisions.** [Version-aware compatibility](0016-version-aware-compatibility.md) and the [reliable stream prefix](../../GLOSSARY.md).

## Goal

Let each handler decide what happened to its frame. Give SendStream one private operation that completes the locked bookkeeping and delivers the results. A change to observer ordering then has one place to review.

## Current shape

Verified December 12, 2026. Source locations refer to the repository root.

- `send_stream.go:1026-1064` saves offset, length and FIN before returning the pooled frame. Only this feedback branch updates clean FIN. Discarded suffix loss at `send_stream.go:1066-1127` and current reset acknowledgment at `send_stream.go:1133-1163` repeat its last steps. Other losses requeue data or a reset.
- `send_stream_ack.go:195-314` distinguishes a written offset, terminal drain, clean FIN and an acknowledged reset. `send_stream_ack.go:374-386,393-455,492-565` delivers results and resolves the race between cancellation and a claimed waiter. Observing a reset may itself allow completion.
- `send_stream.go:599-624` claims send completion once. `stream.go:278-282` joins both directions before reporting bidirectional stream completion. A drain callback can run before that join.

## Decision

**Owner’s design adopted.** Use a private SendStream operation whose name and contract explicitly require the mutex held on entry and release it before return. Enter after the branch-specific work. Update reset acknowledgment, claim new completion once, and collect satisfied waiters when ack state exists, in that order under the mutex. Unlock once. Deliver the collected notifications in their existing order, then report the completion claimed by this invocation. This orders calls, not the scheduling of awakened goroutines. Preserve the separate path where observing cancellation enables a later claim.

Keep clean FIN detection, reset-frame flags, outstanding and reliable counts, underflow checks, standalone FIN, early returns and frame recycling with the respective handlers. Never read a pooled frame after return. Keep crossing-frame truncation, retransmission and its empty-to-nonempty wake-up outside this operation. Keep waiter allocation lazy and record the lock handoff where a reader can see it.

**Do not do this.** A generic event dispatcher or common ACK/loss reducer couples incompatible frame lifetimes and leaves the caller to sequence actions. A common terminal predicate would let drain or credit move too early. Sharing count arithmetic alone would leave the repeated finish intact. Revisit each — none: rejected on merit.

**Non-goals.** No new stream fields, changes to waiter results, cancellation rules, prefix negotiation, flow control, HTTP/3 shutdown, stream registration, public interfaces or wire formats.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Temporary seam |
| --- | --- | --- | --- | --- |
| [S1](#s1--share-send-stream-feedback-completion) | New | Share send stream feedback completion | None | None |

## Implementation slices

### S1 — Share send stream feedback completion

**Delivery and existing work.** Route precisely the three surviving feedback branches through the operation. Use the existing stream and HTTP/3 observers to check that their distinct milestones survive. This is new work against merged behavior. No open implementation, failed approach or partial change is carried forward. No blocker supplies a needed interface.

**Ownership.** SendStream guards acknowledgment flags, counters, waiters and the send completion claim with its mutex. Frame handlers retain frame disposal or requeue. Stream retains the two-sided join and the sender retains credit release. Consumers observe results after unlock.

**Authority and transition.** The change operates on existing, in-memory typed state. It grants no new persistent authority and needs no restart migration. It introduces no temporary representation, compatibility adapter, generic mutation path or second lifetime. No successor is needed to remove a seam.

**Blast radius.** The change removes two copies of the final sequence and adds a lock-release precondition to one private call. A callback under lock can deadlock. A second claim can release credit twice. Preserve no-waiter storage and allocations, errors on reset or shutdown and callbacks outside the lock. No new goroutine, synchronization primitive, dependencies or actor privileges. No public interface, wire or schema change. No identified effect remains untraced within this scope.

**Artifacts.** Runtime selection and ordering are shipped behavior. Existing ownership checks and lifecycle guards are required safety enforcement. Tests, fixture changes and diagnostics are verification aids. Plans, receipts, issues, journal and task pointers are traceability metadata. No maintained verification aid or evidence exception is approved.

**Representation contract.** Universal within the reachable typed SendStream feedback states for the three handlers, including concurrent application waiters, cancellation and shutdown. The frame handlers and mutex-protected SendStream fields define valid inputs. The contract excludes synthetic double delivery of one pooled frame and malformed wire traffic. Packet parsing is unchanged. This domain, its owners and the finite evidence below apply to both acceptance criteria. The examples exercise the guarantee without claiming exhaustive execution.

**Contract closure.** Losing or duplicating a completion can strand a waiter or corrupt stream lifetime. Feedback can end through three handlers while a different goroutine cancels a wait. The shared finish must take one snapshot under lock, notify outside it and report only its own claim. All rows below use the stated representation, artifact classes and evidence limit. Covered denotes inclusion in the planned checks. No guard mutation is required because the observations exercise the decisions directly.

| Semantic case | Expected disposition and enforcement owner | Evidence | Status |
| --- | --- | --- | --- |
| Data ACK including standalone FIN | Only the data handler updates clean FIN before the finish. No clean result for a conflicting truncated prefix. | FIN waiter and reliable reset after close tests | Covered |
| Partial reset with data still in flight | SendStream requires the current reset and reliable prefix for the reset result. A written-offset waiter gets the reset error. Terminal drain still waits for the suffix. | Combined test below and written waiter tests | Covered |
| Last discarded suffix loss or suffix ACK | Handler recycles the frame. Finish releases the drain callback and any newly claimed completion once. | Combined test and existing data ACK cases | Covered |
| Reliable or crossing loss, reset loss | Handler truncates or requeues as applicable. No early success or extra wake-up. | Reset retransmission and FIN loss tests | Covered |
| Plain cancellation, obsolete reset or shutdown | Preserve branch-specific rejection and shutdown error precedence. If cancellation cannot remove a registered FIN waiter because its result was claimed, WaitFINAckedV1 takes that result. A written-offset waiter whose select takes cancellation returns ctx.Err() even if its result was collected. | Existing FIN, written and terminal waiter tests | Covered |
| Other direction still live or cancellation unobserved | Leave credit to the existing completion checks even after a waiter resolves. | Bidirectional stream and HTTP/3 shutdown tests | Covered |

**Characterize first.** First extend the reliable-prefix case at `send_stream_ack_test.go:961-1009` with a terminal callback on the same stream and a counting sender. Use the existing controlled scheduler. Acknowledge the reset, then the prefix with an outstanding suffix. Assert the reset state and original error while the callback stays pending. Finish the receive side while the suffix remains outstanding. Lose the suffix, verify the callback can acquire the stream lock and observe that outer completion has yet to fire, then assert one outer completion. Use the existing stream completion cases for the opposite order. Retain the existing separate FIN, cancellation and stale reset cases. The handler test observes ordering that a loopback peer cannot. The HTTP/3 cases check the consumer, not pooled-frame safety. Inspect recycling directly.

**Dispatch context and slice audit.** This S1 contract and its cited ranges, the waiter and reset tests, Stream completion and the named HTTP/3 cases. Only the three feedback exits and their local test fixture need editing. No historical plan or cross-track diff is needed. Use only the current contract, linked invariants and any subsequent governing diff confined to this scope. The named private operation, affected callers and fixtures fit one implementation, review and verification context. A data-only extraction would leave reset and suffix copies deciding the same finish and would not establish the common lock contract. Folding in R1 would join unrelated route authority and stream lifetime. Revisit both — none: rejected on merit.

**Stop conditions.** Stop if the finish needs new stream state, changes the credit owner or waiter result, permits reentrant execution under lock, adds ordinary-path allocations or requires changing the public or HTTP/3 contract. If a new effect cannot be traced within the accepted scope, return it for a decision before expanding the change.

## Acceptance criteria

- [ ] The data ACK, discarded suffix loss and current reset ACK each use the same ordered finish after their own bookkeeping. No copies of waiter delivery or completion reporting remain in those exits.
- [ ] Clean FIN, confirmed reset with its error, terminal drain and credit retain their distinct conditions. Cancellation, shutdown, requeue and pooled-frame behavior remain intact.

## Validation gates

Run `go test -count=1 -run '^Test(SendStream|StreamCompletion|StreamBlockedWriteResetReturnsCredit|ServerOptInShutdown(HoldsUntilResponseFinAcked|ClosesDrainedNonClosingPeer|WaitsForHijackedStream))' . ./http3` and the same selection with `-race` for waiter and consumer handoffs. Compare `go test -run '^$' -bench '^BenchmarkSendStreamWritePopAck$' -benchmem .` on base and candidate for allocation changes. Use the existing layout test. No throughput claim.

**Evidence budget.** Reuse existing cases. One representative positive per behavior and one negative per distinct failure and enforcement owner suffice. Stop after the listed observations, source inspection and applicable [repository validation](../REVIEW-LOOP.md), including affected packages, vet, tidy, lint and hosted checks. No extra repetitions, platform matrix, mutations or timing campaign. One initial review and at most one ordinary replacement under the shared protocol.

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern, including artifact and representation decisions, semantic-family closure, review and verification history, scoped design-cost re-audit, approach stops, exact-head local certification, same-head hosted CI, diagnosis before reruns, merge, dev-journal and pointer reconciliation. AGENTS.md has no `Review-loop exception:` entries. Preserve [maintained-code conventions](../agents/conventions.md) and frozen evidence. Keep later receipts and superseded findings in the review discussion.
