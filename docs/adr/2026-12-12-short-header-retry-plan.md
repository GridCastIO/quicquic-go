# Short-header packet construction implementation plan

**December 12, 2026 · Accepted for implementation · Track P (3 of 3) in [A12-2026-12](2026-12-12-architecture-deepening-program.md).**

**Dependencies and scope.** No implementation prerequisite. Follow the [program order](2026-12-12-architecture-deepening-program.md#order-and-dependencies). This plan owns the current P1 contract. Audit history belongs in the publication discussion. No unresolved predecessor review or prior plan applies.

**Related decisions.** [ADR 0004](0004-packet-emission-ownership.md), [packet emission plan](2026-09-07-packet-emission-plan.md) and [version-aware compatibility](0016-version-aware-compatibility.md).

## Goal

Let packetPacker make one decision about the exceptional early commitment of a peer-issued destination connection ID (CID) after discarding an oversized DATAGRAM. A caller still chooses when an ordinary packet is ready for serialization.

## Current shape

Verified December 12, 2026. Source locations refer to the repository root.

- `packet_packer.go:483-501,520-556,709-745,753-798,1181-1226` repeats the discard and retry across the 1-RTT part of a coalesced send, ordinary append, ordinary native preparation and a probe timeout (PTO). `packet_emission.go:976-993` tries a probe before requiring fallback.
- `packet_packer.go:687-707` peeks the route and packet number source. For ordinary path zero, `conn_id_manager.go:290-315,443-469` distinguishes a read from rotating, queuing retirement where applicable, arming the token and notifying the size-limit owner. A supplied route has a fixed ID.
- `datagram_queue.go:276-312` can report both a discard and a fitting follower. `packet_packer.go:911-970,1014-1025` accounts for earlier frames, ACKs, holds and the remaining capacity. `packet_packer.go:593-657,773-779` keeps DATAGRAM-only removal and room queries distinct.
- `internal/handshake/updatable_aead.go:399-410` can advance keys on a phase read. `packet_emission_prepared_test.go:19-51` compares prepared bytes without exercising rotating IDs.

## Decision

**Owner’s design adopted.** Share a synchronous private packetPacker operation for 1-RTT application payload selection, including the one exceptional retry. Use the existing peeked identity and number width, route and acknowledgment carrier, usable size, sealer, time, version and borrowed stream storage. Derive discard permission and ACK constraints from the actual send purpose, earlier occupancy and reservation. Keep the existing queue’s final eligibility checks. Do not require four callers to construct a new combination of switches. Keep the decision about guaranteed fallback explicit.

If and only if the first payload is empty, a DATAGRAM was actually discarded, a rotation was pending and no fallback is guaranteed, commit the ID once and compose again with discard disabled. Reuse the same capacity, number, identity sizing and storage. The new retirement may now supply work. An empty retry remains empty and the completed rotation stands. No loop or second Get. Return the existing payload with the selected ID and its commitment state local to this attempt. Preserve each caller’s empty return convention and error path.

At the original serialization point resolve a still-pending ID once for a nonempty packet. A route supplied by the caller keeps its CID. Preserve the borrowed invariant at `packet_packer.go:696-706` that ordinary composition on the connection goroutine cannot change the manager’s peeked choice. Document that reliance beside the operation. Keep the early key-phase reads for coalescing and PTO, the later reads for ordinary and native sends, and native sealer observation, reservation and protection order. Keep packet-number consumption, sealing, registration and buffer release in place.

**Do not do this.** A boolean predicate alone leaves four commit and recompose sequences. A universal draft or callback pipeline adds per-packet lifetime obligations and risks committing before preceding writes succeed. Combining DATAGRAM-only extraction with the retry would break conditional queue removal. Packaging the adjacent flags without deriving policy adds no ownership. Revisit each — none: rejected on merit.

**Non-goals.** No change to 0-RTT, long-header construction, fixed probes, PING-only or close packets, admission policy, queue scan limits, crypto, recovery or wire format. Do not redesign packet emission or generalize packing modes.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Temporary seam |
| --- | --- | --- | --- | --- |
| [P1](#p1--share-the-single-retry-after-a-datagram-discard) | New | Share the single retry after a DATAGRAM discard | None | None |

## Implementation slices

### P1 — Share the single retry after a DATAGRAM discard

**Delivery and existing work.** Remove the four copies of the exceptional transition. Preserve separate normal commit points, native storage, coalescing, ACK Frequency and probe fallback through the existing packer and emission callers. This is new work against merged behavior. No open implementation, failed approach or partial change is carried forward. No blocker supplies a needed interface.

**Ownership.** packetPacker owns composition and the one retry on the connection goroutine. connIDManager owns destination selection and rotation. Its existing change callback updates DATAGRAM admission. The queue owns bounded removal. Each packet-number space, sealer and packet emission retain their current consumption, protection, registration and handoff duties.

**Authority and transition.** The change operates on existing, in-memory typed state. It grants no new persistent authority and needs no restart migration. It introduces no temporary representation, compatibility adapter, generic mutation path or second lifetime. No successor is needed to remove a seam.

**Blast radius.** Premature commitment spends a spare, changes token and admission state, and can retire a working ID. A missed commit can strand queued control work. Centralizing the retry removes four-way coordination. Retain the existing per-carrier PING count, exact packet budgets, frame order, one preparation and no new heap-backed draft or per-packet allocation. No new callback, goroutine, key owner or dependency. No public interface, wire or schema change. No identified effect remains untraced within this scope.

**Artifacts.** Runtime selection and ordering are shipped behavior. Existing ownership checks and lifecycle guards are required safety enforcement. Tests, fixture changes and diagnostics are verification aids. Plans, receipts, issues, journal and task pointers are traceability metadata. No maintained verification aid or evidence exception is approved.

**Representation contract.** Universal within the four typed 1-RTT packing paths and reachable route, queue, capacity and probe states. packetPacker owns the composition result, including actual discard, and the manager owns the peeked rotation decision. Existing wire and sealer interfaces supply lengths. No claim about arbitrary malformed frames, concurrent mutation of connection-owned identity or other packet kinds. This domain, its owners and the finite evidence below apply to both acceptance criteria. The examples exercise the guarantee without claiming exhaustive execution.

**Contract closure.** The irreversible rotation and queue consumption depend on independently reachable payload, fallback and carrier states. packetPacker must commit early only on the stated conjunction and retry once without discarding again. The table covers the behaviorally different cases within P1’s representation and evidence budget. Covered denotes inclusion in the planned checks. No guard mutation is required because the observations exercise the decisions directly.

| Semantic case | Expected disposition and enforcement owner | Evidence | Status |
| --- | --- | --- | --- |
| Truly empty, held or ACK-only with no ACK | Selection leaves the ID available. No retirement, token activation or consumed number for the empty attempt. | Empty-pack tests | Covered |
| Payload present, including fitting follower after discard | Use it directly. Existing caller commits once at its normal point. | Exact fit and follower tests | Covered |
| Empty discard with pending rotation and optional send | Shared selection commits once and retries without discard. Preserve the rotation if no retirement can be packed. Without rotation there is no retry. | Real-manager case and empty retry control below | Covered |
| Coalesced residual space or earlier write failure | Earlier occupancy forbids discard. Ordinary commit waits for aggregate size validation and preceding successful long-header appends. | Coalesced controls and call order | Covered |
| Optional or required PTO | Reserve IMMEDIATE_ACK space and disallow discard when ACK Frequency is active. Guaranteed fallback bypasses retry. Keep PING or IMMEDIATE_ACK and carrier counters local. | PTO and ACK Frequency cases | Covered |
| Fixed route or native ordinary preparation | Keep path context and number space. Native uses the same borrowed stream storage through retry and existing failure cleanup. | Fixed-route control, prepared bytes and seal refusal | Covered |
| DATAGRAM-only removal and room query | Keep conditional pop and non-consuming sizing outside the new operation. | Existing non-fit and queue controls | Explicit non-goal |

**Characterize first.** First extend the ordinary rotation case at `datagram_admission_test.go:1851-1950` with the real manager and framer. Use the 4-to-20-byte ID change and 1,163-byte DATAGRAM for prepared ordinary, standalone coalesced 1-RTT and optional PTO. Check one Get, one number consumed on successful emission, the longer ID, retirement of sequence zero and the updated admission limit. Include a fitting follower control. Use a tracking source for an empty retry, a fixed route, a preceding coalesced packet whose append fails before normal commitment of an otherwise nonempty 1-RTT payload, and the guaranteed probe fallback where existing fixtures lack those distinctions. Verify that no second discard or commit occurs. Preserve the existing empty-pack, no-rotation, ACK Frequency and prepared failure tests. Mocks expose timing but cannot establish admission updates. Inspect actual frames and callback state with the real manager.

**Dispatch context and slice audit.** P1, ADR 0004 ownership, the cited packer branches and immediate queue, manager, sealer and emission interfaces plus the named fixtures. Only one private composition decision and its call sites change. Exclude the rest of emission and the historical qualification campaigns. Use only the current contract, linked invariants and any subsequent governing diff confined to this scope. The named private operation, affected callers and fixtures fit one implementation, review and verification context. Ordinary plus prepared alone would leave coalescing and PTO independently owning the same irreversible exception. Splitting tests from the transition would lose the real-manager evidence for the exceptional cases at merge. R1 selects unrelated incoming routes and has no shared mutation owner. Revisit each — none: rejected on merit.

**Stop conditions.** Stop if the peek guarantee fails, a second packet representation or new asynchronous handoff is required, the normal commit or key-phase timing moves, native storage escapes, the ordinary path gains allocations, or evidence requires changing protection, queue admission or registration. If a new effect cannot be traced within the accepted scope, return it for a decision before expanding the change.

## Acceptance criteria

- [ ] One private selection operation owns the exceptional commit and bounded retry across the four 1-RTT paths. An empty attempt without the exception cannot spend a spare. A fitting follower suppresses retry.
- [ ] Preserve normal CID commitment, carrier identity, packet-number use, storage, key phase, coalesced failure ordering, PTO fallback, queue ownership and actual emitted frames under the stated cases.

## Validation gates

Run `go test -count=1 -run '^Test(PacketPacker|DatagramAdmission|DatagramQueue|Prepared|Pack(Coalesced|1RTTProbe|PTOProbe|PostHandshake|Datagram)|AckFrequencyPacks|NativeOrdinaryRetries|NativeSoftwareReservation|EmissionPTO|EmissionOversized)' .` and `go test -race -count=1 -run '^Test(DatagramQueue|DatagramAdmission|PreparedEmission|PackDatagramOwnership)' .` for queue and preparation handoffs. Inspect allocation escape changes for the modified path with `go test -run '^$' -gcflags=-m .` against the base. Preserve ADR 0004 constraints without launching a throughput campaign.

**Evidence budget.** Reuse existing cases. One representative positive per behavior and one negative per distinct failure and enforcement owner suffice. Stop after the listed observations, source inspection and applicable [repository validation](../REVIEW-LOOP.md), including affected packages, vet, tidy, lint and hosted checks. No extra repetitions, platform matrix, mutations or timing campaign. One initial review and at most one ordinary replacement under the shared protocol.

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern, including artifact and representation decisions, semantic-family closure, review and verification history, scoped design-cost re-audit, approach stops, exact-head local certification, same-head hosted CI, diagnosis before reruns, merge, dev-journal and pointer reconciliation. AGENTS.md has no `Review-loop exception:` entries. Preserve [maintained-code conventions](../agents/conventions.md) and frozen evidence. Keep later receipts and superseded findings in the review discussion.
