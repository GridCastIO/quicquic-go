# Issued connection ID ownership implementation plan

**December 12, 2026 · Accepted for implementation · Track R (2 of 3) in [A12-2026-12](2026-12-12-architecture-deepening-program.md).**

**Dependencies and scope.** No implementation prerequisite. Follow the [program order](2026-12-12-architecture-deepening-program.md#order-and-dependencies). This plan owns the current R1 contract. Audit history belongs in the publication discussion. No unresolved predecessor review or prior plan applies.

**Related decisions.** [Multipath Reno plan, R12, R13 and R14](2026-10-24-multipath-reno-plan.md) and [version-aware compatibility](0016-version-aware-compatibility.md).

## Goal

Give connIDGenerator one authoritative way to answer which locally issued connection IDs a transport holds for this connection. Preserve the two membership rules and project the result into the lists already consumed by transport operations.

## Current shape

Verified December 12, 2026. Source locations refer to the repository root.

- `conn_id_generator.go:205-210,248-289,388-426` captures holders at ordinary retirement, attaches a late transport to live IDs and removes retiring entries only from their holders. `conn_id_generator.go:291-321` duplicates this holder filter for two close variants.
- `connection.go:1373-1396` retires the original client destination alias before activation. `multipath_credit.go:118-119,377-391` moves pending retirements into path zero, shares the active map and clears it on final reclamation. `multipath_cids.go:278-310` keeps terminal entries and skips the duplicate active zero map in the extra list.
- `conn_id_generator.go:324-386` builds path-aware attach entries and flat close and detach lists separately. `connection.go:3310-3345` selects remote, immediate, path-aware or tuple close. Remote close uses ReplaceWithClosed even with multipath. Local path-aware close depends on admission.
- `multipath_migration.go:99-114,144-179` orders attachment and release. `transport.go:1199-1310,1397-1448,1465-1545` checks conflicts, serializes detach with close and captured resets, and retains closed ID lists through timer expiry.

## Decision

**Owner’s design adopted.** In the connection goroutine, derive membership from the generator’s current records at the point of use. For ordinary closes, compute the shared active IDs and any still-live alias once. Use a single per-runner selection for plain and tuple replacement with the retirement snapshot filter. Keep each retained result stable through expiry. Keep the existing holder-directed expiry and immediate removal paths, including removal of retiring IDs only on runners still attached.

For negotiated multipath, give the generator one enumeration of active and retained entries with their protocol path IDs. Use it for path-bound attachment and for the ID-only projections needed by detach, immediate removal and close, including the shared remote-close path. Select by the generator’s state independently of which close callback was chosen. Include active zero once. Keep path-zero activation, legacy fallback behavior, terminal retention, reclamation and the existing alias representation. Preserve the ordinary attach contract, including alias length handling. Compare membership and multiplicity without assuming Go map ordering.

Do not pass reusable scratch to a callback that outlives the call. Preserve tuple address and packet info, cached path response identity, own-runner selection, nil response and callback fallbacks. Preserve registration-before-publication, refusal, rollback and transport shutdown causes. A failed detach publishes nothing. After successful removal, forget the runner, release sender references and signal detachment last.

**Do not do this.** One universal list erases who held an ordinary retiring ID. Using that holder snapshot for multipath omits routes inherited later. Copying path zero into a second map conflicts with R12 reclamation. Moving selection into the transport would make it reconstruct generator state. Revisit each — none: rejected on merit.

**Non-goals.** No changes to issuance, collision retries, wire frames, peer tokens, route lifetime, transport locks, timer policy, path admission, packet emission or the lifetime of cached closes.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Temporary seam |
| --- | --- | --- | --- | --- |
| [R1](#r1--select-issued-routes-for-each-transport) | New | Select issued routes for each transport | None | None |

## Implementation slices

### R1 — Select issued routes for each transport

**Delivery and existing work.** Use the two private selection rules across the actual generator operations and inspect real handler maps through close or detachment. Remove the repeated ordinary filter and competing multipath inventories. This is new work against merged behavior. No open implementation, failed approach or partial change is carried forward. No blocker supplies a needed interface.

**Ownership.** connIDGenerator owns issued records, retirement membership and attached runners. packetHandlerMap owns installation, replacement and removal under its lock. connIDManager owns peer token facts. The path registry owns reference and release decisions, packet emission owns pending sender work, and the registry publishes successful detach.

**Authority and transition.** The change operates on existing, in-memory typed state. It grants no new persistent authority and needs no restart migration. It introduces no temporary representation, compatibility adapter, generic mutation path or second lifetime. No successor is needed to remove a seam.

**Blast radius.** A wrong list can remove another connection’s route, retain an obsolete one or direct traffic to the wrong path. The selection removes repeated membership decisions. Keep existing token handling and authority checks inside the transport, including explicit close or captured-reset veto and the read-failure distinction. No extra lock, mirrored registry, per-packet work, new timer scan or change to failure provenance. No public interface, wire or schema change. No identified effect remains untraced within this scope.

**Artifacts.** Runtime selection and ordering are shipped behavior. Existing ownership checks and lifecycle guards are required safety enforcement. Tests, fixture changes and diagnostics are verification aids. Plans, receipts, issues, journal and task pointers are traceability metadata. No maintained verification aid or evidence exception is approved.

**Representation contract.** Universal over valid generator and runner records produced by existing registration, retirement, activation and reclamation operations, including a separate connection legitimately using an identical ID on a later transport. Generator maps, path sets and retirement snapshots define membership. Transport admission validates target maps. No guarantee for arbitrary inconsistent map injection or wire decoding. This domain, its owners and the finite evidence below apply to both acceptance criteria. The examples exercise the guarantee without claiming exhaustive execution.

**Contract closure.** Cross-connection route loss and retained route resurrection are material. Late attachment, activation, close and final reclamation independently change which records are authoritative. The generator must select precisely the issued routes held on the target under the applicable regime. The existing transport remains the sole enforcer of map mutation. Rows use the representation and evidence budget of R1. Covered denotes inclusion in the planned checks. No guard mutation is required because the observations exercise the decisions directly.

| Semantic case | Expected disposition and enforcement owner | Evidence | Status |
| --- | --- | --- | --- |
| Ordinary live IDs and live alias | At ordinary attachment the transport validates local short-header CID widths and route occupancy. Check occupancy separately for the live Initial destination alias, which is exempt from that width check. On conflict or shutdown install nothing. Plain and tuple close replace the runner’s selected IDs, including any held alias, without rechecking widths. | AddConnRunner, original destination alias, registration rollback and shutdown cases | Covered |
| Ordinary retirement before late attachment | Holder filter protects the later incumbent through expiry, immediate removal, plain close and tuple close with or without tuple support. | Existing scoped cleanup plus tuple case below | Covered |
| Pending retirement moves to zero | Generator enumerates the retained ID with path zero for negotiated attachment even if its old runner snapshot omits the newcomer. | Late attachment case below | Covered |
| Active and retiring nonzero IDs, terminal path before reclamation | Generator includes path bindings for attachment and projects the same retained membership for close and detach. Transport admits routes and tokens together or refuses. | TestPathMigrationTargetRefusal route collision with a live incumbent, target transport and cached close tests | Covered |
| Zero reclaimed with survivor | Release clears the aliased map. Subsequent attachment, cleanup and close omit reclaimed IDs while preserving survivor routes. | Reclaimed zero case below | Covered |
| Outstanding references, queued sends, explicit close or captured reset | Registry waits for readiness. Transport veto leaves membership intact. A spared read failure permits removal. Detachment follows route and token removal. | Detach authority, cancellation and read-loss tests | Covered |

**Characterize first.** First extend `TestConnIDGeneratorScopesRetiringCleanupToOwningRunners` in `conn_id_generator_test.go:620-811` to invoke the tuple callback and inspect the late incumbent. Keep the existing plain close, immediate and expiry controls. At the real path attachment seam, carry a pre-activation retirement into zero, attach a compatible-length target late and observe the path binding and cleanup. Extend `TestPathCloseAfterZeroReclaimed` to inspect the final handler map after replacement for absence of the old ID and presence of the survivor. Count selected entries where map replacement masks duplication. Handler maps reveal over-removal that callback counts miss. Retain the existing detach and migration tests for synchronization that static lists cannot exercise.

**Dispatch context and slice audit.** R1, the cited generator and transport methods, the R12 zero-alias and R13 detach invariants, close selection and the named tests. Edits are confined to private generator selection and focused fixtures. Existing callers, transport and registry provide preservation checks, with no unmerged diff to absorb. Use only the current contract, linked invariants and any subsequent governing diff confined to this scope. The named private operation, affected callers and fixtures fit one implementation, review and verification context. Splitting by close callback would leave remote and tuple paths rebuilding the same list. Splitting by protocol would divide the common close selector whose actual input can be either regime, leaving the cross-mode selection and zero alias to be designed twice. One generator change covers those projections. Combining P1 would mix local route authority with peer destination selection. Revisit each — none: rejected on merit.

**Stop conditions.** Stop if correct selection requires new authoritative storage or a new transport interface, changes lock or detach ownership, widens token authority, alters path-zero reclamation, permits stale lists through expiry or requires addressing an unrelated lifecycle defect. If a new effect cannot be traced within the accepted scope, return it for a decision before expanding the change.

## Acceptance criteria

- [ ] The generator selects ordinary retiring IDs once per owning runner and derives path-bound and flat multipath lists from one inventory. The same ID on an unrelated late runner remains untouched.
- [ ] Active zero appears once, retained routes survive until the existing release point, and reclaimed zero stays absent. Attach refusal and detach veto preserve membership and token handling. The existing close callbacks and expiry behavior remain intact.

## Validation gates

Use one supported native host (macOS, Linux or FreeBSD) because the real path fixtures are build-tagged. Run `go test -count=1 -run '^Test(ConnIDGenerator|PacketHandlerMapShutdownAndOriginalDestCIDAlias|CIDPathClosedHandler|PathAdmissionTargetTransportRoutes|PathClose|PathZero(Retirement|CloseAfterRetirement)|PathDetachAuthority|PathFailure(ReadLossSpares|RetireAndDetach)|PathMigration(TargetRefusal|SharedTransport|CancellationReleasesAfterFence)|Multipath(IssuePathCIDs|PathCID|ActivationKeepsRunnerShutdownCause|Credit))' .` and the same selection with `-race` for transport, timer and detach handoffs. Inspect the generator calls for membership, snapshot lifetime and absence of extra scans.

**Evidence budget.** Reuse existing cases. One representative positive per behavior and one negative per distinct failure and enforcement owner suffice. Stop after the listed observations, source inspection and applicable [repository validation](../REVIEW-LOOP.md), including affected packages, vet, tidy, lint and hosted checks. No extra repetitions, platform matrix, mutations or timing campaign. One initial review and at most one ordinary replacement under the shared protocol.

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern, including artifact and representation decisions, semantic-family closure, review and verification history, scoped design-cost re-audit, approach stops, exact-head local certification, same-head hosted CI, diagnosis before reruns, merge, dev-journal and pointer reconciliation. AGENTS.md has no `Review-loop exception:` entries. Preserve [maintained-code conventions](../agents/conventions.md) and frozen evidence. Keep later receipts and superseded findings in the review discussion.
