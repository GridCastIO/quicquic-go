# HTTP/3 final response HEADERS implementation plan

**Track H.** Accepted small cleanup. [Program index](2026-12-02-architecture-deepening-program.md) · [Audit](../audits/2026-12-02-architecture-handoff.md) · [Response completion plan](2026-09-13-http3-response-completion-plan.md)

## Current shape and decision

[The frame writer](../../http3/response_writer.go#L247) commits trailer declarations when final HEADERS are fully accepted. [Its final-response caller](../../http3/response_writer.go#L175) uses a boolean to mark the same HEADERS accepted. Commit both facts at the response writer's full final HEADERS acceptance point. Delete the internal acceptance boolean from the caller handoff. Preserve error identity and progress when a full write also returns a deadline, the retry at zero bytes, the existing partial-write reset, informational HEADERS behavior, and qlog timing.

**Owner’s design.** The existing response writer commits both facts from one successful full frame acceptance, with no extra representation. **Rejected alternatives — do not do this.** A generic frame writer couples handler writes, finalization, and client upload policy. Revisit only if a concrete cross-role change establishes a shared obligation. Combining declaration selection with a later trailer write changes which headers are authoritative. Rejected on merit.

**Non-goals.** DATA accounting, trailer serialization changes, client upload and TryWriteAll, body buffering, handler-return reset policy, qlog changes, and new public behavior.

## Slice graph

| Slice | Disposition | Delivers | Blocked by |
| --- | --- | --- | --- |
| H1 | New | Commit accepted final headers and trailer declarations together | None |

### H1 — Commit final response HEADERS acceptance in one place

**What it delivers and existing work.** One full-acceptance commit in the existing response writer. Retain the behavior landed in [PR #1669](https://github.com/GridCastIO/quicquic-go/pull/1669). No active implementation or blocker.

**Ownership, authority and transition.** The response writer owns final response header acceptance and the accepted trailer declaration set. Stream owns interrupted-frame aborts. Existing server request cleanup and send disposition still apply. No persisted authority, extra state or adapter.

**Blast radius and artifact class.** Private writeHeader producer, its final and informational callers, and focused tests. Full acceptance with a returned error remains an acceptance. Initial HTTP headers and trailer selection use existing HTTP and QPACK representations. Preserve log timing, header buffering and the existing public behavior. Runtime is shipped behavior, existing tests are verification aids, and planning records are traceability metadata. No global state, concurrency design, external schema, dependency, security authority, or added copy or I/O.

**Representation, closure and evidence.** Typed response statuses and headers passed through existing responseWriter and QPACK encoding. Acceptance is the underlying writer accepting the complete frame. Co-commit is a source-level invariant in this private path. Example-level tests distinguish informational headers, fully accepted final HEADERS with and without a deadline, and zero or partial progress. Ordinary focused tests cover the material states, so contract closure is not triggered. No new test harness or extra platform campaign.

**TDD, acceptance and validation.** Run the existing [HEADERS deadline tests](../../http3/response_writer_write_deadline_test.go#L497) and [trailer declaration tests](../../http3/response_writer_write_deadline_test.go#L1147) as characterization first. Accept when only the fully accepted final response frame commits both facts, and caller code no longer carries the boolean. Same test cases and real-stream trailer coverage survive. Use `go test ./http3 -run 'TestResponseWriter(WriteDeadlineHeadersFrame|TrailerDeclarationScope|TrailerDeclarationScopeRealStream|FinishResponseDeadlineDisposition)$'` and package certification.

**Dispatch context and audit.** Provide H1, responseWriter call sites, the tests above and the accepted completion plan. An encoding-only slice would not settle the handoff. Merging with shutdown or a generic writer brings in independent policy. Both rejected on merit. Stop if the change would require moving stream teardown, redefining retry or accepting a wire-visible behavior change.

## Acceptance criteria

- H1 commits header-written state and trailer declarations together at full final HEADERS acceptance, including full acceptance accompanied by a deadline.
- The internal boolean return disappears. Informational, zero-progress and partial-progress writes retain the outcomes covered by the existing tests.

## Operating discipline

Use the shared review-loop and contract-closure baselines supplied by `$implement-architecture-slice` and the [repository execution overlay](../REVIEW-LOOP.md). One fully briefed initial review and at most one replacement. Diagnose failure before reruns. Use same-head hosted evidence, squash merge, journal and pointer updates as directed by the overlay.
