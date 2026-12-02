# HTTP/3 shutdown serving result implementation plan

**Track S.** Accepted design. [Program index](2026-12-02-architecture-deepening-program.md) · [Audit](../audits/2026-12-02-architecture-handoff.md) · [Server admission plan](2026-09-13-http3-server-admission-plan.md) · [ADR 0017](0017-drain-complete-receive-streams-on-remote-close.md)

## Current shape and decision

[The serving loop](../../http3/server.go#L824) arbitrates drained close against escalation under the same Server mutex that publishes escalation. It records a provisional return error and a flag to use a different result. [After joining workers](../../http3/server.go#L1013), it can override that result using a terminal error from the background unidirectional accept. This gives one serving outcome more than one interpretation point. A caller-provided QUIC context can already be canceled while transport is live, and the context cancellation value can also be a real socket failure. [QUIC accept](../../streams_map_incoming.go#L72) and [QUIC close](../../connection.go#L2705) expose different evidence.

Keep one private serving-result decision after the existing joins. During servicing, record the relevant facts where observed, including whether the drained close actually initiated, the exit action of the accept loop, and the available transport outcomes. Use the existing unidirectional accept result in its present roles. Derive the final error or success in one place and delete provisional public-error mapping and post-join override. The decision about initiating a close and the later mapping of the serving return value are distinct operations. Preserve the same Server mutex linearization, out-of-lock QUIC close, authority during setup, and existing join and idle-timer ordering.

**Rejected alternatives — do not do this.** Moving just the final if-statements leaves provisional error policy duplicated. A general shutdown coordinator would inherit existing independent obligations for admission, idle, GOAWAY and stream accounting. Both rejected on merit. A native terminal-result interface has potential leverage, but must prove equivalent result provenance and completion timing. Revisit if a separate QUIC contract is accepted.

**Owner’s design.** Adopt one outcome interpretation in the existing HTTP/3 serving context. Reuse the close initiator, tracker, and unidirectional accept, with zero new worker handoffs.

**Non-goals.** Server lifecycle extraction, raw-connection or listener ownership, admission or setup behavior, graceful entry changes, cutoff or tracking changes, receiver buffer lifetime, new idle predicate, qlog changes, timeout policy, and public QUIC or HTTP/3 interfaces.

## Slice graph

| Slice | Disposition | Delivers | Blocked by |
| --- | --- | --- | --- |
| S1 | New | One authoritative serving result after the existing join | None |

### S1 — Resolve the HTTP/3 shutdown serving result once

**What it delivers and existing work.** One outcome resolver inside serving. Reuse accepted stream-accept and teardown behavior from [PR #1650](https://github.com/GridCastIO/quicquic-go/pull/1650), [PR #1656](https://github.com/GridCastIO/quicquic-go/pull/1656), and [PR #1657](https://github.com/GridCastIO/quicquic-go/pull/1657). No active implementation PR or blocker.

**Ownership, authority and transition.** Existing Server mutex orders the drained and escalation close initiators. The QUIC stream maps publish transport termination. The joined serving goroutine owns its return decision. Setup and normal handler lifetimes retain their separate owners. No new persisted authority, provisional-error fallback, extra goroutine or temporary seam.

**Blast radius and artifact class.** `handleConn`'s serving exit and final error interpretation, plus bounded HTTP/3 tests. Preserve close attempts, GOAWAY, accept/reject and request worker effects, locks, joins, and idle stop as observable today. Specifically preserve normalization of an HTTP/3 clean application close to nil, the distinction between local escalation and observed socket cancellation, and the ordinary/default branch. Runtime is shipped behavior and tests are verification aids. Plans and pointers are traceability metadata. No external schema, new dependency, security authority or hot-path allocation requirement.

**Representation and contract closure.** Domain is admitted HTTP/3 serving connections in either shutdown mode with currently supported Go accept, context and QUIC terminal outcomes. Transport and context owners supply typed errors. One serving outcome decision is a source-level invariant within that domain. Competing outcomes across independent accept and close workers can otherwise return API-incompatible errors. The following cases bound the behavioral evidence. In the ordinary terminal-accept path, map the bidirectional accept error. An opt-in escalation exit uses the joined unidirectional accept error when a drained close already initiated. Both a successful queued accept and exact `context.Canceled` take that same escalation path. If local escalation initiates first, use the joined socket result only when both accept errors are exactly `context.Canceled`. A direct terminal bidirectional accept still supplies the result in its existing path even when a drained close already initiated. These are the existing priority rules at [accept classification](../../http3/server.go#L840), [escalation](../../http3/server.go#L899) and [joined resolution](../../http3/server.go#L1013). An error that only wraps context cancellation does not satisfy the equality rule.

| Semantic case | Preserved outcome or action | Terminating evidence and status |
| --- | --- | --- |
| A clean drained close appears as a terminal bidirectional accept | Map the reported clean HTTP/3 close to nil | Existing [close initiation](../../http3/server_shutdown_test.go#L2072) |
| Escalation exit observes a drained close already initiated after an exact accept cancellation or a successful queued accept | Use the joined transport result, which maps a clean close to nil. Permission to close does not count as initiation. A queued stream adds no request dispatch or rejection once escalation is observed | One focused cancellation characterization using the existing close-initiation barriers and the shared source branch for both inputs. Existing queued-accept coverage checks the no-dispatch rule |
| Local escalation wins, with accept cancellation or queued accept and no selected terminal result | Existing close and waits. Return `http.ErrServerClosed`, including when the joined accept reports our own clean close | Existing [close initiation](../../http3/server_shutdown_test.go#L2072), [queued accept](../../http3/server_shutdown_test.go#L2169) and accept-cancellation row in the terminal matrix |
| Peer closes cleanly or with an application error that wins | Clean application close maps to nil. Other peer application errors keep their remote flag, code and message | Existing native peer rows in [terminal matrix](../../http3/server_shutdown_terminal_test.go#L148) |
| Typed terminal transport error wins | Keep the typed error and its identity when returning it. The existing live-parent fixture waits for real teardown before final idle-timer stop | Existing injected accept-result row in [terminal matrix](../../http3/server_shutdown_terminal_test.go#L148) |
| Socket teardown reports the same cancellation value as the accept context | Exact cancellation from both accepts in the opt-in escalation case selects terminal socket cancellation rather than the local server sentinel | Existing live socket and HTTP accept cancellation controls in [terminal matrix](../../http3/server_shutdown_terminal_test.go#L148) |
| Connection parent cancels while QUIC lives | Allow accepted opt-in graceful entry and current terminal precedence | Existing [canceled parent](../../http3/server_shutdown_test.go#L2633) |
| Default mode, live setup failure and direct/raw ownership | Existing return and ownership decisions stay in their present modules | Existing [default serving and worker join](../../http3/server_lifecycle_test.go#L262), [default and opt-in GOAWAY](../../http3/server_shutdown_test.go#L1621), [setup test](../../http3/server_shutdown_test.go#L799) and [admission design](2026-09-13-http3-server-admission-plan.md) |

**Evidence budget, TDD and acceptance.** Characterize the matrix first. Add one row using the existing drain-first barriers, with the accept hook returning its canceled context error instead of asking the already closed bidirectional stream map. The actual unidirectional result reports the clean close. Assert serving returns nil, so a lost joined-result selection fails distinctly. Keep the existing close-order controls. Preserve observable serving return values and wire effects rather than current internal flags. The typed transport case injects the accept result to test mapping. The socket and peer cases supply native QUIC terminal evidence. One case per named outcome, current deterministic barriers and race detection. No new lifecycle harness, native matrix, mutation project or timing guarantee. Accept when the final serving result has one owner and the existing targeted tests plus the affected HTTP/3 package pass. Use `go test -race ./http3 -run 'TestServer(OptInShutdownCloseInitiation|OptInShutdownTerminalAcceptResult|OptInShutdownGracefulEntryWithCanceledConnParent|OptInCloseObservesCloseCtxAfterQueuedAccept|ServeQUICConnSetupOwnership|ShutdownSingleGoAwayOnStreamMapTeardown|CloseWaitsForManagedHandler)$'`.

**Dispatch context and audit.** Provide S1, serving loop and join, transport accept and close anchors, terminal/close-order tests, and governing admission plan. Splitting an extraction from the change would leave provisional result interpretation in place. Merging with the HEADERS cleanup would mix serving result and response acceptance. Both rejected on merit. Stop if the serving result cannot be derived without new transport evidence, an additional close attempt or wait, or a change in public error precedence or ownership.

## Acceptance criteria

- S1 resolves the serving result in one private decision after the existing joins, from observations made during serving and the joined QUIC terminal result.
- The close-order, terminal-result, queued-accept, canceled-parent and setup regressions retain their existing public outcomes. Close attempts, synchronization and worker joins preserve their existing ownership.

## Operating discipline

Use the shared review-loop and contract-closure baselines supplied by `$implement-architecture-slice` and the [repository execution overlay](../REVIEW-LOOP.md). One fully briefed initial review and at most one replacement. Diagnose failure before reruns. Use same-head hosted evidence, squash merge, journal and pointer updates as directed by the overlay.
