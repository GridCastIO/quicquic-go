# Protocol library testing contracts implementation plan

**Accepted · 2026-12-14 · Track 3 of 4 · Implementation pending** · [Program index](2026-12-14-testing-reliability-program.md)

The slice graph names the prerequisites. The current decisions, slice boundaries and acceptance evidence govern. Audit history starts in the plan publication discussion. Keep execution receipts and later review history in the corresponding change discussions.

## Goal

Check the portability of the shared testing standard against a library with virtual time, real transport boundaries and legitimate random inputs.

## Current shape verified on 2026-12-14

`AGENTS.md:15–21` routes maintenance to `docs/agents/conventions.md:5–11,79–85`, distinguishing decisions from observations and preserving frozen evidence. `docs/agents/packet-loss-ci.md:5–21` and `integrationtests/self/handshake_drop_test.go:249–282` distinguish scheduled loss from opt-in stress. `internal/utils/rand_test.go:17–41` and `docs/agents/rng-conversion-402.md:3–9` distinguish per-value checks from conversion examples. `cid_path_routing_test.go:161–176` advances virtual time past a closed handler’s lifetime and waits for expiry. `docs/REVIEW-LOOP.md:5–9` records native checks.

## Decision

Apply the standard independently and then compare the safe application lessons. Preserve real packet construction, worker joins, interoperability and the existing evidence archive. Extend the maintained conventions at their existing entry point. A useful pilot can confirm a practice without finding a defect.

**Rejected directions.** Do not migrate CI, alter random stress selection, reschedule protocol timers, edit frozen evidence or add a blanket sleep or randomness rule. Revisit only if the operator explicitly changes the accepted scope. The slice audit below records why alternative boundaries would weaken independent delivery.

## Slice graph

| Slice | Delivery | Blocked by | Disposition | Temporary seam removed |
| --- | --- | --- | --- | --- |
| L1 | Make protocol test evidence discoverable in maintained conventions | A1 | New | None |

## Implementation slices

### Slice L1 — Make protocol test evidence discoverable in maintained conventions

**Blocked by** A1. **Existing work** — New slice. Retain the current source and guardrails described above. No unmerged dependency.

**Outcome.** Trace test design, review and diagnosis from the repository instructions. Add a targeted navigation pointer if needed and link the applicable contracts from the maintained test-helper conventions. Explain why controlled sleeps, real UDP/TLS and per-draw checks can be required, while random network schedules may have valid unsuccessful outcomes. Distinguish accepted requirements, tooling and examples. Refer to existing authorities rather than reproducing their inventories.

Use the revised shared handoff and review roles. Record in review history which application lessons transferred, which depend on local guarantees and which instructions generated noise. Accept only public-safe observations supplied through the coordinator. Retain a reasoned no-change result for effective checks. Report any unrelated fixture repair separately.

**Single owner and authority.** `docs/agents/conventions.md` owns navigation to local test practice. Existing test-specific contracts retain their semantics. No new persisted authority, constructor, restart path or destructive consumer. No temporary adapter, second writer or duplicate representation remains.

**Blast radius.** Only maintained guidance and its discovery path change. Preserve opt-in semantics, archived bytes, virtual time, real integration and stochastic tests. No Go, pipeline or upstream changes. No interface or runtime changes beyond this scope. Untraced effects are limited to downstream forks and host-specific agent behaviour outside the examples. Stop if either becomes necessary for acceptance.

**Artifacts and representation.** Guidance and navigation are process metadata. Existing tests remain verification aids. The owner above interprets the named Markdown instructions and cited repository cases. The guarantee is example-level. Walkthroughs are temporary verification aids with no maintained blocking exception. Contract closure is not triggered. Focused examples cover the named decisions without changing operational authority or a material safety invariant.

**First evidence and limit.** First trace whether an author can find the distinction between a random schedule and a range assertion. After the change, walk one mandatory loss schedule, opt-in branch, bounded random draw and controlled sleep. Reject treating every permitted loss sequence as a guaranteed success. Trace the R1 selection rule. A hypothetical fixture change includes Test Reliability and a prose correction unrelated to test evidence omits it. Check links and unchanged archived paths. No statistical or live network claims. Stop with one observation per named case and the checks below. No mutation, timing sweep, repeated trials or extra platform matrix.

**Fresh context.** The named maintained sections, linked test ranges, the coordinator’s sanitized application conclusion and pointers to the merged R1 selection and R2 handoff sections. Verify the pilot host loads those shared instructions. A1 remains the immediate prerequisite. No historical archive ingestion. Supply this heading, the track decision, acceptance and operating sections, applicable repository rules and index row. No unresolved review history. Include only a governing diff for changed assumptions. The finite cases leave room for review fixes in one fresh context.

**Slice decision audit.** Adopt the owner’s design above to avoid a second policy owner. Do not split or merge further. Splitting by random source would lose the comparison that distinguishes trustworthy assertions. Combining with a reusable skill would commit to rules before testing portability. A1 supplies the first real adoption result needed for that comparison. Revisit these alternatives — none: rejected on merit.

**Stop conditions.** Stop on a contradictory source guarantee, changed ownership, expanded evidence requirement or loss of the one-change boundary. Use the invoking workflow’s decision path.

## Acceptance criteria

- [ ] L1 delivers “Make protocol test evidence discoverable in maintained conventions” through the named owner and passes the positive and negative examples in its slice.
- [ ] Preserve the specified existing guarantees and exclusions. Confirm the final diff introduces no extra approval, runtime setting, validation gate or new authority outside the slice.
- [ ] Update the local index and slice status for the predicted merged outcome. Cross-repository readiness requires verified closure and a live blocker check in the private program record.

## Validation gates

Before review, record the first characterization and the focused examples for this slice. Exercise affected examples again for accepted corrections. Check changed file links, unchanged frozen paths and `git diff --check <base>...HEAD` on the clean pushed docs candidate per the [repository overlay](../REVIEW-LOOP.md). Require applicable hosted checks. Do not change Go or CI.

## Operating discipline

Use the shared [review loop](https://github.com/the-sarge/skills/blob/main/_shared/REVIEW-LOOP.md), [contract closure](https://github.com/the-sarge/skills/blob/main/_shared/CONTRACT-CLOSURE.md) and [design cost](https://github.com/the-sarge/skills/blob/main/_shared/DESIGN-COST.md) through `$implement-architecture-slice`. No `Review-loop exception:` in this repository. Their representation and artifact gates, semantic family and verification-aware approach stops, one review plus at most one ordinary replacement, timing and evidence limits, exact-head certification, live merge path, diagnosis before reruns, journal and pointer-based tracking govern. Use the current slice and its declared evidence ceiling.
