# Linux ARM64 staged executable implementation plan

**Track A.** Accepted small cleanup. [Program index](2026-12-02-architecture-deepening-program.md) · [Audit](../audits/2026-12-02-architecture-handoff.md) · [Linux ARM64 plan](2026-11-19-linux-arm64-multipath-implementation-plan.md) · [Q1 execution protocol](2026-11-30-linux-arm64-multipath-q1-protocol.md)

## Current shape and decision

[The verifier](../../interop/multipath/ordinary_cost.py#L1787) selects the staged rebuild path and verifies the bytes and source identity. It returns evidence metadata. The [ordinary-cost driver](../../interop/multipath/ordinary_cost.py#L2292) and the [topology comparison driver](../../interop/multipath/topology_comparison.py#L682) separately reconstruct the path. Return the actual caller-staged verified path to these launchers as an in-memory result separate from serialized binding metadata. In verification-only mode the verifier owns its temporary directory and exposes no launch path. Each driver owns its existing staging directory and process lifetime, including cleanup after use.

**Owner’s design.** The verifier owns the selected path and returns a fact. Drivers own process launch and lifetime. Two callers and their verifier migrate together, so no duplicate reconstruction or adapter survives. **Rejected alternatives — do not do this.** A generic process lifetime or execution module would absorb distinct driver policies. Revisit on a concrete shared lifecycle obligation. Persisting the staged path in a receipt would make ephemeral host state part of an evidence schema. Rejected on merit.

**Non-goals.** Rebuild method, toolchain or candidate validation, digest selection, receipt and verdict schemas, profile support, benchmark methodology, process or cleanup policy, evidence refresh, and native qualification or release changes.

## Slice graph

| Slice | Disposition | Delivers | Blocked by |
| --- | --- | --- | --- |
| A1 | New | Both ARM64 launchers use the actual verifier-returned staged path | None |

### A1 — Return the verified ARM64 launch path to both drivers

**What it delivers and existing work.** The ordinary-cost and topology launches consume the concrete path returned by Linux ARM64 binding. Their existing staging scopes keep that executable alive through the run. Retain the ARM64 work landed in [PR #1631](https://github.com/GridCastIO/quicquic-go/pull/1631). No active implementation or dependency.

**Ownership, authority and transition.** The rebuild verifier owns path selection and executable binding. Drivers own their live staging directories, processes and cleanup. The changed path stays in memory. No new persisted fact, receipt-schema field, new staging owner or transitional seam.

**Blast radius and artifact class.** Two driver modules and their local tests. The ARM64 staged caller path is the only changed route. Test and relay in topology both use it. The ordinary driver passes the same launch binary to its [lifecycle-memory and smoke/diagnostic routes](../../interop/multipath/ordinary_cost.py#L2371). Other profiles and no-stage binding keep their current execution paths. Preserve failure before launch on invalid identity and exact metadata fields used by verdict readers. Drivers are existing maintained verification aids for their qualified live Linux ARM64 evidence domain. This slice changes an aid and does not gate a product change. No new qualification or campaign. Plan and issue pointers are traceability metadata. No public interface, host privilege, timing, product, or dependency change.

**Representation, closure and evidence.** Domain is the existing Python verifier result and caller-owned staging directories after successful ARM64 binding. Existing digest and source validation own candidate identity. Staged-path ownership is a source-level rule for the two drivers, with example-level evidence from both entrypoints. Focused tests can cover each changed use and rejection, so contract closure is not triggered. No additional platform runs or durable evidence changes.

**TDD, acceptance and validation.** First exercise the [ordinary-cost](../../interop/multipath/test_ordinary_cost.py#L2742) and [topology](../../interop/multipath/test_topology_comparison.py#L780) launch seams with verifier results whose staged filenames differ from the input names. Both drivers use the reported paths and serialize only existing identity keys. Use the [existing lifecycle seam](../../interop/multipath/test_ordinary_cost.py#L2882) to check the shared ordinary-cost launch value. The [direct verifier fixture](../../interop/multipath/test_ordinary_cost.py#L2634) checks that the reported path is the actual rebuild output and remains live in caller-owned staging. Use existing [no-stage success](../../interop/multipath/test_ordinary_cost.py#L3083) to verify there is no live path, and the [existing topology binding refusals](../../interop/multipath/test_topology_comparison.py#L899) to check launch exclusion. In the named ordinary-cost launch fixture, check the reported executable exists at launch and during the simulated child wait in smoke and lifecycle modes, with the existing post-return cleanup check. Exercise one ordinary-cost driver binding rejection there and assert the error, no output directory and zero role launches. Use `python3 -m unittest discover -s interop/multipath -p test_ordinary_cost.py` and the same command with `test_topology_comparison.py`. These cover the two live driver wiring seams with local stand-ins. Native performance and qualification are outside the evidence contract. Accept when both ARM64 drivers consume the verifier path without reconstructing it and existing metadata validation still passes.

**Dispatch context and audit.** Provide A1, the binding function and actual launch call sites, their local tests, and the Q1/Q2 qualification and metadata guardrails. Splitting the producer from either consumer leaves the naming convention in use without a benefit to that consumer. A wider lifecycle merge adds process ownership and native qualification questions. Both rejected on merit. Stop if moving the path requires changing recorded provenance, evidence schemas, privileges, cleanup order or a support decision.

## Acceptance criteria

- A1's ordinary-cost and topology drivers launch the staged path reported by the ARM64 verifier. The paths stay live through their existing process scopes.
- The existing binding metadata schema, failure-before-launch rules and no-stage verification behavior are preserved in the named local tests.

## Operating discipline

Use the shared review-loop and contract-closure baselines supplied by `$implement-architecture-slice` and the [repository execution overlay](../REVIEW-LOOP.md). One fully briefed initial review and at most one replacement. Diagnose failure before reruns. Use same-head hosted evidence, squash merge, journal and pointer updates as directed by the overlay.
