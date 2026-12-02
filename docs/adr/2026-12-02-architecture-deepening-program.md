# Architecture deepening program — December 2, 2026

**Program A02-2026-12.** The linked plans own current contracts. GitHub and OmniFocus own the live issue and task mapping. [Audit and source basis](../audits/2026-12-02-architecture-handoff.md).

## Tracks, dependencies and frontier

| Track | Plan | Parent issue | Slices | Initial frontier |
| --- | --- | --- | --- | --- |
| D — Effective peer DATAGRAM limit | [Plan](2026-12-02-peer-datagram-limit-plan.md) | pending | D1, D2 | D1 |
| S — HTTP/3 shutdown serving result | [Plan](2026-12-02-http3-shutdown-result-plan.md) | pending | S1 | S1 |
| H — HTTP/3 final response HEADERS | [Plan](2026-12-02-http3-final-headers-plan.md) | pending | H1 | H1 |
| A — Linux ARM64 staged executable | [Plan](2026-12-02-linux-arm64-staged-executable-plan.md) | pending | A1 | A1 |

D2 depends on D1's merged characterization. There are no cross-track blockers. The recommended sequence for the standalone architecture work is D1, D2, then S1. S1, H1 and A1 are independently startable alongside D1. H1 and A1 are small, independent maintenance contracts, suitable when the corresponding owner is available.

## Outcomes requiring no implementation

The plans settle the broad HTTP/3 framed writer and shutdown coordinator proposals, unification of peer limits with path/packet sizing, and a common native executable/process lifetime module. Revisit triggers are recorded with the owning plans.

## Binding rules

Use one child issue, one intended PR and one OmniFocus slice task per contract. Every child binds its exact plan slice to a verified default-branch commit. Only current frontier children carry the repository's agent-ready label. Use the shared review-loop and contract-closure baselines supplied by `$implement-architecture-slice`, the [repository execution overlay](../REVIEW-LOOP.md), and the [maintained-code conventions](../agents/conventions.md). Preserve public behavior and use the existing state owners. Escalate an altered ownership, representation, outcome, or one-PR scope through a scoped decision. After merge, record the dev-journal account and reconcile the issue, blocker and task pointers.
