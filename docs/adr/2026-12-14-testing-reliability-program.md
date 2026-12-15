# Testing reliability program · 2026-12-14

**Accepted.** Local plans own delivery. The coordinator keeps one private tracker for cross-repository pointers, issue mappings and live readiness. Pending links are resolved there after publication. The following graph describes the initial handoff. Maintain local rows with their implementation changes. External dependencies require a current verified receipt from the coordinator.

| Track | Plan | Parent | Slices | Initial prerequisites | State (local current; external initial) |
| --- | --- | --- | --- | --- | --- |
| 1 | Shared test design and review (external, coordinator pointer) | pending | R1, R2 | None | Frontier |
| 2 | Application testing contracts (external, coordinator pointer) | pending | A1 | R1 + R2 | Blocked |
| 3 | [Protocol library testing contracts](2026-12-14-testing-reliability-library-plan.md) | [#1840](https://github.com/GridCastIO/quicquic-go/issues/1840) | L1 | A1 | Complete |
| 4 | Reusable testing standardization skill (external, coordinator pointer) | pending | S1 | L1 | Blocked |

Local status: Track 3 ([T3 (#1840)](https://github.com/GridCastIO/quicquic-go/issues/1840), [L1 (#1841)](https://github.com/GridCastIO/quicquic-go/issues/1841)) is complete once this change merges; Track 4 (S1) readiness remains provisional and conditioned on verified closure of L1 and a live blocker check in the coordinator’s private record.

R1 and R2 can proceed in parallel in separate worktrees. Start with R1 if only one worker is available. Reconcile edits to shared instructions and this index when the base advances. A1 consumes both merged behaviours. L1 needs A1’s application findings for the portability comparison. S1 follows L1 and incorporates both pilot outcomes. Keep private mappings and raw evidence at their origin. Share only safe abstractions.

No work is needed on reviewer comparisons, blanket deadlines, repeat quotas, CI expansion or RAS changes. Preserve single ownership, authority completeness and zero transitional seams. Each child maps to one fresh context and one independently green change. Use the shared review loop, verify the merge, record the development journal and reconcile the issue, task and successor pointers.
