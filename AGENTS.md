## Agent skills

### Issue tracker

Use GitHub Issues in `GridCastIO/quicquic-go`; external PRs are not a triage surface. See `docs/agents/issue-tracker.md`.

### Triage labels

Use `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, and `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Use a single-context layout: root `GLOSSARY.md` and `docs/adr/`. See `docs/agents/domain.md`.

### Local checks and review loop

Run the local checks in [the repository execution overlay](docs/REVIEW-LOOP.md) before pushing Go changes; it also records this repository's draft, hosted-check, merge and journal differences from the shared review loop.

### Maintained-code conventions

Use [the maintained-code and test-helper conventions](docs/agents/conventions.md) for maintenance sweeps and for test design, review, and diagnosis. It owns navigation to local testing contracts and distinguishes enforced rules, accepted contracts, observed practices, tooling, examples, package differences, and frozen evidence.
