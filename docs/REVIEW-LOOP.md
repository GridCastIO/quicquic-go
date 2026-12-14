# Repository execution overlay

This file records repository-specific execution differences only. The shared review-loop and contract-closure baselines supplied by the active architecture skills remain authoritative for finding dispositions, finite evidence/review budgets, representation and artifact gates, and precise-root approach stops. Do not copy those baselines here.

The repository has upstream-style `push` and `pull_request` workflows, including [unit](../.github/workflows/unit.yml), [integration](../.github/workflows/integration.yml), [lint](../.github/workflows/lint.yml), and [cross compilation](../.github/workflows/cross-compile.yml). They run for drafts; there is no `task preflight`, `ci.yml`, or `ci-*` gate. Open a draft PR, complete review and local certification, require applicable existing hosted PR checks successful on the exact live head, mark ready, and squash merge with `--match-head-commit`. Do not rename or redesign CI to satisfy portfolio examples. Diagnose failures before reruns; only demonstrated external infrastructure failure permits a same-head rerun. A changed candidate requires fresh certification and applicable review under the bounded policy.

[R17 (#1037)](https://github.com/GridCastIO/quicquic-go/issues/1037) adds the required [independent multipath peer job](../.github/workflows/multipath-interop.yml) for changes outside `**.md`, `**.mdx` and `docs/**`. A comment-only edit to a Go file outside `docs/` triggers the workflow. The job runs on the exact PR head when ready, including the `ready_for_review` event, and skips drafts so preparation pushes do not start qualification attempts. Complete review and local certification before marking ready, then require this job's successful fixed matrix on that same head before merge. Its peer cases are operational attempts and retain the accepted finite inventory and timeout rules; diagnose a failed attempt before changing the candidate or considering a rerun.

For architecture-plan documentation only, local certification is clean-tree verification at the exact pushed SHA, `git diff --check <base>...HEAD`, validation of added relative file links and slice identity/graph consistency, and independent review of the accepted contracts against current source. No Go behavior changes are authorized by the docs PR; existing hosted workflows still apply. For implementation, the accepted slice owns focused tests and justified race/native-platform gates; run affected-package tests plus `go vet` on changed packages and `go mod tidy -diff` when dependencies or Go source change. A slice may require stronger local gates explicitly.

Before pushing Go changes, also run locally the two [lint workflow](../.github/workflows/lint.yml) checks that fixup commits most often chase after review: `go fix -diff` and `golangci-lint`. They repeat existing hosted checks and add no gate. Run them as the workflow does, keeping its `internal/ackhandler` exception (`slices.Backward` is measurably slower in `receivedPacketHistory`):

```bash
set -o pipefail
export GOARCH=amd64
(
  export GOOS=linux
  go list ./... | grep -v '/internal/ackhandler$' | xargs go fix -diff
  go fix -diff -slicesbackward=false ./internal/ackhandler
)
for goos in linux windows darwin freebsd openbsd solaris; do GOOS=$goos golangci-lint run --timeout=3m; done
```

Use the `golangci-lint` version the workflow pins in `GOLANGCI_LINT_VERSION` and a Go toolchain from its matrix; `golangci-lint version` shows both. A printed diff or a lint finding is a failure to fix before pushing. The workflow runs `go fix` once, on its `linux/amd64` runner, so the block pins that platform: on another host `go fix` also reports files the workflow never analyzes. `GOARCH=amd64` also keeps the `solaris` lint pass from failing on an arm64 host with no files to analyze. The workflow stays authoritative: when its commands change, follow it and update this block.

After merge reaches remote main, record the development journal account of that merged work and its validation through the installed append-dev-journal skill, which owns where and how the account is stored and reports its evidence or pending state; do not write the journal by any other means. When the installed method records the account as a repository change, that change and any administrative journal-only follow-up use the same docs path unless separately authorized, and the merged change completes the account. When it records a hosted entry, the reported entry, request and receipt evidence completes the account. Reconcile current issue/blocker/task pointers after merge. Exact code-head certification is distinct from journal completion evidence and from issue or OmniFocus metadata. Leave historical journal entries unchanged, and preserve frozen evidence and maintained-code conventions in [the conventions guide](agents/conventions.md).
