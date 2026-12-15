# Maintained-code and test-helper conventions

This guide codifies the [archived conventions survey](x-devonthink-item://562E78F3-42C7-48B4-998E-52263ADC7874) from audit revision `a5bb7f9145755a6c40482eda8cdde4c9a68b4dbf` for [issue #72](https://github.com/GridCastIO/quicquic-go/issues/72). Representative sources were rechecked at `94bd804347a959acf6aa42dfd003a1ecb686f367`. The survey records historical observations, including defects subsequently fixed; it is not a current defect list.

## Scope and authority

Maintained production code, behavioral tests, generators and reusable tools are the scope for future targeted maintenance. **Enforced** below means an existing configured tool check; **contract** means an accepted repository decision; **observed** means a local practice to follow when relevant, not a new universal lint rule. Read the current configuration and nearby package code before changing anything. This documentation does not authorize a style sweep or change implementation.

Preserve the public contract and wire interoperability under the version-aware compatibility promise ([ADR 0016](../adr/0016-version-aware-compatibility.md)) and the declared `github.com/GridCastIO/quicquic-go` module identity ([ADR 0014](../adr/0014-independent-module-identity.md)). Preserve packet-emission ownership: the private emission module owns construction through the concrete packer, recovery registration and output handoff; the connection goroutine owns protocol state and the send worker owns socket I/O ([ADR 0004](../adr/0004-packet-emission-ownership.md)). Conventions do not move those responsibilities.

Closed experiment scripts, captures, profiles, receipts and historical prose are frozen evidence, including experiment helpers outside `docs/audits/`. Preserve their bytes, paths and hashes; use the [archive index](../audit-evidence.md) and each experiment's contract to identify them. Do not format, regenerate or modernize them in a maintenance sweep. Generated output and frozen evidence are different classes. Issue [#18](https://github.com/GridCastIO/quicquic-go/issues/18) governs cleanup before separately authorized collector reuse; the finite evidence scopes of [#44](https://github.com/GridCastIO/quicquic-go/issues/44) and [#46](https://github.com/GridCastIO/quicquic-go/issues/46) remain intact. A new maintained tool needs its own scope rather than silently converting historical evidence into a validation dependency. As a one-time exception for the module rename, commit `7d7c10d6b` updated only the imports in seven tag-gated root measurement and experiment harnesses, preserving their logic and keeping them compilable under their tags ([maintainer decision on issue #1109](https://github.com/GridCastIO/quicquic-go/issues/1109#issuecomment-6942678343)).

## Storage for new raw evidence

Keep the findings, reproduction commands, artifact sizes, SHA-256 digests, and retrieval instructions on the working branch. Store large raw captures such as `.pcap*`, `*.bin.gz`, and large tarballs in durable off-repository artifact storage or in separate Git commits held under `refs/records/<branch>`.

Keep raw capture commits out of the history of all ordinary branches (`refs/heads/*`) and Git tags (`refs/tags/*`), including temporary branches and experimental tags. A record ref points to a commit and its ancestry. If an ordinary branch or tag also reaches a capture commit, ordinary clones still download its objects.

For a new Git record, make the capture commit on a detached HEAD. Set `record` to a new record name, `tip` to the full commit SHA, and `bundle` to the absolute path of a new file in durable archive storage. Create and test the full Git bundle before publishing the record. Keep the record ref and bundle available while citations depend on them. Give each later publication a new record name.

Set `ref` to `refs/records/$record`. The publication command uses an absent-ref lease and runs only after the restore and integrity checks succeed.

```sh
(
  set -eu
  ref="refs/records/$record"
  git update-ref "$ref" "$tip" ""
  git bundle create "$bundle" "$ref"
  bundle_check=$(mktemp -d)
  git init --bare "$bundle_check"
  git -C "$bundle_check" fetch --no-tags "$bundle" "$ref:$ref"
  test "$(git -C "$bundle_check" rev-parse "$ref")" = "$tip"
  git -C "$bundle_check" fsck --full --no-dangling
  git push --force-with-lease="$ref:" origin "$tip:$ref"
)
```

Cite the full commit SHA in GitHub links. Record the exact ref, artifact path, and expected SHA-256 for readers, along with the bundle location or the durable storage locator. Verify public retrieval in a fresh repository. Set `ref` to the recorded ref, `tip` to the recorded SHA, and `artifact` to the file's repository-relative path. Compare the resulting digest with the recorded value.

```sh
(
  set -eu
  record_check=$(mktemp -d)
  git init --bare "$record_check"
  git -C "$record_check" fetch --no-tags https://github.com/GridCastIO/quicquic-go.git "$ref"
  test "$(git -C "$record_check" rev-parse 'FETCH_HEAD^{commit}')" = "$tip"
  git -C "$record_check" show "FETCH_HEAD:$artifact" > "$record_check/evidence-artifact"
  shasum -a 256 "$record_check/evidence-artifact"
)
```

Check reachability in a fresh full clone that fetches all ordinary branches and tags. Explicitly fetch the record with `--no-tags`. Set `capture_sha` to each capture-bearing commit's full SHA and check containment. A successful command with empty output confirms that the clone's ordinary remote heads and tags exclude that commit. See the [pilot receipt on issue #1629](https://github.com/GridCastIO/quicquic-go/issues/1629#issuecomment-7300721295).

```sh
reachability_check=$(mktemp -d) &&
  git clone --no-checkout --no-single-branch --tags --origin origin https://github.com/GridCastIO/quicquic-go.git "$reachability_check" &&
  git -C "$reachability_check" fetch --no-tags origin "$ref" &&
  git -C "$reachability_check" for-each-ref --contains="$capture_sha" --format='%(refname)' refs/remotes/origin refs/tags
```

## Existing enforcement

[`.golangci.yml`](../../.golangci.yml) is authoritative for enabled linters, formatters and exclusions. It configures `gofmt`, `gofumpt` and `goimports`; dependency rules reject Ginkgo/Gomega in favor of standard Go tests, restrict random-number and RSA imports, and apply package-specific HTTP/3 and `quicvarint` restrictions. Generated-file handling, `internal/qtls`, test-file and path exclusions are intentional; do not describe the rules as exception-free.

The [lint workflow](../../.github/workflows/lint.yml) checks module tidiness, generation, compiler assertions and static analysis, and rejects `//go:build ignore` in Go files. The [generation script](../../.github/workflows/go-generate.sh) checks that regenerated output matches committed files. The optional [pre-commit hook](../../.githooks/README.md) checks staged Go formatting and vendor-fixture module tidiness in an isolated checkout; standard-test and helper conventions remain owned by the configured linters and code review. Error grammar, helper prefixes, comment density and universal script strict mode are not separately enforced by these checks.

## Error grammar and failure boundaries

**Observed:** errors generally use concise lower-case wording; `quic:`, `http3:` and `http:` prefixes provide context at the relevant boundary. Preserve official protocol/field capitalization and meaningful local differences. For example, [`client.go`](../../client.go) returns `quic: tls.Config not set`, while [`http3/client.go`](../../http3/client.go) combines unprefixed internal sentinels with contextual public errors. Typed transport/application errors and local sentinels serve different callers. Avoid mechanical prefix, capitalization or punctuation rewrites of externally observable errors; preserve error identity and wrapping behavior unless the task intentionally changes them.

**Observed:** invalid peer input, I/O and expected operational failures normally return errors; impossible internal accounting and invalid programmer-supplied encoding parameters may panic. [`send_stream.go`](../../send_stream.go) guards negative outstanding-frame accounting. [`quicvarint/varint.go`](../../quicvarint/varint.go) uses a typed `varintLengthError` panic for out-of-range integers and string panics for invalid requested lengths; preserve its typed form and performance rationale. An input-validation defect is not justified by this panic convention. Logging dialects differ between transport, HTTP/3 and qlog; logging or process exit is not a substitute for an API's failure contract.

## Naming, constructors and layout

**Observed:** exported `New...` names construct values, `Dial...` and `Listen...` perform network operations, and private `new...` names assemble objects. `get...` also appears in access and fixture helpers. Follow nearby receiver names and vocabulary rather than imposing one prefix across packages. [`client.go`](../../client.go) distinguishes address convenience dialing from dialing on a caller-owned socket; [`connection_test.go`](../../connection_test.go) legitimately has both `newServerTestConnection` and `getLongHeaderPacket`. Do not rename public entry points or introduce an options framework for uniformity.

Production code and colocated package tests, explicit wire/qlog schema structures and platform-suffix variants are normal here. Repeated schema fields or platform implementations alone do not justify abstraction. Preserve generated and Go-derived provenance headers; change maintained generator inputs and regenerate outputs through their declared commands. In particular, [`sys_conn_buffers.go`](../../sys_conn_buffers.go) is handwritten generator input, whereas `sys_conn_buffers_write.go` is generated output.

## Tests and helpers

**Contract:** this section owns navigation to local test practice and repository testing contracts. Read it when designing, reviewing, or diagnosing tests, while treating owning product code, accepted ADRs, and test-specific contracts as the authority for which runtime outcomes are legal and what regression evidence is required. Refer to [the repository execution overlay](../REVIEW-LOOP.md) for repository-wide local checks and certification procedures, the owning slice or test contract for focused test commands, and the GitHub workflows for authoritative hosted commands; keep incident chronology in issues and frozen audits rather than duplicating commands or history here. If a convention here conflicts with product guarantees or an accepted contract, follow the authoritative source and update or report the stale guidance.

Distinguish three classes of testing material: **accepted requirements** (product guarantees, ADRs, and test-specific contracts that define legal behavior and required regressions), **tooling** (enforced linters, `testing/synctest`, `testutils/simnet`, qlog recorders, subprocess isolators, and real-socket fixtures that gather evidence without redefining product guarantees), and **examples** (illustrative test functions, finite loss or corruption schedules, and literal conversion corpora that discharge a bounded contract without claiming universal completeness or banning a technique elsewhere).

**Enforced:** use standard Go tests under the configured dependency restrictions. **Observed:** descriptive `Test...` names, testify `require`, targeted tables and explicit local fixtures are common; assertion-library choice and helper prefixes are not universal rules. Mark reusable setup/assertion helpers with `t.Helper()` so failures point to callers. Keep helper names descriptive of setup, action or assertion, following the package's vocabulary.

Share narrow mechanics such as GSO decoding or repeated setup when they actually repeat; retain scenario-local assertions, explicit buffer ownership and cleanup, and real packet construction. Preserve real-packer coverage at emission entry points: do not replace it with mocks of the packer or copies of production decision logic. The [emission entrypoint test plan](../adr/2026-09-08-emission-entrypoint-tests-plan.md) owns that coverage boundary. A generic fixture framework is not the goal of a helper cleanup.

**Timing and real transport boundaries:** modern concurrent unit tests use `testing/synctest`, while `integrationtests/self` mixes two integration boundaries: simulated socket-free `testutils/simnet` endpoints that run production QUIC, TLS, and packetization under controlled virtual timing and packet-loss schedules (as in `TestHandshakeWithPacketLoss`), and actual kernel UDP/TLS sockets where socket bind, rebind, proxy forwarding, or wire interoperability require real OS sockets (such as `ListenAddr` bind/rebind checks in `integrationtests/self/handshake_test.go`, real-UDP corruption in `TestMITCorruptPackets`, and startup/rebind fixtures). Preserve both boundaries rather than replacing real QUIC/TLS or required kernel sockets with mocks. Choose synchronization that witnesses the awaited state, wait for helper workers to finish before releasing their buffers/resources, and join closed transport receive loops before fixture cleanup returns. Inside a `testing/synctest` bubble, controlled virtual-time sleeps paired with `synctest.Wait()` deterministically exercise protocol lifetimes and timer expiries — for example, `TestCIDPathClosedHandlerLifetime` in [`cid_path_routing_test.go`](../../cid_path_routing_test.go) registers a connection ID on path 1, advances virtual time past the closed handler's retention window to verify removal, and then registers that same CID on path 2 and checks delivery there. Keep controlled virtual-time sleeps and deliberate expiry waits where elapsed time is part of the guarantee; fix real-time polling races locally rather than imposing a blanket ban on sleeps. Preserve the existing integration and captured-evidence contracts rather than converting every test to one timing model.

**Random inputs and network schedules:** distinguish per-draw invariants from randomized network schedules. When a test asserts an invariant that must hold for every draw from real `crypto/rand` — such as `TestRandomNumbers` in [`internal/utils/rand_test.go`](../../internal/utils/rand_test.go) checking per-value bounds across 1,000 draws — real randomness is directly trustworthy without a fixed seed or sample-average threshold; isolate deterministic byte-order, high-bit clearing, masking, modulo, and rejection-boundary checks in a finite literal corpus with child-process `rand.Reader` substitution and restoration rather than replacing the reader in the parent suite (`TestRandomNumberConversions`). By contrast, randomized packet-loss or packet-corruption recovery schedules in `TestHandshakeWithPacketLoss` and `TestMITCorruptPacketsRandom` admit permitted sequences that can validly fail to complete before the deadline (for example, even with the ten-consecutive-drop guard in random handshake loss). For those two recovery-stress areas, mandatory CI runs finite deterministic schedules (`TestHandshakeWithPacketLoss` in [`integrationtests/self/handshake_drop_test.go`](../../integrationtests/self/handshake_drop_test.go) and `TestMITCorruptPackets`) alongside separate captured-mechanism regressions (`TestHandshakeCapturedLoss` and `TestHandshakeCapturedCorruption`, per their owning contracts), while randomized recovery stress remains opt-in (`QUIC_GO_TEST_RANDOM_LOSS=1`, `QUIC_GO_TEST_RANDOM_CORRUPTION=1`) for exploratory diagnosis without treating every permitted random sequence as a guaranteed success, retrying to green, or inflating deadlines; ungated randomized tests that check drop-and-delivery accounting (such as `TestDatagramLoss` in `integrationtests/self/datagram_test.go`) remain governed by their own assertions rather than those recovery-stress opt-ins.

**Applicable testing contracts:** consult the owning contract before changing its fixture, opt-in gate, or assertion model (refer to each authority for its full rules rather than duplicating inventories here):

- [Deterministic packet-loss CI](packet-loss-ci.md) — mandatory deterministic handshake loss schedules, captured-loss mechanism regression, and opt-in random-loss stress (`QUIC_GO_TEST_RANDOM_LOSS=1`), paired with [packet-loss failure diagnostics](packet-loss-diagnostics.md).
- [Deterministic corruption CI](corruption-ci.md) — mandatory deterministic packet-corruption schedules, captured-corruption regression, and opt-in random-corruption stress (`QUIC_GO_TEST_RANDOM_CORRUPTION=1`).
- [Deterministic RNG conversion tests](rng-conversion-402.md) — per-draw range assertions on real `crypto/rand` versus child-process literal conversion cases for `Rand.Int31` and `Rand.Int31n`.
- [TestListenAddr fixture completion](fixture-completion-317.md) — closing the listener and joining its real transport receive-loop completion before fixture cleanup returns.
- [Distributed combined-server fixture port selection](windows-startup-port-selection-1002.md) — probing real loopback TCP and UDP binds together without inferring cross-protocol availability.
- [Emission entrypoint test plan](../adr/2026-09-08-emission-entrypoint-tests-plan.md) — preserving real-packer coverage at maintained connection emission entry points.

## Maintained scripts and comments

**Observed:** maintained Bash entry points declare their interpreter and failure handling, but differ in strictness: [the ClusterFuzzLite build script](../../.clusterfuzzlite/build.sh) uses `set -euo pipefail`, while [key generation](../../internal/testdata/generate_key.sh) and the Go generation script use `set -e`. For new maintained Bash tools, prefer a Bash shebang and `set -euo pipefail`, with intentional nonzero outcomes handled explicitly; this is guidance for future work, not a claim of existing universal enforcement or permission to rewrite archived scripts. Reusable Python tools should expose arguments and ordinary functions with a clear entry point. Keep one-shot archived analysis in its historical form.

**Observed, with API/ownership contracts:** comments explain protocol/RFC choices, unsafe or platform behavior, lifetime, ownership and performance tradeoffs; public API comments describe caller-visible behavior. Place the explanation near the constraint it protects, as in [`packet_emission.go`](../../packet_emission.go). Correct contradicted maintained prose in the task that owns the behavior; do not impose a comment-density quota or delete useful explanations as noise. Historical experiment prose continues to describe its recorded revision.
