# Independent peer control

This maintained fixture implements [R1 (#1021)](https://github.com/the-sarge/quic-go-fast/issues/1021): ordinary QUIC v1 transfer with quic-go-fast in each endpoint role. It does not advertise multipath or stand in for the later interoperability matrix. The transport integration suite owns the fixture; retire it only with equivalent independent coverage or feature removal.

The image pins picoquic `fbd46d9a1f54ebf9397f2ee6355b5019ab379fb7`, its default non-AEGIS PicoTLS `e446233b4100ebcdec60901c05bfb7f4cd369c5d`, Go 1.27.5, the base image digest, and a Debian package snapshot. The build verifies both source revisions and retains installed package identities in `/src/build-packages.txt`. Record the resulting image ID and execution environment with every receipt. This follows the endpoint/build structure in [qoke's MIT-licensed reference](https://github.com/qoke/mp-quic-go/tree/084c13ea3834fbe58cedb63db9208951d714f839/interop/multipath); the ordinary driver and strict accounting are local implementations.

R17 (#1037) recovery updates the independent peer to the merged [upstream scheduling correction (PR #2313)](https://github.com/private-octopus/picoquic/pull/2313). Its selector preserves a paced stream path’s wake deadline when another ready path has no matching stream work. An isolated comparison of the original and corrected selector demonstrates that deadline difference; it does not establish the historical matrix failure’s cause. PicoTLS is updated alongside it to satisfy the peer’s build requirement for disabling Brotli. Earlier peer receipts remain historical, and qualification requires the complete fixed matrix on this new pinned pair.

Run accounting regressions without starting a peer:

```sh
python3 -m unittest discover -s interop/multipath -p 'test_*.py'
```

Before operational execution, reserve the exact candidate, two smoke cases, build/setup cost, timeout and remaining capacity in the [program ledger](../../docs/adr/2026-10-24-multipath-reno-plan.md#candidate-and-run-ledger). Every failed attempt counts. Stop at the first unresolved prerequisite or budget failure; do not repeat until passing. The following commands are a single explicit invocation, not an automatic per-push campaign:

```sh
set -euo pipefail
OUT=./r1-results
mkdir "$OUT"
COMMIT=$(git rev-parse HEAD)
TREE=$(git rev-parse "${COMMIT}^{tree}")
CTX=$(mktemp -d)
PKG_CTR=""
CTRL_CTR=""
trap 'rm -rf "$CTX"; [ -n "$PKG_CTR" ] && docker rm -f "$PKG_CTR" >/dev/null 2>&1 || true; [ -n "$CTRL_CTR" ] && docker rm -f "$CTRL_CTR" >/dev/null 2>&1 || true' EXIT
git archive --format=tar "$COMMIT" | tar -x -C "$CTX"
docker info --format '{{json .}}' > "$OUT/docker-info.json"
docker build --platform linux/amd64 -f "$CTX/interop/multipath/Dockerfile" \
  --build-arg QGF_SOURCE_COMMIT="$COMMIT" \
  --build-arg QGF_SOURCE_TREE="$TREE" \
  --iidfile "$OUT/image-id.txt" "$CTX"
IMAGE_ID=$(cat "$OUT/image-id.txt")
docker image inspect "$IMAGE_ID" > "$OUT/image-inspect.json"
test "$(docker image inspect "$IMAGE_ID" --format '{{.Architecture}}')" = amd64
PKG_CTR=$(docker create --platform linux/amd64 --network none "$IMAGE_ID")
docker cp "$PKG_CTR:/src/build-packages.txt" "$OUT/build-packages.txt"
docker rm -f "$PKG_CTR" > /dev/null
PKG_CTR=""
CTRL_CTR=$(docker create --platform linux/amd64 --network none -e QGF_IMAGE_ID="$IMAGE_ID" \
  "$IMAGE_ID" --test-binary /src/peer-control.test --output /results)
control_exit=0
docker start --attach "$CTRL_CTR" || control_exit=$?
docker inspect "$CTRL_CTR" --format '{{.State.ExitCode}}' > "$OUT/exit-code.txt"
copy_exit=0
docker cp "$CTRL_CTR:/results" "$OUT/ordinary-control" || copy_exit=$?
if [ "$copy_exit" -ne 0 ]; then
  echo "failed to copy /results from $CTRL_CTR (exit $copy_exit)" >&2
fi
docker rm -f "$CTRL_CTR" > /dev/null
CTRL_CTR=""
if [ "$control_exit" -ne 0 ]; then
  exit "$control_exit"
fi
exit "$copy_exit"
```

Both `TestPicoquicOrdinaryControl/client` and `TestPicoquicOrdinaryControl/server` must execute and pass exactly once. The runner fails for unavailable prerequisites, a nonzero test exit, missing/duplicate cases, or skips. It retains Go JSON and each peer's output. Each role has a 20-second context, Go has a 90-second test timeout, and the outer runner has a 120-second timeout. Processes are canceled and joined before test cleanup finishes. TLS authentication uses a fresh local CA; workload bytes are fixed and compared in full at the receiver. The picoquic process receives no `-M` option. Ordinary public constructors remain unchanged.

The result is example-level evidence over this fixed scenario and toolchain, not universal protocol coverage or native endpoint qualification. Linux amd64 execution under emulation must be recorded as such. The negotiated-zero oracle gap remains for later normative vectors and a controlled peer; no multipath scenario is stubbed or reported as executed here. R14 and R17 own their later scenarios and any dedicated qualification workflow.

## Two-path smoke

[R14 (#1034)](https://github.com/the-sarge/quic-go-fast/issues/1034) adds one fixed two-path STREAM run per role: useful data on both paths, a stream abort and a close, in a `picoquic`-tagged root package test. It grants its sockets with `Transport.ConfigureMultipathIOV1` on Linux amd64 and still drives a few steps through internal helpers. Pass `--smoke` to the runner to select it. Both `TestPicoquicMultipathSmoke/client` and `TestPicoquicMultipathSmoke/server` must execute and pass exactly once. It is example-level evidence, charged to the program ledger, and [R17 (#1037)](https://github.com/the-sarge/quic-go-fast/issues/1037) owns the full matrix.

## Independent interoperability matrix

[R17 (#1037)](https://github.com/the-sarge/quic-go-fast/issues/1037) adds the fixed draft-21 QUIC v1 matrix on Linux amd64 and Go 1.27.5. `peer.c` is an application callback and UDP adapter linked to the same pinned picoquic library. Its commands call that library's APIs; picoquic owns its protocol parsing, protection, recovery and path state. The adapter can hold and replay one opaque UDP packet, map a client's existing path to a replacement socket, blackhole path zero, and impose a 1280-byte UDP payload ceiling on path one. It has no second QUIC implementation. The Go cases use the public V1 config, transport, path and lifecycle APIs on Linux amd64, where [R19 (#1039)](https://github.com/the-sarge/quic-go-fast/issues/1039) enables the profile.

Each row runs once with quic-go-fast as client and once as server. Missing, duplicate, failed or skipped cases fail the aggregate claim. An unsupported peer operation stops qualification; changing the peer pin or substituting a self-to-self exchange requires disposition under the accepted contract.

| Scenario | Observed behavior |
| --- | --- |
| `useful-transfer` | Exact STREAM and DATAGRAM round trips, with useful sent and received payload recorded on paths zero and one. |
| `absent-negotiation` | A locally enabled V1 constructor falls back to an ordinary peer, reports no negotiated paths, refuses `OpenPathV1`, and transfers the fixed workload. |
| `path-zero-ack` | Literal ACK and PATH_ACK vectors both acknowledge packet zero; decoded 1-RTT events identify both forms and useful transfer continues. |
| `key-update-silent-path` | The independent peer applies a public key-rotation request, returns its protected same-stream response, and transfers useful data on path zero while observed path-one packet counts stay unchanged; useful data then resumes on path one. |
| `status-backup-failover` | Backup/available status crosses the wire; useful traffic initially stays off the backup, then survives the original client's endpoint failure or path-zero packet loss through path one. |
| `abandon-reopen-late-feedback` | Path one retires and a new wire ID replaces it. The old encrypted packet is replayed, with decoded, duplicate or retired routing/key-reclamation disposition observed at existing owners; an explicit late PATH_ACK(1) arrives on a live carrier and useful replacement transfer continues. |
| `same-id-migration-rebinding` | A client calls `MigrateV1`, or the independent client undergoes NAT rebinding; wire ID and packet-number continuity survive a changed tuple without adding a third protocol path. |
| `unequal-mtu-invalid-frame` | Path-specific PMTU discovery converges across unequal UDP payload limits; a literal PATH_STATUS_BACKUP for a never-granted ID causes the expected protocol violation. |

The negotiated-zero gap is explicit: the pinned picoquic negotiator requires positive `initial_max_path_id` values and cannot act as the zero oracle. `TestMultipathNegotiatedZeroVectors` checks literal absent, zero and positive transport-parameter vectors in both roles, plus ACK/PATH_ACK(0) vectors through the existing wire parser. `TestMultipathNegotiatedZeroControlledPeer` checks a real self-to-self V1 exchange with both caps set to one, which advertises zero. These are separate normative and controlled evidence; they do not supply any of the 16 independent instances.

Freeze a clean candidate before building. Pass its commit and tree to Docker as `QGF_SOURCE_COMMIT` and `QGF_SOURCE_TREE`, and pass the resulting immutable image ID as `QGF_IMAGE_ID` to every container. The runner records those identities, the primary toolchain, kernel, both peer pins, driver and binary hashes, command, start time and duration. `/src/build-packages.txt` retains installed packages. Preserve the build log, image inspection and all per-case logs, including failed attempts. The scoped owner waiver changes cumulative ceilings, while the finite inventory, venues, accounting and per-invocation timeouts remain binding.

Run one case per invocation, with a fresh output directory. For example, this selects only the path-zero ACK case with quic-go-fast as server:

```sh
python3 -B interop/multipath/run.py --matrix --scenario path-zero-ack --role server --binary /usr/local/bin/qgf-r17-peer --test-binary /src/peer-matrix.test --output /results/path-zero-ack/server
```

After all 16 cases, run the separate zero evidence once, then validate the retained logs and receipts together:

```sh
python3 -B interop/multipath/run.py --zero-vectors --binary /usr/local/bin/qgf-r17-peer --test-binary /src/peer-matrix.test --output /results/negotiated-zero
python3 -B interop/multipath/run.py --validate-matrix --output /results
```

Each role context and the C adapter are bounded at 30 seconds; the Go test timeout remains 90 seconds, the runner remains 120 seconds, and each outer container remains 150 seconds. Build/setup has the inherited 1200-second bound. There is no longer monolithic matrix timeout. A failed operation, unavailable prerequisite or unresolved identity mismatch stops the invocation and retains its evidence; do not repeat until passing. Cancellation kills and joins the runner's process group, and Go cleanup cancels and joins its peer before returning the granted sockets. A SIGTERM while the runner waits on that group takes the same path as an interrupt.

Case containers run as the artifact owner's UID/GID with writable temporary HOME and Go cache locations, so retained 0700 peer directories remain readable after success or failure. The unequal-MTU case observes completion on the existing connection-owned finder, because a final lost probe can finish discovery without emitting a qlog Done update; all construction and path/lifecycle operations still use V1 APIs. Useful-traffic assertions wait for asynchronous trace consumption. Replay observations correlate the controlled packet's size with the existing connection/transport reception or drop events in this isolated single-peer case; they make no universal packet-correlation or retention-order claim. ACK(0), PATH_ACK(0), late PATH_ACK(1) and the invalid-path frame are literal controlled vectors protected and packetized by the pinned peer library.

While the unequal-MTU case waits for each selected path's finder, it supplies a fixed 256-byte public E request/response on 100-millisecond ticks, up to 300 exchanges per path under the same shared 30-second role context. Later packet/ACK progress lets the existing recovery owner resolve an in-flight dropped probe; the fixture still reads completion only on the connection owner. Trace notifications recheck completion without emitting traffic, and a timer recheck does not require a particular final qlog event. The serial caller stops its ticker on return; synchronous I/O retains its existing stream deadline. Missing/wrong responses, owner errors, cancellation or the cap fail the case. This fixed-example prerequisite changes no probe/loss/idle timer, PMTU comparison or invalid-frame assertion and does not attribute historical timeouts.

The abandon/reopen case in the Go-client role conditions delivery of the replacement tuple on a positive CID2 processing receipt. The existing typed recorder joins a path-zero 1-RTT CID2-carrying transmission with an authenticated ACK targeting that packet-number space and number, including reordered recorder callbacks and retransmissions. A separate 64-datagram opaque driver gate releases only after that witness, with delivery deferred until the application callback returns; overflow, missing evidence and API errors fail the case. This fixes the example's CID-before-replacement-delivery ordering. It does not query current peer CID inventory, guarantee indefinite CID availability or claim arbitrary packet-reordering interoperability. The Go-server role and the existing held path-one replay/late-feedback oracle retain their original behavior.

The key-update witness combines the pinned public K API completing successfully, its causally later protected OK on that request's fresh stream, authenticated path-zero useful transfer, the existing observed path-one silence window and authenticated path-one resumption. The peer copies OK into its stream queue only after fresh encryption keys are applied, and subsequent packet protection uses the then-current 1-RTT context. Normal automatic updates can advance generations without exposing every intermediate phase bit, so no parity-counter increment is required. This source-dependent example does not enumerate generations or prove complete recorder delivery/in-flight quiescence; the existing packet-count limits remain.

This is example-level evidence for these fixed scenarios, pins and venue. It does not claim universal draft conformance, arbitrary peer support, all key-update directions, Internet failure timing or other platforms. The early ordinary and smoke receipts remain historical evidence. The transport integration suite owns this maintained fixture; retire it only with equivalent independent coverage or feature removal.

The required [independent peer workflow](../../.github/workflows/multipath-interop.yml) executes this fixed inventory on a GitHub-hosted Linux amd64 runner for a ready source PR, checking out its exact head. Draft pushes and documentation-only changes do not start the matrix. It records the actual hosted runner, kernel, native architecture, image and packages and rejects an unexpected self-hosted venue before peer launch. For R17 qualification, this job supplies the original 16 instances; do not run a duplicate manual matrix first. The workflow retains failed setup/case attempts and raw peer/Go JSON as an artifact and stops at the first failure.

## Native Darwin peer profile

[MP-MAC-P1 (#1488)](https://github.com/GridCastIO/quicquic-go/issues/1488) adds an explicit `darwin-native` execution profile for the same picoquic and PicoTLS pins on Darwin arm64. It builds the peer natively, runs the ordinary control in both roles and compiles and lists the root multipath matrix. With Darwin 27 arm64 public admission (Q2, protocol D14) it also runs the matrix cases and the negotiated-zero evidence. The Linux Docker profile remains the default, with unchanged image, toolchain, addresses and peer arguments. The [implementation plan](../../docs/adr/2026-11-19-macos-multipath-implementation-plan.md#p1--native-pinned-peer-build-and-ordinary-control) owns this contract; the transport integration suite owns the fixture.

Build inputs come from explicit caller-owned prefixes. CMake and pkg-config (PicoTLS's CMake requires it to probe Brotli, which picoquic disables) are not system packages here; OpenSSL is read from a prefix with static libraries, so the peer binaries do not load it at run time. A missing tool fails before any fetch. Nothing is installed or changed on the host:

```sh
python3 -B interop/multipath/native_build.py --cmake "$TOOLS/cmake" --pkg-config "$TOOLS/pkg-config" \
  --openssl-root "$OPENSSL_PREFIX" --work "$BUILD"
```

The recipe verifies both source revisions, links both binaries, rejects dynamic OpenSSL linkage, requires both to be exactly arm64, and runs the C adapter's fixed self-test: three explicit loopback tuples bind, and an oversized datagram is reported as truncated through `recvmsg` flags, which Darwin and Linux both provide. It passes the selected SDK to CMake explicitly and requires every compile command to use it. It then writes `build-identity.json` with the platform, compiler, that SDK, CMake, pkg-config and OpenSSL identities, the `peer.c` digest and both binary digests. The runner reads that record back and rejects unknown fields, other pins, another platform, another `peer.c` or an unrecorded binary. Each fetch, configure and build step runs in its own process group under the 1200-second bound; a timeout, interrupt or SIGTERM sends SIGKILL to that group, including CMake's make and compiler workers, and reaps the step's direct child, and the recipe fails without writing a build identity.

Darwin configures only `127.0.0.1` on loopback without a privileged alias, so its tuples use that address with distinct ephemeral ports, including replacement and migration targets. The Go fixture owns this plan: on Darwin it reserves the adapter's three bind tuples together and passes each exact address and port, plus the replacement address, and the adapter binds exactly those or fails. Linux keeps `127.0.0.1`–`127.0.0.3` and the original seven arguments. On Linux the abandon/reopen tuple gate's address check also proves that the armed tuple is the replacement, because `127.0.0.3` belongs to no other tuple. On Darwin that check cannot separate tuples by address; the gate still matches only the exact armed address and port. The qualification protocol records this difference when it binds native multipath commands. Darwin has no GNU `stdbuf`: the C adapter's output is already unbuffered, and the ordinary demo's readiness is a successful Dial within the role context. Both child processes are still canceled and joined, and both exit statuses are checked.

Compile both test binaries for the candidate and pass its exact commit and tree. Each invocation uses a fresh output directory:

```sh
go test -c -tags=picoquic -o "$BIN/peer-control.test" ./integrationtests/self
go test -c -tags=picoquic -o "$BIN/peer-matrix.test" .
export QGF_SOURCE_COMMIT=$(git rev-parse HEAD) QGF_SOURCE_TREE=$(git rev-parse 'HEAD^{tree}')
python3 -B interop/multipath/run.py --profile darwin-native --binary "$BUILD/picoquic/build/picoquicdemo" \
  --test-binary "$BIN/peer-control.test" --build-identity "$BUILD/build-identity.json" --output "$OUT/ordinary-control"
python3 -B interop/multipath/run.py --profile darwin-native --discover-matrix \
  --test-binary "$BIN/peer-matrix.test" --build-identity "$BUILD/build-identity.json" --output "$OUT/matrix-discovery"
python3 -B interop/multipath/run.py --profile darwin-native --validate-native --output "$OUT"
# Matrix: each scenario and role, then negotiated-zero once (Reno), then validation.
python3 -B interop/multipath/run.py --profile darwin-native --matrix --scenario "$S" --role "$R" --binary "$PEER" \
  --test-binary "$BIN/peer-matrix.test" --build-identity "$BUILD/build-identity.json" --output "$ROOT/$S/$R"
python3 -B interop/multipath/run.py --profile darwin-native --zero-vectors --binary "$PEER" \
  --test-binary "$BIN/peer-matrix.test" --build-identity "$BUILD/build-identity.json" --output "$ROOT/negotiated-zero"
python3 -B interop/multipath/run.py --profile darwin-native --validate-matrix --output "$ROOT"
```

Before it launches anything, the darwin-native profile binds the test binary to the candidate ([#1528](https://github.com/GridCastIO/quicquic-go/issues/1528), protocol D4 A) with `candidate_binding.py`. The source checkout (`--source`, by default the checkout holding the driver) must be clean, at the candidate commit and at the recorded tree; the binary's package must be in that checkout's main module; and every file its build reads must be in the recorded tree. For a `go test` binary those are the files E1's selector lists, including the package's test files. For a `go build` binary, such as X13's relay, they are its production sources only ([#1577](https://github.com/GridCastIO/quicquic-go/issues/1577)), so an ignored test-only file beside it does not refuse it. A fresh rebuild with the toolchain, flags and environment the binary records about its own build must then be byte-identical to it, and the checkout must be unchanged afterwards. A binary built from another commit with identical settings therefore fails on its digest. The rebuild passes only `-tags` and `-trimpath`, because the go command's output depends on which flags were given and not only on the settings it records: an explicitly given default such as `-buildmode=exe`, `-compiler=gc` or `-buildvcs=false` changes the bytes. So build with the protocol's commands as written, with no other flags in the command or in `GOFLAGS`, and keep `$BIN` and `$OUT` outside the checkout so it stays clean. The receipt records the snapshot as `source` and the binding as `test_binary_binding`. Validation refuses a Darwin receipt without them, naming the missing binding, and requires the binding to name the receipt's own binary digest, commit and tree. The binding record's schema and its validator, `check_binding`, belong to `candidate_binding.py`; this readback and the X11 and X13 verdict readers all use them ([#1576](https://github.com/GridCastIO/quicquic-go/issues/1576)). Linux profiles are unchanged.

The ordinary control must pass `TestPicoquicOrdinaryControl/client` and `/server` exactly once from the compiled `integrationtests/self` binary. Discovery requires the tagged `darwin/arm64` binary to list exactly `TestPicoquicMultipathMatrix`. Validation reads both receipts back and requires one shared candidate, toolchain and build identity; neither receipt substitutes for the other. `--matrix` runs one scenario and role from the compiled root binary against `$PEER`, the `qgf-r17-peer` binary the build identity records, with the same arguments, controller, policy and timeouts as the Linux matrix (`--controller bbrv3` and `--policy aggregate` as in [Experimental BBR primary/backup](#experimental-bbr-primarybackup) and [Experimental BBR aggregate](#experimental-bbr-aggregate)). `--zero-vectors` takes the same `--binary`, `--test-binary` and `--build-identity`, so its receipt carries the matrix cases' identity, although its two tests launch no peer. Each receipt records its mode: `ordinary-control`, `matrix-discovery`, `matrix` or `negotiated-zero`. `--validate-matrix` on this profile reads every case receipt back with its native identity schema and #1528 binding, requires one identity across the cases and, for Reno, the negotiated-zero receipt, and writes `matrix-result.json` naming the profile. A receipt under another mode's label is refused. The profile still refuses `--smoke`. These receipts are example-level development evidence for one host and toolchain, not qualification; the qualification slices select toolchains, venues and executions.

## Native Linux ARM64 peer profile

[MP-ARM-P1 (#1507)](https://github.com/GridCastIO/quicquic-go/issues/1507) extends the same dispatcher and Go tuple/launch helpers with an explicit `linux-arm64-docker` execution profile for the unchanged picoquic (`fbd46d9a1f54ebf9397f2ee6355b5019ab379fb7`) and PicoTLS (`e446233b4100ebcdec60901c05bfb7f4cd369c5d`) pins and Debian `20261031T000000Z` snapshot. The pinned multi-arch base index (`golang:1.27.3-bookworm@sha256:d9b6a1beb9474adc2a1ce842573639b44b2a0dd49b6669f51d3821baf9ec37c9`) resolves to `sha256:e482b31b5d30c31f9e495f4b8cbdf41429b2d74955dfbcd9c0a904483d738390` on `linux/amd64` and `sha256:ae675cdbf1bb782b6de4a56b157c8f91a5c89a594d8fa6475bb71efc4be3cfcb` on `linux/arm64/v8`; the `Dockerfile` checks `dpkg --print-architecture`, `TARGETARCH` (when set), `BUILDARCH` for `arm64` (requiring a native ARM64 builder while keeping recorded emulated amd64 builds available), `uname -m`, the architecture-specific Go 1.27.5 archive SHA256 (`6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb` for `linux/arm64`), and `go version`.

The `linux-arm64-docker` profile requires a native `linux/arm64` Docker builder (no binfmt/QEMU substitution). `run.py` checks host architecture, `go version`, 64-bit little-endian ELF machine headers (`EM_AARCH64` on `linux-arm64-docker`, `EM_X86_64` on `linux-docker`) for both the peer binary and compiled test binary, `go version -m` build settings (`GOOS`, `GOARCH`, `-tags=picoquic`, `go1.27.5`), image-owned mode artifacts (`/usr/local/bin/picoquicdemo` and `/src/peer-control.test` for ordinary control; `/src/peer-matrix.test` for matrix discovery; `/usr/local/bin/qgf-r17-peer` and `/src/peer-matrix.test` for matrix and negotiated-zero), and `/src/build-packages.txt`, recording candidate, tree, image ID, base index/manifest, Debian snapshot, Go archive digest, kernel, peer pins, package digest and binary hashes in `ordinary-control`, `matrix-discovery`, `matrix` and `negotiated-zero` receipts. `--smoke` is refused. `--validate-native` and `--validate-matrix` also check the retained `docker-info.json`, `image-inspect.json` (including `Config.Env` `QGF_SOURCE_COMMIT`/`QGF_SOURCE_TREE`), and `build-packages.txt` from the selected immutable image against the receipts.

```sh
set -euo pipefail
mkdir "$OUT"
OUT=$(cd "$OUT" && pwd -P)
COMMIT=$(git rev-parse HEAD)
TREE=$(git rev-parse "${COMMIT}^{tree}")
CTX=$(mktemp -d)
PKG_CTR=""
trap 'rm -rf "$CTX"; [ -n "$PKG_CTR" ] && docker rm -f "$PKG_CTR" >/dev/null 2>&1 || true' EXIT
git archive --format=tar "$COMMIT" | tar -x -C "$CTX"
test "$(docker info --format '{{.Architecture}}')" = aarch64
docker info --format '{{json .}}' > "$OUT/docker-info.json"
CONTAINER_USER=$(python3 -B -c \
  'import json, pathlib, sys; opts = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")).get("SecurityOptions"); print("0:0" if isinstance(opts, list) and any(isinstance(o, str) and "name=rootless" in o.split(",") for o in opts) else sys.argv[2])' \
  "$OUT/docker-info.json" "$(id -u):$(id -g)")
docker build --platform linux/arm64 -f "$CTX/interop/multipath/Dockerfile" \
  --build-arg QGF_SOURCE_COMMIT="$COMMIT" \
  --build-arg QGF_SOURCE_TREE="$TREE" \
  --iidfile "$OUT/image-id.txt" "$CTX"
IMAGE_ID=$(cat "$OUT/image-id.txt")
docker image inspect "$IMAGE_ID" > "$OUT/image-inspect.json"
test "$(docker image inspect "$IMAGE_ID" --format '{{.Architecture}}')" = arm64
PKG_CTR=$(docker create --platform linux/arm64 --network none "$IMAGE_ID")
docker cp "$PKG_CTR:/src/build-packages.txt" "$OUT/build-packages.txt"
docker rm -f "$PKG_CTR" > /dev/null
PKG_CTR=""
docker run --rm --platform linux/arm64 --network none \
  --user "$CONTAINER_USER" \
  -e QGF_IMAGE_ID="$IMAGE_ID" -e PYTHONDONTWRITEBYTECODE=1 \
  -e HOME=/tmp -e GOCACHE=/tmp/go-build -e GOPATH=/tmp/go \
  -v "$OUT:/results" "$IMAGE_ID" \
  --profile linux-arm64-docker --binary /usr/local/bin/picoquicdemo \
  --test-binary /src/peer-control.test --output /results/ordinary-control
docker run --rm --platform linux/arm64 --network none --entrypoint python3 \
  --user "$CONTAINER_USER" \
  -e QGF_IMAGE_ID="$IMAGE_ID" -e PYTHONDONTWRITEBYTECODE=1 \
  -e HOME=/tmp -e GOCACHE=/tmp/go-build -e GOPATH=/tmp/go \
  -v "$OUT:/results" "$IMAGE_ID" \
  -B interop/multipath/run.py --profile linux-arm64-docker --discover-matrix \
  --test-binary /src/peer-matrix.test --output /results/matrix-discovery
python3 -B interop/multipath/run.py --profile linux-arm64-docker --validate-native --output "$OUT"
```

Both bind-mounted `docker run` invocations pass `--user "$CONTAINER_USER"`, derived once from `$OUT/docker-info.json` `SecurityOptions`: `0:0` on an operator-owned rootless Docker daemon (where container UID/GID `0:0` maps to the invoking host user's UID/GID while positive container UIDs map to subordinate host UIDs without write access to `$OUT`), and `"$(id -u):$(id -g)"` on rootful Linux Docker and Docker Desktop so retained mode-`0700` peer directories remain owned and readable by the artifact owner. Podman, rootful `userns-remap`, and rootless daemons owned by a different host user are outside this heuristic.

In P1 (pre-activation), ordinary-control execution and matrix discovery provided example-level adapter evidence while public Linux ARM64 multipath admission stayed closed until Q2. With Q2 ([#1510](https://github.com/GridCastIO/quicquic-go/issues/1510)) public activation on `main` (see the [Linux ARM64 support record](../../docs/audits/2026-12-01-linux-arm64-multipath-q2-support.md)), the `linux-arm64-docker` profile runs the full Reno 16-case matrix plus separate `negotiated-zero` evidence (`--zero-vectors`) and the BBR primary/backup (6 cases) and BBR aggregate (6 cases) matrices (`--controller bbrv3` / `--policy aggregate`), and continuing native ARM64 peer CI runs in [`.github/workflows/multipath-interop-linux-arm64.yml`](../../.github/workflows/multipath-interop-linux-arm64.yml). The [implementation plan](../../docs/adr/2026-11-19-linux-arm64-multipath-implementation-plan.md#p1--build-the-pinned-native-arm64-peer-and-ordinary-controls) owns P1's adapter contract; the transport integration suite owns the fixture.

## Native deadline qualification

[E6 (#1020)](https://github.com/the-sarge/quic-go-fast/issues/1020) runs six native classes on real UDP sockets, once each on Go 1.26.11 and 1.27.4: 12 instances. [MP-ARM-E1 (#1506)](https://github.com/GridCastIO/quicquic-go/issues/1506) extends `native_qualification_test.go` (`//go:build nativequal && linux && (amd64 || arm64)`) and `native_qualification.py` to explicit Linux `amd64` and `arm64` identities, binding each selected compiler, `GOROOT`, `src/internal/poll/fd_unix.go` digest, and compiled ELF64 test binary to A0's prepared toolchains (`--toolchain-prefix`, `GOTOOLCHAIN=local`) while preserving existing `amd64` `PATH`/`GOTOOLCHAIN` behavior. The transport test suite owns both, and retirement requires equivalent replacement or support removal.

Run accounting regressions with the discovery command above. Full execution needs native Linux `amd64` or `arm64` with `strace`, `nft`, `ip`, `unshare` and passwordless `sudo`, and it charges the applicable qualification protocol. This command is one explicit invocation, not a per-push campaign, and it stops at the first failure:

```sh
python3 interop/multipath/native_qualification.py --candidate "$(git rev-parse HEAD)" --output /path/to/new/results
```

On the A0 Linux ARM64 guest (`infra-garm-warm-linux-arm64`), use `--arch arm64 --toolchain-prefix /home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains` (add `--build-only` for build/attribution verification without executing the six-class or privileged fault-injection campaign; `--build-only` never claims qualification pass).

**Current ARM64 smoke and race checks (post-Q2 activation):** With `linux/arm64` admitted in Q2 ([#1510](https://github.com/GridCastIO/quicquic-go/issues/1510)), `TestMultipathPublicRefusal` intentionally skips on `linux/arm64`, so the historical pre-activation E1 Bash recipe below will exit on that skip on current revisions. For a working native Linux ARM64 smoke, `-race`, and public acceptance procedure on both Go `1.26.12` and `1.27.5`, run the Q1/D11 X3, X4, and X5a–X5c checks in [`.github/workflows/multipath-linux-arm64.yml`](../../.github/workflows/multipath-linux-arm64.yml) (documented in the [Q1 execution protocol](../../docs/adr/2026-11-30-linux-arm64-multipath-q1-protocol.md#concrete-command-inventory)).

**Historical pre-activation E1 procedure ([pre-activation baseline `686978f2e`](https://github.com/GridCastIO/quicquic-go/blob/686978f2eb2fd64b631059277ecff5e86765cba5/interop/multipath/README.md), originally added in [E1 `2df4371f3`](https://github.com/GridCastIO/quicquic-go/blob/2df4371f37b9738e3f2bbd3ee99ff03244beff63/interop/multipath/README.md)):** Preserved verbatim below for `test_native_qualification.py`'s `ReadmeArm64RecipeTests`. Before Q2 activation, when Linux ARM64 public refusal was active, this procedure ran bound native ARM64 family/metadata/private-endpoint smoke, public refusal, and focused `-race` endpoint/shutdown/software-protection/BBR-credit/member suites on each prepared A0 pin (`go1.26.11`, `go1.27.4`) after unsetting `GOROOT`, verifying `go env` and all three A0 per-pin SHA-256 digests under `GOTOOLCHAIN=local`, and failing immediately on any test failure, `SKIP`, or missing/duplicate `PASS`:

```bash
set -euo pipefail
unset GOROOT
PREFIX=/home/josh.guest/.local/share/quicquic-go-mp-arm-a0/toolchains
SMOKE_REQUIRED=(
  TestReadECNFlagsIPv4 TestReadECNFlagsIPv6 TestReadECNFlagsDualStack
  TestSendPacketsWithECNOnIPv4 TestSendPacketsWithECNOnIPv6
  TestSysConnPacketInfoIPv4 TestSysConnPacketInfoIPv6 TestSysConnPacketInfoDualStack
  TestSysConnSendGSO TestSysConnSendShortSegmentLimit
  TestGROProbeOnTransportOwnedSocket TestGRONotEnabledOnCallerSuppliedSocket TestGRODisabledByEnv TestGROEndToEndLoopback
  TestNativeEndpointUDP TestNativeRouteLoopback
  TestMultipathPlatformAdmission TestMultipathPlatformMatchesExpectation TestMultipathPublicRefusal
)
RACE_REQUIRED=(
  TestNativeIOGrantValidation TestNativeIOStopAndJoin
  TestNativeEndpointMemberReturnPrecedesDeadlineReset TestNativeEndpointQueuedExpiry TestNativeEndpointClaimRevocation
  TestNativeEndpointSubmissionFacts TestNativeEndpointOverdueBorrow TestNativeEndpointMixedMemberGeometry
  TestNativeEndpointPartialMemberLeavesUntouchedSuffix TestNativeEndpointMemberBorrowAndCreditSurviveCancellation
  TestNativeEndpointDeadlineMemberFacts TestNativeNaturalTurnGroupsRealEmission TestNativeFrozenGroupSharedRefusalAndExpiry
  TestNativeGroupBarriersAndBounds
  TestNativeLiveCloseDuringCurrentWrite TestNativeCloseObligation TestNativeSealStopsCapturedProducers TestNativeParticipantLimit
  TestE24SoftwareCiphertextBeforeNativeAndFinalFence
  TestBBRNativeCreditPartialMember TestBBRNativeCreditRefusalDoesNotPack TestBBRNativeLargeMemberOutcomes
  TestNativeProtectionCoalescedScope TestNativeSoftwareBuffersSurvivePrimaryReplacement
  TestE23HardwareFallbackKeepsOneSlotAcrossReplacement TestNativeSegmentedRegistrationMismatchSettles
  TestE07WriterOOBScratch TestE17SharedOOBNativeRetries
)
run_required() (
  local required_ref="${1}[@]"
  shift
  local log
  log="$(mktemp)"
  trap 'rm -f "$log"' EXIT
  "$@" | tee "$log"
  if grep -Eq '^[[:space:]]*--- SKIP:' "$log"; then
    echo "ERROR: skipped test observed" >&2
    return 1
  fi
  local name count rc
  for name in "${!required_ref}"; do
    count=0
    rc=0
    count="$(grep -Ec "^--- PASS: ${name} \\(" "$log")" || rc=$?
    if [ "$rc" -gt 1 ]; then
      echo "ERROR: grep failed checking ${name} (exit ${rc})" >&2
      return 1
    fi
    if [ "$count" -ne 1 ]; then
      echo "ERROR: expected exactly 1 PASS for ${name}, observed ${count}" >&2
      return 1
    fi
  done
)
verify_a0_pin() {
  local ver="$1" bin_sha="$2" compile_sha="$3" poll_sha="$4"
  local goroot="${PREFIX}/${ver}"
  local gobin="${goroot}/bin/go"
  if [ -L "$goroot" ] || [ ! -x "$gobin" ]; then
    echo "ERROR: invalid A0 pin ${goroot}" >&2
    return 1
  fi
  printf '%s  %s\n%s  %s\n%s  %s\n' \
    "$bin_sha"     "${goroot}/bin/go" \
    "$compile_sha" "${goroot}/pkg/tool/linux_arm64/compile" \
    "$poll_sha"    "${goroot}/src/internal/poll/fd_unix.go" | sha256sum -c -
  local kv key want got
  for kv in \
    "GOVERSION=${ver}" \
    "GOROOT=${goroot}" \
    "GOOS=linux" \
    "GOARCH=arm64" \
    "GOTOOLCHAIN=local"; do
    key="${kv%%=*}"
    want="${kv#*=}"
    got="$(env -u GOROOT GOTOOLCHAIN=local "$gobin" env "$key")"
    if [ "$got" != "$want" ]; then
      echo "ERROR: ${ver} go env ${key}: got '${got}', expected '${want}'" >&2
      return 1
    fi
  done
}
run_pin() {
  local ver="$1" bin_sha="$2" compile_sha="$3" poll_sha="$4"
  verify_a0_pin "$ver" "$bin_sha" "$compile_sha" "$poll_sha"
  run_required SMOKE_REQUIRED env -u GOROOT GOTOOLCHAIN=local "$PREFIX/$ver/bin/go" test -count=1 -v -run \
    '^(TestReadECNFlags(IPv4|IPv6|DualStack)|TestSendPacketsWithECNOn(IPv4|IPv6)|TestSysConnPacketInfo(IPv4|IPv6|DualStack)|TestSysConnSend(GSO|ShortSegmentLimit)|TestGRO(ProbeOnTransportOwnedSocket|NotEnabledOnCallerSuppliedSocket|DisabledByEnv|EndToEndLoopback)|TestNativeEndpointUDP|TestNativeRouteLoopback|TestMultipathPlatform.*|TestMultipathPublicRefusal)$' .
  run_required RACE_REQUIRED env -u GOROOT GOTOOLCHAIN=local "$PREFIX/$ver/bin/go" test -race -count=1 -v -run \
    '^(TestNativeIOGrantValidation|TestNativeIOStopAndJoin|TestNativeEndpoint.*|TestNativeNaturalTurnGroupsRealEmission|TestNativeFrozenGroupSharedRefusalAndExpiry|TestNativeGroup.*|TestNativeLiveCloseDuringCurrentWrite|TestNativeClose.*|TestNativeTransportClose.*|TestNativeAbortReleasesParticipant|TestNativeRouteExclusions|TestNativePathSwitch.*|TestNativeSharedWakeSurvivesOtherEndpoint|TestNativeSealStopsCapturedProducers|TestNativeParticipantLimit|TestE24SoftwareCiphertextBeforeNativeAndFinalFence|TestBBRNative.*|TestNativeProtectionCoalesced.*|TestNativeSoftware.*|TestE23HardwareFallback.*|TestNativeSegmentedRegistrationMismatchSettles|TestE07WriterOOBScratch|TestE17SharedOOBNativeRetries)$' .
}
run_pin go1.26.11 \
  2c77b9243b17c9d5ecd5983acbdeaee36d470a9b62a2952f1279c319cc9b97fb \
  fcd8ab38428db95acaa3e732570798c354ccbf8521394396acc29549c3e69d68 \
  689fb78bb32b8e810fa1dd2ded475a79574f24a8f40260af2d4a3273392bc2cc
run_pin go1.27.4 \
  59c65090beeda377c09007eb8fae1c6aadf0a7b551e65ee13d461092d29e8005 \
  4070e0e743ba23672219a3687a1f9bfb489fa5c95bfb6584b4f33932339f92ef \
  675f74e8cbfc73170e08b43947c131706cd59e498d722555fe3b793618f5f162
```

Historically (before Q2 activation), public Linux ARM64 multipath admission stayed closed; with Q2 ([#1510](https://github.com/GridCastIO/quicquic-go/issues/1510)), `linux/arm64` is admitted on `main` (see the [Linux ARM64 support record](../../docs/audits/2026-12-01-linux-arm64-multipath-q2-support.md)).

`EAGAIN-to-deadline`, `retry-fallback` and `queued-expiry` run under strace. Their timing is attributed separately and never compared to the 20 ms tolerance. The other three classes are uninstrumented and are compared to it. The GSO `EIO` in `retry-fallback` is simulated by a test wrapper, because this kernel gave no real trigger. Everything after it is native. See the [re-audit](../../docs/audits/2026-11-03-e6-native-qualification-reaudit.md) for the method and the receipt for the executed identities.

## Native Darwin granted scalar fixture

[MP-MAC E1 (#1485)](https://github.com/GridCastIO/quicquic-go/issues/1485) adds `TestNativeDarwinScalar` in the root package (`native_darwin_fixture_test.go`, `//go:build darwin`) and its case runner `native_darwin.py`. The fixture reaches the real private write grant on loopback sockets. For IPv4-only, IPv6-only and a dual-stack socket's mapped IPv4 and native IPv6 delivery, it reads a CE-marked datagram on the granted socket with its source, packet-info destination and interface, then sends an ECT(0) reply through the granted writer, passing that packet info as control data, checks that the peer sees the granted address and port, and joins. It also checks repeated, held-socket, connected-socket and send-thread-QoS grant refusals, and that write and deadline authority return to the caller after the join. Without `NATIVE_DARWIN_RECORD` the cases are ordinary Darwin development tests and write nothing.

The runner requires native Darwin arm64 (Rosetta is refused). It builds one test binary for the requested `--toolchain` (default `local`) with `CGO_ENABLED=0`, `GOARCH=arm64` and `-buildvcs=false`, records the source commit, the built working tree's hash (taken before any output exists) and whether it equals HEAD's tree, and refuses a build that reads a main-module file, as `go list` reports the test build's inputs, that the recorded tree omits. It also records the toolchain, build mode, binary hash and native identity, and runs each case once in its own process group under a timeout, killing and reaping the group on timeout. A missing, duplicate, unknown, skipped, failed, unrecorded or mismatched case, or a case record whose socket tuples contradict its family, fails the run; it stops at the first failure and writes a status only for a complete passing run, then reads its `results.json` back against one declared results shape. `--validate RESULTS` repeats that readback.

```sh
python3 interop/multipath/native_darwin.py --output /path/to/new/results
```

A passing run is ordinary local smoke evidence for the endpoint method (`support_receipt: false`), not qualification or a support receipt. Native timing, pressure and exact-candidate family/metadata/ECN receipts are bound by later MP-MAC slices. The transport test suite owns the fixture and runner; retire them with equivalent replacement or removal of the Darwin support profile, preserving accepted receipts.

## Native Darwin blocked-writer method

[MP-MAC E2 (#1486)](https://github.com/GridCastIO/quicquic-go/issues/1486) adds `TestNativeDarwinBlockedWriter` (`native_darwin_writer_test.go`, `//go:build darwin`) and the runner's `blocked-writer` profile. The runner's default `scalar` profile is E1's case set, plus E3's `scalar-contention` (below). `results.json` (`native-darwin-run/v2`) records its profile. Readback checks the build mode, cases and each case's test selector against that profile, and `--validate` with `--profile` also requires that profile. A v1 results file from E1 no longer validates; no v1 receipt was accepted. Except for `active-close-join`, each E2 case runs the production endpoint writer over a recorder that forwards to a real loopback socket. The recorder notes each claim's installed deadline, native calls, injected errors, native return and final deadline reset.

The forced-traversal cases adapt the [archived Darwin trigger](../../docs/audits/2026-09-22-darwin27-errors/protocol.md). Each of the first three requests a 4096-byte send buffer on a fresh socket, reads back its capacity B and checks an ordinary ECT(0) positive control. It then offers one raw datagram of exactly B bytes, in typed storage of that size, with valid ECT(0) control. Each part fits B and together they exceed it, so the nonblocking `sendmsg` returns EAGAIN and the Go poller waits until the request's absolute deadline. A case counts the wait only when a goroutine stack shows the endpoint's writer in `internal/poll.(*pollDesc).waitWrite` while it still holds that request's unpublished borrow. Each case runs in its own process and builds this same current-write witness:

- `eagain-to-deadline`: the request's own deadline is installed, and the call returns at it as uncertain. The deadline is reset, and the successor gets its own deadline and is the next datagram the peer sees.
- `queued-expiry`: a queued request with an earlier deadline expires unsubmitted and unclaimed while the writer still waits. `queued_expiry_ms` runs from the queued deadline to the endpoint's terminal decision for the queued member (its `returnedAt`). `queued_publication_ms` runs from that decision to the fixture's observation of the result, so collection delay never counts as expiry. The case refuses a missing decision, a decision before the queued deadline and a decision after the observation.
- `active-close-join`: on the production granted `Transport`, whose endpoint writes to the socket with no recorder, the held request keeps its absolute deadline. `Transport.Close` returns while the borrow is held, a canceled `waitNativeIOStopped` is not the join, and the join follows the native return. Afterward the caller's untouched write succeeds, which shows the writer reset its expired deadline.
- `bbr-protected-close-join` is described below.

The fixture labels each forced-traversal observation `native-traversal`, or the class that stops it: `expired-before-dispatch`, `stale-deadline`, `missing-native-return`, `reset-failure`, `simulated` or `no-witness`. The classes are checked in that order, so an earlier failure class takes precedence. Only an uninjected call on the real socket can be `native-traversal`; an otherwise complete observation with an injected error or a non-socket writer is `simulated`. The runner refuses every class except `native-traversal` for these cases, and checks that each record's witness, deadline, return, reset and injection facts agree. Recorded cases also report their native calls. Records carry `traced: false`, because their timing is untraced. Timing is recorded but never judged here.

The other three cases stay separately classified:

- `first-send-eperm` injects EPERM before a native retry and is `simulated`.
- `constructed-segmentation-prefix` sends a constructed segmented member as scalar UDP, then its prefix after an injected EAGAIN. It is `constructed`, not Darwin packet construction.
- `scalar-emsgsize` is native size feedback: a B+1-byte datagram is unsubmitted and is not backpressure.

The seventh case, `expired-before-dispatch-successor`, is the execution protocol's D15 A observation of expiry before dispatch with successor progress ([#1571](https://github.com/GridCastIO/quicquic-go/issues/1571)). A request that has already expired when the writer reaches the claim boundary is never claimed: the endpoint publishes it unsubmitted and unclaimed, which `queued-expiry` already covers. So the recorder holds the writer in the claim's deadline setup, after forwarding the request's deadline to the real socket, until that deadline has passed. The production writer then refuses the submission itself: it makes no native call, returns deadline exceeded with 0 accepted, 0 uncertain and 1 unsubmitted, and resets the socket's deadline. A successor claim with its own deadline is then written natively, with one uninjected call, and is the next datagram the peer reads.

The record identifies both claims (`expired_claim` 1 and `successor_claim` 2, after the positive control at claim 0) and their registrations, and it states the construction as `expired_during: deadline-setup`. The expired claim's class is `expired-claim-unsubmitted`, its own success class. The same claim is still `expired-before-dispatch` under the traversal classification, and the runner keeps refusing that class for the three traversal cases. The case records `injected: 0` and `traced: false`. The case requires that the claim's deadline was installed on the socket before it passed. The record has no poller witness, no native return time and no timing verdict for the expired claim, which makes no native write. The endpoint still requires the whole borrow, including the hold and the deadline reset, to complete before the deadline plus its 20 ms tolerance; otherwise it faults (`overdue` or `late-return`) and the case fails. Because of that timing, this case builds only with `nativequal`, like the traversal cases.

`TestNativeDarwinWriterMethod` checks the recorder and classes with simulated I/O. It covers the unchanged request deadline, injected errors, expiry before dispatch, an interrupted observation whose cleanup waits for the native return, and a failed final reset. It also covers a claim that expires in deadline setup: how its claim and successor claim are identified, and its class with each of that class's failure names. For the protected-member case, it covers a bbrv3 member held by a gated simulated writer through an active close, with each borrow sample and the join. It also covers a member without a plan (`unprotected`), a Reno member (`not-bbr`) and each lifetime failure class.

The eighth case, `bbr-protected-close-join`, is the execution protocol's D13 A witness for BBR protected members ([#1570](https://github.com/GridCastIO/quicquic-go/issues/1570)), the BBR analogue of `active-close-join`. It is a recorder case. Its socket requests a 1200-byte send buffer, so B is one standard-size packet. A bbrv3 test connection's native ordinary sender builds one 1-RTT packet of exactly B bytes through production construction and handoff. The packet carries a frozen native protection plan, which the writer has yet to apply, and the BBR reservation credit. The positive control is a smaller protected BBR member that the peer reads with ECT(0) and opens with the connection's 1-RTT opener. The trigger then waits in the Go poller like the other traversal cases, and the connection's sender closes during that held write. The record shows these facts:

- The member is borrowed in the call (`borrowed_in_call`) and when the close returns (`close_returned_while_borrowed`). Borrowed means: the writer's current token is the member's unpublished request, the buffer has its one reference, and the plan is still bound to that buffer. After the close returns, the same request's native call is still in the Go poller's write wait, and the native return is timed after the close began.
- The recorder samples the same borrow on the writer right after the native call returns (`borrowed_at_native_return`) and after the final deadline reset returns (`borrowed_at_fence`). The join is still open at the fence.
- When the closed sender's participant retires (the join), the buffer and plan have been released (`released_at_join`).
- The plan was fully applied when the native call began, and the bytes handed to that call open under the peer's opener (`protected_by_writer`, `native_ciphertext_opened`).
- Afterward, the fixture's own successor is the next datagram the peer reads, and the endpoint did not fault.

The fixture labels the lifetime `borrowed-through-fence`, or the first failure in this order: `unprotected` (no plan), `not-bbr`, `plaintext-at-native-call`, `released-during-call`, `released-at-return`, `released-before-fence` or `not-released`. The runner refuses every other lifetime by name. The trigger's claim makes exactly one native call (`native_calls` 1), and that call forwards the IPv4 `IP_TOS` control message alone (`control_bytes` 16). The case also carries the traversal and recorder facts, plus `controller` (`bbrv3`), `bbr_credit`, `protection_plan`, `control_opened`, `joined_after_return`, `successor_delivered`, `faulted` and `close_to_join_ms`. The case never skips: a sealer without the deferred protection capability fails it.

Ordinary Darwin test runs include only the three separately classified cases. The expired-claim case and the forced-traversal cases build only with the `nativequal` tag, which only the `blocked-writer` profile selects. The profile has eight cases. The protocol's X2 row still names seven cases, so the owner reapproves the amended row before X2 runs this profile. Running that profile is separately authorized native work under Q1, not readiness execution:

```sh
python3 interop/multipath/native_darwin.py --profile blocked-writer --output /path/to/new/results
```

The profile records `support_receipt: false`, and a missing witness never counts as safe native deadline behavior. E2 also selects existing endpoint tests for focused race runs on return before deadline reset, queued expiry, the borrow and shutdown: `TestNativeEndpointMemberReturnPrecedesDeadlineReset`, `TestNativeEndpointQueuedExpiry`, `TestNativeEndpointOverdueBorrow`, `TestNativeEndpointExpiredClaimAndNextDeadline`, `TestEndpointPublicQueuedExpiryAndClose`, `TestEndpointPublicOverdueBorrow`, `TestNativeIOStopAndJoin` and `TestNativeLiveCloseDuringCurrentWrite`. Q1 binds the command and Q2 runs it on its exact candidate; `--print-race-command` prints it.

## Native Darwin scalar contention and socket-pressure observation

[MP-MAC E3 (#1487)](https://github.com/GridCastIO/quicquic-go/issues/1487) adds the `scalar-contention` case to `TestNativeDarwinScalar` and the bounded socket-pressure observation `TestNativeDarwinPressure` (`native_darwin_contention_test.go`, `native_darwin_pressure_test.go`). Both start the endpoint's real writer on a real unconnected loopback socket through an observer that delegates every write and deadline call and keeps bounded aggregates, so it never blocks the writer. One producer per participant offers scalar requests on its two path lanes and its control lane. Every participant attaches before any producer offers, and one barrier then releases the producers together. A refused attach fails the case with the attach error before any offer: the attached participants are detached, the endpoint is joined and nothing is recorded. A fault after every participant attached gives the observation the status `interrupted`; the `scalar-contention` development case then fails, while a settled `socket-pressure` observation is recorded as `interrupted`. The record keeps each lane's offers, admissions, capacity refusals, closures, results, withdrawals, accepted/uncertain/unsubmitted datagrams, failed results, publication diagnostics, peak occupancy and longest time from a natively attempted member's return to the producer taking its result (an upper bound on the time to publication; a native size error counts as attempted, and work that ended locally adds no sample); each participant's peak occupancy and whether every participant finished inside the window; the writer's native writes, longest write, writes over the endpoint tolerance, errors by class (`enobufs`, `eagain`, `emsgsize`, `deadline`, `other`) and pressure waits; dropped diagnostics; and any endpoint fault. Every producer is joined, then the writer, before the sockets close; the diagnostic sink runs outside the writer's fence, so the fixture then waits up to the endpoint tolerance for its backlog, which touches only the fixture's counts. The endpoint's admission, fairness and result classification still own the behavior.

A pressure wait is a native write entered before its write deadline that returned a timeout; a deadline that passes between entry and the socket's own check also counts, so an observed wait is example-level evidence. A complete observation without one reports `pressure_wait: not-observed`, a valid negative. A dropped or undelivered diagnostic makes the observation `incomplete-coverage`, and a load that some participant didn't finish within its window, or whose endpoint closed or faulted, is `interrupted`, even if its last results were drained during cleanup; both report `unknown` instead of a negative. Immediate local errors such as ENOBUFS are counted as errors, not waits. The runner recomputes status and pressure result from the recorded facts and rejects a record whose lane, datagram or writer counts don't add up, or whose observed pressure wait has no uncertain member in a failed result while nothing was withdrawn. The `scalar-contention` development case must be complete and fault-free with progress on every lane; it asserts nothing about native pressure.

Readback of a `socket-pressure` record requires exactly the execution protocol's D7 load ([#1564](https://github.com/GridCastIO/quicquic-go/issues/1564)), the merged `nativeDarwinPressureLoad`:

- 16 participants;
- 64 requests;
- 32 members;
- a 1200-byte payload;
- `budget_ms` 1000;
- `window_ms` 20000.

The pin applies both when the runner reads a case record and under `--validate`. `scalar-contention` keeps its own development load.

Both contention cases also refuse a writer whose native `writes` exceed the admitted members, the sum of the lanes' admitted requests times `members`. The bound comes from the producer's members: each is one scalar datagram with no connection write state, so the first-send EPERM retry and segmentation never apply. The endpoint therefore makes at most one native call per admitted member, and at most 98,304 for the D7 load. The Go fixture checks the same bound.

The pin and the bound don't change the window rule: there is no cutoff, so `status` and `pressure_wait` keep their meaning. `max_write_ns` and `long_writes` stay reported, and duration alone never makes a pressure wait. A write that entered before its deadline, took at least the tolerance and returned a deadline error counts in both `long_writes` and `deadline_waits`.

The pressure observation builds only with the `nativepressure` tag, so default development tests never launch it. `--profile pressure` builds with that tag and runs its one case once with no retry. Its `native-darwin-run/v2` results record the profile and build mode and are read back against that profile, like E2's `blocked-writer` results; the `scalar` profile's results include `scalar-contention`:

```sh
python3 interop/multipath/native_darwin.py --profile pressure --output /path/to/new/results
```

Synthetic development tests over a gated native side (`TestNativeDarwinContentionAccounting`, `TestNativeDarwinContentionObservations`) show real progress, refused lanes, immediate ENOBUFS, a pressure wait, missing observer coverage, a valid negative result, cleanup of an interrupted load, a faulted endpoint, a load finished outside its window and native-return timing. Whether a native pressure wait occurs is unknown until the protocol that Q1 binds runs its attempts; this observation is not E2's induced blocked-writer traversal.

## Aggregation comparison and BBR revalidation (retired)

[B5 (#1044)](https://github.com/the-sarge/quic-go-fast/issues/1044) measured the [controller-matched aggregation arms](../../docs/adr/2026-10-24-multipath-bbr-plan.md#controller-matched-aggregation-arms) and revalidated BBR primary/backup; its [receipt](../../docs/audits/2026-11-14-multipath-b5-receipt.md) records the results. [B6 (#1045)](https://github.com/the-sarge/quic-go-fast/issues/1045) published the outcome in the [support record](../../docs/audits/2026-11-14-multipath-b6-support.md) and retired these fixtures with the private evidence selection they ran through. The aggregation workload and driver (`aggregation_test.go`, `aggregation.py`) and the `--controller bbrv3` options of `run.py` and `ordinary_cost.py` remain at [`e048181a6`](https://github.com/the-sarge/quic-go-fast/tree/e048181a680f07dc7560f7df1667d8c065513583/interop/multipath). A later qualification adds its own fixture under its accepted plan.

`ordinary_cost.py --revalidate-cell CELL --cause TEXT` still reruns only the named Reno cells, for an existing cell that a later source change affects. The run records the cause in its identity and charges the reserve of the [program ledger](../../docs/adr/2026-10-24-multipath-reno-plan.md#program-qualification-ledger-and-sequencing).

## Ordinary workloads and native metric records

[MP-MAC C1 (#1490)](https://github.com/GridCastIO/quicquic-go/issues/1490) extends the R18 ordinary fixture (`ordinary_cost_test.go`, `ordinary_cost.py`) under its [plan slice](../../docs/adr/2026-11-19-macos-multipath-implementation-plan.md#c1--matched-ordinary-workloads-and-native-metric-records). The transport test suite owns it as a maintained verification aid; it retires with equivalent replacement or removal of the macOS support profile.

- **Matched workloads.** Reno and BBR run the same STREAM, DATAGRAM, mixed-bulk and stateless-reset response-pressure wirings in `--smoke-cell` and `--diagnostic-cell` modes. Where public admission exists, the opted-in server advertises multipath for both controllers. Earlier BBR stateless-pressure diagnostics ran their opted-in server without advertising, so their records are not like-for-like with these. The Linux Reno campaign inventory, its accounting and its thresholds are unchanged, and BBR or native records never count toward it. The Reno thresholds still judge Reno smoke/diagnostic pairs and the historical BBR stateless-pressure diagnostic; other BBR pairs report their ratios under `observations` with `judged: false`, passing on valid, uncontaminated records with no write error, premature close, timeout, flow that delivered no useful bytes or offered pressure that drew no stateless reset in either arm. An idle background flow is still a valid record, so the Reno thresholds judge its fair progress and a Reno campaign completes its inventory.
- **Platform profiles.** `--platform-profile linux-amd64` (the default) keeps the pinned Linux execution (`8-11`/`12-15`, `FIXTURE_CPUS`), VmHWM `rss_kb_*` fields and foreign-CPU contamination rule. `--platform-profile linux-arm64` ([MP-ARM-C1 (#1508)](https://github.com/GridCastIO/quicquic-go/issues/1508), activated in [MP-ARM-Q2 (#1510)](https://github.com/GridCastIO/quicquic-go/issues/1510)) extends the same Linux cell inventory, VmHWM `kB` collector and GSO requirement (`gso_capable` required on cells without `QUIC_GO_DISABLE_GSO`, including `mixed-bulk` and `stateless-pressure`) to native `Linux aarch64` (rejecting Docker Desktop LinuxKit), binding the exact A0 prepared toolchain (`--go-bin`, `--go-version go1.26.11|go1.27.4`, isolated `GOTOOLCHAIN=local`, exact A0 `bin/go`, `compile`, and `src/internal/poll/fd_unix.go` SHA-256 verified before execution, ELF64 `EM_AARCH64`), byte-identical candidate rebuild binding from the clean source checkout (`--source`), live guest venue + optional `--host-venue-receipt` A0 applicability (`bound`, `guest-only-unbound-host`, or `drift`), and disjoint role/counter CPU sets (`--server-cpus`, `--client-cpus`, `--counter-cpus`, defaulting to `0-3`/`4-7`/`0-7`) validated strictly against observed available session CPUs (`os.sched_getaffinity(0)` and online CPUs) with complete per-CPU `/proc/schedstat` and `ksoftirqd` counters, without applying amd64's 5% contamination verdict or claiming host P/E-core placement. With Linux ARM64 public admission (Q2, protocol `B4`/`D9` A), `ordinary_cost.py --platform-profile linux-arm64` grants through public `Transport.ConfigureMultipathIOV1`, advertises multipath, runs both `unregistered` and `opted-in` arms (including negotiated two-live-path `mixed-bulk`) in smoke/diagnostic mode (`judged: false`, no historical 2-hour quiet wait), and runs `--lifecycle-memory`; campaign mode remains amd64-only. `--platform-profile darwin-arm64` runs the `stream`, `datagram`, `mixed-bulk` and `stateless-pressure` cells unpinned on Darwin arm64. With Darwin 27 arm64 public admission (Q2, protocol D14), its opted-in arm grants through the public `Transport.ConfigureMultipathIOV1` and advertises multipath, as on Linux amd64, and every cell runs both arms: opted-in mixed-bulk negotiates one two-path connection. On a Darwin release outside that support the public grant refuses. Native summaries carry no verdict: Linux amd64 thresholds and foreign-CPU arithmetic do not transfer. A native smoke passes on valid records whose workloads succeeded, failing on the same `workload_failures` as an unjudged BBR smoke.
- **Metric records.** Each metric has `value`, `unit`, `source` and `available`; an unavailable metric has a `reason` and no value, never a zero. Each role records its platform identity and window `self_cpu` from `getrusage`; the producer marks only a negative CPU interval unavailable, and readback rejects such a record because the window then has no CPU evidence. The server records `peak_rss_at_sample` and `peak_rss_end` in the producer's unit with normalized `bytes`: Linux VmHWM in kB (Linux `ru_maxrss` survives `execve` from the driver), Darwin `ru_maxrss` in bytes. Reno and BBR both report `packets_lost_metric` from `ConnectionStats().PacketsLost (recovery v1)` and the matching `packets_lost` count. This connection snapshot can decrease after late ACKs. Read older records with their pinned driver. The legacy source counted Reno congestion events and supplied no BBR measurement. The client records total `useful_bytes`. Readback requires each of these metrics, available or not, to name its platform profile's collector (`PROFILES[...]["sources"]`, which the driver tests compare with the Go producers' constants); consumers that add metrics pin their own producers' sources.
- **Host activity.** `--host-sampler powermetrics` (native only) brackets each observation with the protocol's driver-stopped sampler, `powermetrics --format plist --samplers cpu_power -i 1000`, run as `/usr/bin/sudo -n /usr/local/libexec/quicquic-powermetrics driver-stopped` through the owner-installed wrapper described in [privileged host sampler](#privileged-host-sampler-and-x3-capture). The driver never acquires privilege: `-n` never prompts, so a missing grant is an immediate refusal. A refusal, early exit or short, malformed or unsupported record set yields `unavailable` or `inconclusive`, never a quiet host. `plistlib` parses the NUL-separated records, the raw bytes stay in `host.plist` (or a snapshot beside it after an unconfirmed stop, below), and clusters are labeled efficiency or performance from their `E`/`P` names; a sample that repeats a cluster name is inconclusive. A cluster's activity is `1 - idle_ratio - down_ratio`, weighted by `elapsed_ns` over the sampler's lifetime. Timestamps are not used: each `is_delta` sample spans the time since the previous one, so the samples are contiguous, and they count as covering the window only if, on the driver's monotonic clock, their total reaches the window's end from the sampler's launch, read before the sampler is spawned, and its start from the sampler's stop, read after it is reaped. The roles' wall-clock window is converted to that clock between two monotonic reads, and the earlier read bounds its start while the later one bounds its end. During an observation, SIGINT and SIGTERM raise only while the driver waits on a role; at launch, registration, teardown and sampler stop they are recorded and honored once teardown ends, with every role reaped and the sampler reaped or left unconfirmed, before the capture is parsed. Launching the roles and sampler adds no signal mask, and an inherited SIGINT ignore stays installed, so they inherit it. The CLI itself handles SIGTERM, so the children start with its default disposition. The sampler runs in its own session, so terminal interrupts reach only the driver. The driver stops it by closing its standard input, never by a signal, since under sudo it runs as root, and briefly masks both signals while it waits up to 5 s for the wrapper to exit. A sampler not reaped by then is `unavailable` ("not confirmed stopped", `joined: false`) and is left alone. It may still hold `host.plist` as its standard output and append to it, so the driver writes exactly the bytes it read to `host.snapshot.plist` beside it, never replacing or renaming the live file. In that record `raw_path`, `raw_bytes` and `raw_sha256` describe the snapshot, and `live_raw_path` and `live_raw_note` name the live file and say it may still grow. Every other record keeps its digest on `host.plist` and writes no snapshot. The driver's end of that pipe is its only handle on the sampler and is not inherited by the roles, so a driver that dies, even by SIGKILL, also stops the sampler. The tests show this with the real wrapper and a stand-in sampler but without sudo; that sudo passes the pipe through unchanged (no terminal, no I/O logging) is first exercised on the venue by Q2, and the wrapper's lifetime backstop covers it until then. The adapter tests use the recorded producer-shaped fixture `testdata/powermetrics/cpu_power.plist`, which was written in the documented plist shape rather than captured.
- **Darwin binding.** `--platform-profile darwin-arm64` binds `--binary` to `--candidate` before it creates output or launches a role, as the native Darwin peer profile above describes, and records the snapshot as the identity's `source` and the binding as the binary's `binding`. `--source` names the clean candidate checkout on `darwin-arm64` (and `linux-arm64` for clean source attribution) and is refused on `linux-amd64`, where nothing changes.
- **Darwin verdict.** `ordinary_cost.py --verdict --platform-profile darwin-arm64 --attempt 1=DIR --attempt 2=DIR --attempt 3=DIR --output NEW` judges one controller and cell from the accepted `$N/a$A` diagnostic attempt of each round ([#1569](https://github.com/GridCastIO/quicquic-go/issues/1569), protocol X11 under D12 A). It reads only each attempt's `identity.json` and `diagnostic.jsonl`, checks every record as readback does, and refuses an attempt from another profile, mode, candidate, binary, controller or cell, a CPU-profiled attempt, one whose binding is not `bind()`'s full record of its binary (method, byte-identical rebuild, typed fields, a clean source at the candidate commit and the binary's own digest), and one directory given for two rounds, before it writes anything. A binding refusal names the round, the attempt directory and `identity.json`. Reno is judged by R18's `judge_cell` arithmetic, unchanged, with rounds paired by N and memory in normalized bytes. BBR ratios are reported with `judged: false`. `verdict.json` names each input file by sha256, and the exit status is 0 only for a passing Reno cell or an unjudged BBR cell without workload failures. It runs nothing and changes no attempt.

The Go fixture builds with `-tags ordinarycost` on Linux amd64, Linux arm64 or Darwin arm64; `TestOrdinaryCostCells` is the per-wiring smoke, and its numbers are not measurements. On Linux arm64, `TestOrdinaryCostLinuxARM64Admission` verifies public admission, `ConfigureMultipathIOV1` granting, and failure-safe teardown under `-tags ordinarycost`; the tag-isolated pre-activation `ordinary_cost_linux_arm64_private_smoke_test.go` (`TestOrdinaryCostLinuxARM64PrivateGrantSmoke`) was retired in [MP-ARM-Q2 (#1510)](https://github.com/GridCastIO/quicquic-go/issues/1510) after raw evidence archival per Q1 `D12` A. These are semantic smoke results, not comparative cost conclusions.

## Privileged host sampler and X3 capture

Protocol decision D6 A ([#1552](https://github.com/GridCastIO/quicquic-go/issues/1552)) selects `powermetrics` with privilege for exactly two argument lists, both writing to standard output: `/usr/bin/powermetrics --format plist --samplers cpu_power -i 1000 -n 60` (X3) and the same without `-n 60` (X11, stopped by the driver). [`powermetrics_wrapper.py`](powermetrics_wrapper.py) is the reference source of the owner-installed wrapper that grants them. It accepts only the mode names `bounded` and `driver-stopped`, refuses anything else without launching, and passes the sampler's output and exit status through. It stops `powermetrics` (SIGTERM, then SIGKILL after 3 s, then reap) when its standard input reaches EOF, when it receives SIGTERM, SIGINT or SIGHUP, or after a 600 s lifetime backstop, which exits 75. It runs under `/usr/bin/python3 -I`. That is Apple's shim, which runs the Python of the developer tools `xcode-select` has selected (the Command Line Tools or an Xcode installation, Python 3.9 on the development host), so the wrapper stays Python 3.9 compatible, and the owner checks that interpreter before granting it (step 1).

[`sampler_capture.py`](sampler_capture.py) is the X3 capture reader: `python3 -B interop/multipath/sampler_capture.py --output DIR` runs the `bounded` mode through the same route and writes `capture.plist`, `capture.log` and the receipt `capture.json` into a new `DIR`, exiting 0 only if the capture passed. It holds the wrapper's standard input open until the output ends and timestamps each record's arrival on the monotonic clock, dated by the read that delivers the record's own last byte, its last non-whitespace byte. `powermetrics` places a NUL before each record after the first and leaves the final record unterminated; the reader treats each NUL as a separator, never as part of a record. It reads the clock just before launch and just after reaping. It applies the protocol's [sampler capture and contiguity check](../../docs/adr/2026-11-19-macos-multipath-execution-protocol.md#sampler-capture-and-contiguity-check) with the adapter's own per-record rules (`delta_records`):

- **Failed:** an unconfirmed stop, a nonzero exit, a malformed or cut record, an adapter rejection, a count other than 60, an arrival gap more than 50 ms from the later record's `elapsed_ns`, or a sum of `elapsed_ns` after the first record more than 100 ms from the first-to-last arrival interval.
- **Inconclusive:** fewer than two complete deltas.
- **Recorded only:** the time from launch to the first arrival.

The receipt also lists, by name only, the top-level keys beyond the adapter's and the kept `hw_model` and `kern_osversion`, plus every key path under `processor`, as input to X3 step 4. The tests use fakes for `sudo` and `powermetrics` and never run either.

Owner install (B2), done by the owner and never by the drivers or their tests:

1. Review `interop/multipath/powermetrics_wrapper.py` at the merged commit. Then resolve the interpreter that root would run. sudo resets the environment, so root follows the `xcode-select` choice and never a `DEVELOPER_DIR` override: run `env -u DEVELOPER_DIR /usr/bin/python3 -I -c 'import os, sys; print(sys.executable, os.__file__)'` and confirm that both paths and their parent directories are owned by root and writable by no group or other user.
2. Install it root-owned at the fixed path:

   ```sh
   sudo install -d -o root -g wheel -m 0755 /usr/local/libexec
   sudo install -o root -g wheel -m 0755 interop/multipath/powermetrics_wrapper.py /usr/local/libexec/quicquic-powermetrics
   ls -ld /usr/local /usr/local/libexec /usr/local/libexec/quicquic-powermetrics
   ```

   Each must be owned by root and writable by no group or other user.
3. Add a sudoers entry for that path and the two modes only, with `sudo visudo -f /etc/sudoers.d/quicquic-powermetrics`, replacing `<user>` with the account that runs the drivers:

   ```text
   Defaults!/usr/local/libexec/quicquic-powermetrics !use_pty, !log_input, !log_output
   <user> ALL = (root) NOPASSWD: /usr/local/libexec/quicquic-powermetrics bounded, /usr/local/libexec/quicquic-powermetrics driver-stopped
   ```

   The `Defaults` line keeps sudo from placing a terminal or log between the driver's pipe and the wrapper, so EOF reaches it.
4. Check the grant without launching anything: `sudo -n -l /usr/local/libexec/quicquic-powermetrics driver-stopped` and the same with `bounded` print the command. A command-specific listing reports the account's whole policy, so a general administrator rule can also list `… other`; instead, read `sudo -l`, which lists the matching entries in policy order, where the last match wins. Confirm that the only `NOPASSWD` entries naming the wrapper are the two exact command lines and that no general rule listed after them (one that would demand a password) also matches the wrapper. The drivers only ever ask for those two command lines, and `-n` keeps them from prompting.
5. To remove the grant, delete `/etc/sudoers.d/quicquic-powermetrics` and the wrapper.

## Negotiated lifecycle memory

[MP-MAC C2 (#1491)](https://github.com/GridCastIO/quicquic-go/issues/1491) adds a phase-labeled memory observation of one negotiated connection (`ordinary_cost_lifecycle_test.go`, `ordinary_cost.py --lifecycle-memory`) under its [plan slice](../../docs/adr/2026-11-19-macos-multipath-implementation-plan.md#c2--negotiated-lifecycle-memory-observation). It uses C1's metric record and peak-RSS collectors and is maintained and retired with them.

- **Lifecycle.** Only public interfaces drive it: `ConfigureMultipathIOV1` grants, the C1 multipath Config, `OpenPathV1` from a second granted transport, `AbandonV1`, `StateV1`, `WaitTransportDetachedV1` and `WaitMultipathIOStoppedV1`. The client role samples three phases, in order and no more: `negotiated-idle` (path zero live, validated and primary once `Dial` returns; no quiescence beyond that `StateV1` observation is claimed), `validated-backup` (the opened path live, validated and in backup use) and `retired` (that same path ID at the one qualifying state the run names with `--retired-lifecycle retained|closed`). `retiring` never qualifies, and a live path whose old transport detached after same-ID migration is not retired. The server role is the unsampled negotiated peer.
- **Samples.** Each sample records the path ID, the `StateV1` observation before and after the reading, which must be equal, and its matched comparison: `validated-backup` and `retired` name `negotiated-idle` of the same connection, which has none. An unnegotiated connection is refused before any sample, so an ordinary connection is never the backup control. `go_heap_live` is the heap that a forced `runtime.GC()` marked live (`runtime/metrics` `/gc/heap/live:bytes`), not resident memory; `peak_rss` is C1's lifetime peak at the sample, never memory held at the phase. Transport detachment and each transport's grant join are separate fields. Each role's `controller` is `Conn.CongestionControlV1()` of its established connection: a role whose connection runs another controller than the run requested fails, and a role that established none records none. Both role records carry `format` `mp-mac-c2-lifecycle-memory/1`, and readback admits no other revision, no nonzero role exit and no path ID outside the producer's `uint32`; `match_lifecycle` pairs only succeeded attempts.
- **Execution.** `--lifecycle-memory --retired-lifecycle STATE` runs one charged attempt with no rerun, the two roles as separate processes, reaps both on any failure, and reads the record back. `match_lifecycle` pairs two records for a comparison only when both come from the same platform profile and retired to the same state, with the same phases, roles and path IDs. Summaries carry no verdict; Q1 binds the comparison, its qualifying state and any threshold. `--platform-profile darwin-arm64` runs it too (protocol X12, `--retired-lifecycle closed`), unpinned, with the binary bound as for the cost cells; its `peak_rss` samples are Darwin `ru_maxrss` in bytes. On `--platform-profile linux-arm64`, with Q2 public admission (protocol X9, `--retired-lifecycle closed`), the driver pins server/client to validated CPUs (`0-3`/`4-7`), binds the candidate binary via `a0-rebuild-from-candidate/v1`, and reads Linux `VmHWM` in kB. `TestOrdinaryCostLifecycle` on admitted host profiles is the in-process wiring smoke for Reno and BBR, plus the unnegotiated, requested-retirement and detached-migration refusals; its numbers are not measurements.

## Experimental BBR primary/backup

[B9 (#1382)](https://github.com/the-sarge/quic-go-fast/issues/1382) restores `run.py --controller bbrv3` for exactly `useful-transfer`, `abandon-reopen-late-feedback` and `same-id-migration-rebinding`, each client/server. Pass the option to each `--matrix` invocation and to `--validate-matrix`; use a fresh results root. The fixture selects BBR with the public Config setter and reaches the ordinary public admission gate, with no product overlay. Per-case receipts bind the selected controller and exact candidate/build/kernel identity; the aggregate rejects missing, duplicate or mismatched cases. Timeouts and peer pins are unchanged.

The default remains Reno with the existing 16-case matrix and separate negotiated-zero evidence, including the required hosted job. BBR's six cases are a bounded primary/backup witness, not aggregate or full BBRv3 qualification. The [B9 support record](../../docs/audits/2026-11-15-bbr-b9-support.md) distinguishes the exact accepted ordinary-cost exceptions from raw failed verdicts. Historical B5 apparatus and receipts remain frozen.

## Experimental BBR aggregate

[B12 (#1385)](https://github.com/the-sarge/quic-go-fast/issues/1385) adds explicit public aggregate execution to the same six BBR cases. Pass `--controller bbrv3 --policy aggregate` to each `--matrix --scenario SCENARIO --role ROLE` invocation and to `--validate-matrix`, using a fresh results root. Aggregate requires BBR and the fixed matrix; receipt validation rejects mismatched policies. The default policy remains primary/backup, preserving B9 (#1382)'s historical primary/backup witness and the default hosted Reno inventory.

The aggregate useful-transfer case adds one bounded phase that activates both live paths, snapshots sent STREAM traffic after activation and requires new useful traffic on both while both remain active. DATAGRAM checks remain; lifecycle cases keep their deliberate per-path preference. The [B12 support record (#1385)](../../docs/audits/2026-11-15-bbr-b12-support.md) owns this finite aggregate witness, which is not full BBR qualification or a universal performance promise.

[MP-MAC-P2 (#1489)](https://github.com/GridCastIO/quicquic-go/issues/1489) adds fresh DATAGRAM ingress to that phase. The C adapter's DATAGRAM callback writes one `ingress v1 datagram path P length N head HEX` record per callback, where `P` is the ingress path picoquic passes to the callback when path callbacks are enabled, and `HEX` is up to the first 16 payload bytes. Payloads starting with `W` are witness payloads and are not echoed. After activating both paths, the Go matrix takes a fresh random nonce, the peer record cursor and per-path sent DATAGRAM counters. Each of the existing at most 64 offer rounds checks that both paths are `live` and `active`, sends four nonce-tagged sequence payloads and keeps the STREAM exchange. The phase passes only when the peer reports a fresh receipt for an offered payload on each of paths zero and one, and both paths are still live and active at the phase end. Receipts read before the cursor, payloads carrying another nonce, echo payloads and repeated receipts do not count. A nonce-matched payload that was never offered, or a malformed record, fails the phase. Sender deltas are logged as scheduling evidence only. `TestPicoquicMatrixIngressWitness` runs five recorded-receipt cases (fresh receipts on both paths, pre-activation or wrong-phase receipts including lost eligibility, duplicates, one-path delivery and sender-only progress), and `TestPicoquicMatrixIngressRecord` checks the record shape. Both run with the image's accounting tests. In both roles of every useful-transfer run, including the default Reno primary/backup inventory, the matrix also checks that the peer reports the path that carried each echoed DATAGRAM as its ingress path. That check covers the receipt producer, not aggregate scheduling. No live aggregate run comes with this change: native Darwin execution waits for qualification, and a further Linux aggregate run needs its own approved inventory. The [implementation plan](../../docs/adr/2026-11-19-macos-multipath-implementation-plan.md#p2--fresh-aggregate-datagram-ingress-witness) owns this contract.

[B11 (#1384)](https://github.com/the-sarge/quic-go-fast/issues/1384) reintroduced a finite comparison runner for the replacement policy; [its positive receipt](../../docs/audits/2026-11-15-bbr-b11/README.md) preserves all raw evidence and limitations. B12 (#1385) retires that executable runner and private activation after publication. The measured fixture/driver remain in Git history at [`8c34fbac8`](https://github.com/the-sarge/quic-go-fast/tree/8c34fbac874adf55f096b6c67d51244160169422/interop/multipath); they are not maintained execution dependencies. Historical B5 evidence remains unchanged.

## Topology relay

[MP-MAC-C3 (#1492)](https://github.com/GridCastIO/quicquic-go/issues/1492) adds a maintained userspace UDP relay in [`relay`](relay), the successor to the queue design of the archived B11 runner above; it imports none of that runner's code, private activation or campaign loop. One `relay.Config` names the server, the queues and each route's IPv4 client-facing front, queue and one-way delay. Its kind is one of three closed topologies: `disjoint` (routes `a` and `b` through separate, identical queues with equal delays), `unequal` (separate queues whose rates or delays differ) and `shared` (`a`, `b` and the `competitor` route through one queue). Each route reaches the server from its own connected socket, so the server sees a distinct tuple per route.

Client-to-server datagrams pass through a drop-tail queue served at the configured IPv4 rate, charging 28 header bytes per datagram, and then wait the route's delay; server-to-client datagrams wait the delay only. One synchronized queue owner admits or drops each datagram, comparing exact charged bits with the limit, and fixes its departure; readers and deliverers only report facts. Each direction's delivery backlog holds at most 65,536 datagrams as a memory bound; a datagram that finds it full is counted as overflow before the queue sees it, so it never takes queue service. Close closes every socket, joins the readers, closes the bounded delivery backlogs, joins the deliverers and then returns a versioned record. In each direction of each route, every received datagram is dropped, overflowed, delivered, failed or abandoned at close, and `relay.ReadRecord` rejects malformed records, unknown fields, trailing data, mismatched configuration, reused or unrealized endpoints, unbalanced outcome counts, byte totals beyond the IPv4 UDP payload bound of their datagram counts, and lateness that describes no send. These are the record's declared checks, not a proof that a relay run produced the record. Fronts and the server must be explicit IPv4 unicast addresses. One endpoint rule, applied before readiness and again on readback, refuses a front bound as anything other than its request, a back that is not an explicit IPv4 unicast endpoint, and any two sockets or the server sharing a tuple. The relay forwards payloads only, so ECN marks and other IP metadata are not carried.

`go build -o udprelay ./interop/multipath/relay/cmd/udprelay` builds a process wrapper; launch the built executable directly, as in `./udprelay -config config.json -record record.json`, so the driver holds the relay's own process ID for resource attribution and signals (`go run` would interpose a launcher process). It prints one JSON line naming the bound fronts, relays until stdin closes or it is interrupted or terminated, and then publishes the record by hard-linking a complete temporary file to the record name. It never replaces an existing file; any failure, including a stdin read error, exits nonzero without publishing a record. It needs no privileges and changes no host network configuration.

`go test ./interop/multipath/relay/...` runs its development tests: queue arithmetic, topology validation, real loopback routing, drops, close with pending deliveries, start-failure cleanup, record readback and the process lifecycle. They demonstrate those semantics, not timing fidelity at measurement load. [C4 (#1493)](https://github.com/GridCastIO/quicquic-go/issues/1493) binds the relay to QUIC workloads; native comparative throughput and relay CPU observations belong to later qualification. The transport test/interop maintainer owns the relay; it retires with equivalent replacement or removal of the macOS multipath support profile.

## Topology comparison

[MP-MAC-C4 (#1493)](https://github.com/GridCastIO/quicquic-go/issues/1493) binds the relay above to public QUIC workloads and the C1 metric records under its [plan slice](../../docs/adr/2026-11-19-macos-multipath-implementation-plan.md#c4--topology-comparison-workload-and-controls). The root fixture (`topology_comparison_fixture_test.go`, `topology_comparison_test.go`) builds with `-tags ordinarycost` on Linux amd64, Linux arm64 or Darwin arm64, beside the ordinary-cost fixture whose metric representation it reuses. The driver is `topology_comparison.py`. The transport test suite owns both as a maintained verification aid; they retire with equivalent replacement or removal of the macOS multipath support profile.

- **Arms.** `single-a` and `single-b` carry the focal demand on one ordinary connection through route `a` or `b`; `pair` splits it evenly across two independent ordinary connections, one per route; `primary-backup` and `aggregate` carry it on one public multipath connection (`Config.ConfigureMultipathV1` with that policy) whose path zero takes route `a` and whose second path, opened with `Conn.OpenPathV1`, takes route `b`. The aggregate arm makes the second path active with `Path.SetLocalUseV1`; primary/backup leaves it a backup. Every arm offers the same demand: four concurrent 1 MiB STREAM objects and 250 1000-byte DATAGRAMs each second, split evenly across its focal connections. Aggregate requires BBR, as the public constructor does. On the `shared` topology an ordinary Reno competitor uploads STREAM objects through the `competitor` route into the same queue.
- **Topologies.** The fixture owns one relay configuration per kind, following the archived B11 queues: `disjoint` (two 50 Mbit/s queues, 10 ms each way), `unequal` (50 Mbit/s and 10 ms against 25 Mbit/s and 30 ms) and `shared` (one 50 Mbit/s queue, 10 ms, for all three routes), each queue holding one bandwidth-delay product. Fronts are ephemeral ports on `127.0.0.1`. The `relay-config` role writes the configuration; the driver runs it through the built `udprelay` executable.
- **Records.** The server is the receiver. Per flow it records STREAM bytes read in each second of the window, completed objects and their completion latency, first-copy DATAGRAMs sent inside the window with their latency and duplicates, and the longest part of the window without a useful arrival. The client records what it offered, never what arrived, plus each connection's paths and peer tuples. The C1 representation carries each role's window CPU, the server's peak RSS, receiver-counted focal useful bytes and recovery-reported packet loss for both Reno and BBRv3. The relay record carries per-route queue drops and backlog overflow. The driver records the relay process's own CPU from `RUSAGE_CHILDREN` across its reap, covering its whole lifetime rather than the window.
- **Readback.** The `verify` role reads the relay record through `relay.ReadRecord` and both role records strictly (no unknown field, no trailing data and no omitted field, so an unstated seed or metric availability is refused rather than read as zero or false), then requires one identity across them: topology, arm, controller, seed, server, timeline, platform and toolchain. The relay must have run the topology's own configuration and bound the fronts the client used. The client's connections must be exactly the arm's, with their controllers, policy and share of the matched demand. Receiver counts may not exceed sender counts, and the C1 metrics the summary reads must be observed. The server must see each connection from the relay sockets of its own routes, a route the arm does not use must carry nothing, and every route it uses must deliver in both directions. A valid observation can still record workload failures, such as no useful delivery, a close during the run, write authority that did not return, or a multipath connection that did not keep two live paths in the arm's local use.
- **Driver.** `topology_comparison.py --test-binary BIN --relay-binary UDPRELAY --candidate SHA --output DIR --topology KIND --arm ARM [--arm ARM ...] --timeout-seconds N` runs each named arm once, in the order given, with one relay, server and client process. `--mode smoke` (the default, 1 s warmup and 5 s window) and `--mode diagnostic` (10 s and 60 s) differ only in their timeline. Every launched child is terminated and reaped after a failure or interrupt. Each attempt is recorded with its identity and a terminal status in both `observations.jsonl` and `summary.json`; an interrupt, including one that arrives while a failure is being cleaned up, ends the run before the next arm, keeping that failure as its cause. The summary lists each observation's figures side by side, including each flow's useful bytes, longest gap, and object completion and DATAGRAM latency with their sample counts (none when unsampled), and the competitor's share of shared-bottleneck STREAM delivery, with `judged: false` and the profile's evidence class: no throughput, fairness or statistical criterion applies, and Q1 selects any comparison protocol. A refused, failed or misaccounted observation fails the run.
- **Platforms.** Linux amd64 runs every arm as a functional control of the public profile. With Darwin 27 arm64 public admission (Q2, protocol D14) and Linux ARM64 public admission ([MP-ARM-Q2 (#1510)](https://github.com/GridCastIO/quicquic-go/issues/1510)), both Darwin arm64 and Linux arm64 run every arm through public interfaces as example-level native observations, refusing only Reno aggregate before launch. Linux arm64 pins disjoint validated CPU sets (`--server-cpus`, `--client-cpus`, `--relay-cpus`, `--counter-cpus`, defaulting to `0-3`/`4-7`/`8-9`/`0-9`), reads `/proc/schedstat` + `ksoftirqd` counters, binds both test and relay binaries via A0 prepared toolchain attribution (`--go-bin`, `--go-version`, `GOTOOLCHAIN=local`, `a0-rebuild-from-candidate/v1`), and records source/venue identity. `TestTopologyComparisonAdmission` fails on a host whose public gate disagrees with its profile, such as Darwin before 27. No relay or comparison run changes host network configuration or needs privileges.
- **Darwin binding.** On `--platform-profile darwin-arm64` the driver binds both `--test-binary` and `--relay-binary` to `--candidate` in one checkout snapshot before it creates output or launches anything, as the native Darwin peer profile above describes, and records each binding beside its binary's digest and the snapshot as the identity's `source`. `--source` is refused on `linux-amd64`.
- **Darwin verdict.** `topology_comparison.py --verdict --platform-profile darwin-arm64 --attempt KEY=DIR ... --output NEW` computes the X13 verdict ([#1569](https://github.com/GridCastIO/quicquic-go/issues/1569), protocol X13 under D12 A) from the accepted BBR diagnostic runs, keyed `TOPOLOGY/ARM/N`: `disjoint` and `shared` for all five arms and N = 1, 2 and 3, with seeds 1493, 1593 and 1693. Two complete sets are optional and reported, never judged: `unequal/ARM/1` for all five arms, and the Reno runs `reno/disjoint/primary-backup/1` and `reno/shared/primary-backup/1`. Any other key, or a partial optional set, is refused. Each run's `summary.json` row must be the driver's own summary of its checked `observations.jsonl` record, and every run must share one candidate, test binary and relay binary, each carrying `bind()`'s full record of it at a clean source at the candidate, checked as X11 checks its binary. The summary must name the diagnostic mode, and the identity and every successful observation must record its 10 s warmup and 60 s window. The better single arm is chosen once, by median `useful_bytes`, with `single-a` winning a tie. The three gates are medians of round-paired ratios, never ratios of medians: disjoint aggregate over the better single at least 1.20, disjoint aggregate over pair at least 0.95, and on `shared` the competitor's STREAM bytes beside aggregate over beside pair at least 0.90. A failed run, a run with workload failures or a zero denominator fails its gate with the reason. `verdict.json` names each input by sha256; the exit status is 0 only when all three gates pass.

`go test -tags ordinarycost -run TestTopologyComparison .` runs the arm, topology, admission and readback tests and the in-process functional smoke through a real relay on loopback. Its numbers are not measurements, and it establishes no throughput gain, fairness or statistical confidence. `python3 -m unittest test_topology_comparison` checks the driver's refusals, record checks and child cleanup with stand-in executables.
