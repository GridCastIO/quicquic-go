# Native A/B runnable registration for issue #619

Staging is complete. C is still running, so neither A nor B application trials have started. All original ceilings and the conservative A/B start at 06:32 UTC remain in force; A/B end at 12:32 UTC. The main matrix remains five repetitions of four controller/ACK arms at each venue: 40 main attempts. One charged untraced BBRv3/ordinary-ACK control is added at A to check instrumentation at native-link speed, giving 41 planned A/B attempts and seven remaining replacement attempts within the original cap of 48. It is excluded from the five-repeat arm estimates. No new controller/ACK combination, path profile or campaign budget is added.

A uses mac-sender as sender and mac-receiver as receiver over their existing Thunderbolt Bridge, MTU 1500, direct IPv4 `198.51.100.1`/`198.51.100.2`, with no shaping or throttle. The fixed source is 17,179,869,184 bytes (16 GiB), built from the recorded seeded high-entropy 1 MiB block repeated 16,384 times, read back and verified as SHA-256 `ded1d5a24a8f7ba84fc14bba73f2523d96a85f06451a19a5b9b00629e6af4c2b`. Both peers use Go-1.27.4-built measurement executable SHA-256 `96ed459be243b6e6cdad8d10c8a9932b9da3d91e9fb33fb881475e1e0aad1d1b`, with the already pinned GridCast/wiremux/quicquic-go sources. Explicit native binding is `bridge0`; state/output are fresh per attempt, cache is disabled, and both commands have a 15-minute lifetime. Main runs require at least 30 seconds of observed transport data delivery plus full file verification; the delivery span is distinct from useful whole-file goodput. Source and working-data copies are removed only after verified publication, joined children and retained evidence.

Arm flags at both peers are exactly Reno/default ACK16, Reno/conservative ordinary ACKs, BBRv3/conservative ordinary ACKs, and BBRv3/conservative with the approved process-only threshold-16 override. GOMAXPROCS=4 is held equal. The fixed four-arm order rotates across repetitions. The untraced ordinary control follows the first traced BBR ordinary run and disables only the optional recorder at both peers; all main arm runs remain traced. The current process/benchmark inventory found no recognizable active foreign benchmark. Every block rechecks process identities, benchmark flags, bridge link state and MTU; foreign activity pauses admission, and detected overlap during a run stops this campaign's own workers without replacing while that activity continues.

A launch, only after C finishes and fresh host checks:

```sh
python3 /Volumes/worktrees/ack-overhead-619/quicquic-go/docs/audits/ack-overhead-619/run-a.py run
```

Per-attempt A commands (flags varied only as registered above):

```text
mac-sender: gridcast-probe-v2-darwin send /Users/OPERATOR/ack619-ab-20261205/payload.bin --listen=55030 --interface=bridge0 --state-dir=<fresh> --quic-controller=<reno|bbrv3> --quic-ack=<default|conservative> --timeout=15m --no-cache
mac-receiver: gridcast-probe-v2-darwin receive <private-invitation> --direct=198.51.100.1:55030 --interface=bridge0 --state-dir=<fresh> --destination=<fresh> --quic-controller=<reno|bbrv3> --quic-ack=<default|conservative> --timeout=15m --no-cache
```

Native `wait4` custody records process CPU/RSS/elapsed time. The existing scoped, driver-stopped powermetrics wrapper brackets the local receiver with three-second lead/tail; it is stopped by closing its input and joined. Raw records and coverage metadata remain private. Per-core active residency distinguishes E/P activity; cluster-awake residency is not interpreted as core utilization. Unsupported, incomplete or unjoined host observations remain unavailable/inconclusive. mac-sender lacks that scoped sampler permission, so its ordinary process/interface context is the available observation. These are host-context observations, not exclusive CPU scheduling guarantees.

B retains the already registered physical profile and 20 exact manifests. The reproducible generator matches all staged manifests byte for byte, including four-arm order, 972001–972005 paired seeds, both endpoint policies, new credential hashes, executable identities, fixed historical router/competitor, and original 2 GiB data. Each trial uses the existing native physical owner and fresh source-owned timing/custody. Exact worker execution, overlap checks, packet canonicality, scheduling errors, clocks, exports and cleanup records remain validity evidence; nominal configuration alone is insufficient. Source/workload/diagnostic differences from the historical GridCast CPU observation #1719 remain explicit.

B launches, only after A completes and fresh host checks:

```sh
python3 /Volumes/worktrees/ack-overhead-619/quicquic-go/docs/audits/ack-overhead-619/run-b-one.py B-01-r1-reno-ack16
# Continue only the finite registered B-02 through B-20 declarations.
```

The B adapter pauses before charging a new trial while a native host admission is occupied. Each trial reserves the existing maximum fixture preparation, sender lifetime and cleanup inside the original A/B ceiling. It retains both native exports, independently verifies the external Linux metadata copy, verifies the published 2 GiB file, and releases exact process/route/namespace custody before clearing only that trial's reproducible working state. No opaque third-party auto-fixer or alternate lifecycle owner is introduced.

Full frozen sources remain on the dedicated evidence branch and in private staging; source hashes at registration are:

```json
{
  "run-a.py": "6d57480747c13177a11ef5fa9b9adafc6f7aa42c10f18ce203d5a097c91e106b",
  "mac-worker.py": "9baae2eabe3e25084a16f6b1edf6192823496ce410679da5a83b4d51dd772cb5",
  "mac_child.py.txt": "20d4046516e32a09112ba1186c3a98c4148e1332f35fae9047454bf0e49efd10",
  "run-b-one.py": "5a7752b6f4b739e5e857fad8eaddebf737be4133d48d61fb39f003e23bfe91c0",
  "generate-b-manifests.py": "4141baf709c5f03dcc77499f7a4c6faf1f04be34e5a102a3f3dd0f2758656b02",
  "physical-fixture-619.patch": "645c76f801baaa844e6fdaf381a9024a339fac6bd8f5f5e3e088e5beb1043901",
  "wiremux-measurement-v2.patch": "7f0556a20003509251c18ebd3daf26d3737bb696bbe67d7f89a7c7f4fb46b1fe"
}
```

Recommendation: finish C, execute the registered A/B blocks under fresh host checks, and retain explicit uncertainty if diagnostics, host context, timing or the original ceilings prevent a supported conclusion for ACK Frequency proposal #645 or historical CPU attribution #1719.
