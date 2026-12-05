# Execution registration for issue #619 — approved probe

The owner approved the concrete two-guard, process-only probe in the active chat on 2026-12-05. The source below bypasses both wiremux guards only under `GRIDCAST_ACK16_PROBE=1`; GridCast source and released defaults remain unchanged. The diagnostic trace separately records configured mode and frame-level counts. BBRv3/conservative wire tests retain ordinary two-packet ACK groups with the override absent; the BBRv3/conservative probe test observed groups `[1, 3, 2, 13, 13]` with it enabled. Reno and conservative-policy checks also passed. These are bounded configuration checks, not GridCast transfer results.

Exact sources: GridCast `e40292f8f37c090a019b5e17e321cb3243e8d626`; wiremux `e11aaafa47c64e556267587e45e3df76ce5f4d31` plus the measurement-only diff below; quicquic-go `v0.64.0`, commit `287dbf08b87dd36ecaf22e837dbf84f398997ddd`; codemux `v0.7.1`. Both binaries use Go 1.27.4. The application was built with a private modfile replacing wiremux with the dedicated pinned measurement worktree. Neither application nor quicquic-go production source is modified.

Both endpoints in each arm use identical controller and local-receiver modes:

| Arm | Both endpoints' flags | Both endpoints' environment | Effective local ACK mode |
| --- | --- | --- | --- |
| Primary BBR ordinary | `--quic-controller=bbrv3 --quic-ack=conservative` | `GRIDCAST_ACK16_PROBE=0` | Ordinary, normally two packets/25 ms with existing early triggers |
| BBR threshold 16 | Same BBR flags | `GRIDCAST_ACK16_PROBE=1` | Local threshold 16, existing oldest-packet 1 ms/25 ms timer and early triggers |
| Reno ordinary, A/B | `--quic-controller=reno --quic-ack=conservative` | `GRIDCAST_ACK16_PROBE=0` | Ordinary |
| Reno threshold 16, A/B | `--quic-controller=reno --quic-ack=default` | `GRIDCAST_ACK16_PROBE=0` | Shipped local threshold 16 |

Venue C runs first on linux-host, Linux amd64 `7.0.0-30-generic`, iproute2 6.19.0. Two owned namespaces and one MTU-1500 veth pair use directional netem rate/FIFO/delay: 100 Mbit/s down, uplinks 100/10/4/2 Mbit/s, 40/600 ms RTT, half fixed delay per direction, FIFO packet limit ceil(rate × full RTT / 8 / 1500), minimum two. The netem limit includes fixed-delay storage as in the referenced audit; it is not an independent delay line plus a separate BDP service FIFO. No injected random loss/reordering or competitor. Veth GRO/GSO/TSO are disabled, QUIC GSO and ECN are disabled at both peers, and GOMAXPROCS=4 is held equal. Directional UDP payload calibration was approximately 97.08 Mbit/s down and 97.08/9.71/3.88/1.94 Mbit/s up. Warm ping means were 40.756–41.218 and 600.771–601.141 ms; cold ARP probes are retained separately.

Every application run transfers and verifies `payload.bin`, exactly 1,073,741,824 bytes, SHA-256 `497254f622c0c942c864d9cfa2a3c6c635a639b69bd150cbd4d6fac338d2a987`. The file is a seeded high-entropy 1 MiB block repeated 1024 times, with no compression. Cache is disabled. Fresh explicit state/output paths are used per attempt. Both commands have a 15-minute whole-command timeout. Five repetitions interleave all eight ordinary cells, with an adjacent ACK16 arm at each 2 Mbit/s cell; order reverses on even repetitions. One extra charged ordinary, untraced ample-uplink control follows the first traced control to assess overhead: 51 planned charged C attempts in total, still at most 60. The comparison supplies only a bounded overhead observation, not universal tracer calibration.

The original C six-hour ceiling includes setup, failed attempts and this comparison. Setup is conservatively charged from 2026-12-05 06:12 UTC. The driver admits no new attempt unless its full 15-minute lifetime and cleanup can fit inside that ceiling. Original A/B limits remain 40 planned, at most 48 charged attempts and six hours including setup; whole campaign at most 108 attempts and twelve hours. Venue A will use native Thunderbolt and a payload satisfying its 30-second steady-delivery requirement; venue B retains the registered 100 Mbit/s shared bottleneck, 100 ms RTT, backlogged Reno competitor and 2 GiB workload. Venue-specific runnable setup and physical-host quiet checks are rechecked before either block; no A/B traffic is launched by this C command.

Runnable C entry point (owned scratch and uploaded binaries/scripts already staged):

```sh
ssh linux-host 'sudo -n python3 /var/tmp/ack619-20261205-0612/run-c.py /var/tmp/ack619-20261205-0612 run'
```

Per attempt the driver launches the actual application commands below inside the sender/receiver namespaces, wrapped by native `/usr/bin/time -v`; invitations remain private in retained logs:

```text
sender: gridcast-probe-linux send /var/tmp/ack619-20261205-0612/payload.bin --listen=55030 --interface=veth-s --state-dir <fresh-sender-state> --quic-controller=bbrv3 --quic-ack=conservative --timeout=15m --no-cache
receiver: gridcast-probe-linux receive <private-invitation> --direct=198.18.61.1:55030 --interface=veth-r --state-dir <fresh-receiver-state> --destination <fresh-published-directory> --quic-controller=bbrv3 --quic-ack=conservative --timeout=15m --no-cache
```

Traced attempts set `ACK619_TRACE_DIR` to a private endpoint-specific directory. Counts distinguish ACK-only packets, ACKs piggybacked with other frames, DATAGRAM frames and stream frames; per-half-second qdisc samples retain bytes, backlog and drops. Completed-file goodput uses verified useful bytes divided by receiver command elapsed time, including startup/publication; admitted/frame bytes are not unique useful delivery. Per-process native CPU and RSS are retained. Callback microbenchmarks exclude event-construction overhead. Missing BBR bandwidth/pacing/ProbeRTT readouts will be marked unavailable if the pinned public build does not expose them. Incomplete files are not assigned successful whole-file goodput; timeouts are outcomes and will not be silently replaced.

Probe binary receipts:

```json
{
  "gridcast-probe-linux": {
    "bytes": 38378008,
    "sha256": "8f935c97525c8de519b9cd4a28505d7b562f43c09a2a936b7241fd2230e60b19"
  },
  "gridcast-probe-darwin": {
    "bytes": 38063026,
    "sha256": "6f1ae84d55790fc93b3877e3a5a46b28f4761f09df59d631bf6d42ce9684fe85"
  }
}
```

Exact executed measurement source diff (the originally approved ACK-policy bypass plus separately identified diagnostics):

```diff
diff --git i/internal/nativequic/endpoint.go w/internal/nativequic/endpoint.go
index 50f08199..d4930f4c 100644
--- i/internal/nativequic/endpoint.go
+++ w/internal/nativequic/endpoint.go
@@ -11,6 +11,7 @@ import (
 	"math/big"
 	"net"
 	"net/netip"
+	"os"
 	"runtime"
 	"sync"
 	"sync/atomic"
@@ -286,7 +287,7 @@ func configureNativeAckThreshold(transport any, server, client *quicgo.Config) (
 	}
 	for _, cfg := range []*quicgo.Config{server, client} {
 		sender, ok := any(cfg).(congestionControlV1)
-		if !ok || sender.CongestionControlV1() != "reno" {
+		if !ok || (sender.CongestionControlV1() != "reno" && os.Getenv("GRIDCAST_ACK16_PROBE") != "1") {
 			return 0, nil
 		}
 	}
@@ -346,7 +347,7 @@ func (e *Endpoint) prepareTransport(index int, b *routeselection.UnicastBinding,
 	if err := ext.ConfigureDialSetupAdmissionV1(e.dialAdmission(nt)); err != nil {
 		return nt, err
 	}
-	if e.cfg.QUIC.NativeACK16() {
+	if e.cfg.QUIC.NativeACK16() || os.Getenv("GRIDCAST_ACK16_PROBE") == "1" {
 		threshold, err := configureNativeAckThreshold(tr, e.serverConfig, e.clientConfig)
 		if err != nil {
 			return nt, err
@@ -897,6 +898,13 @@ func (e *Endpoint) clientQUICConfig() *quicgo.Config {
 // recorder option, and nil otherwise, so the QUIC module creates no qlog
 // recorder and skips every qlog event.
 func (e *Endpoint) tracer() func(context.Context, bool, quicgo.ConnectionID) qlogwriter.Trace {
+	threshold := 0
+	if e.cfg.QUIC.NativeACK16() || os.Getenv("GRIDCAST_ACK16_PROBE") == "1" {
+		threshold = 16
+	}
+	if trace := ack619Factory(string(e.cfg.QUIC.Controller()), threshold); trace != nil {
+		return trace
+	}
 	if !e.readouts.recorder {
 		return nil
 	}
--- /dev/null
+++ b/internal/nativequic/ack619_measurement.go
@@ -0,0 +1,158 @@
+package nativequic
+
+// Frozen measurement-only diagnostics for quicquic-go issue #619. This file
+// and the tracer hook are never intended for a released wiremux build.
+import (
+	"context"
+	"encoding/json"
+	"fmt"
+	"os"
+	"path/filepath"
+	"sync"
+	"time"
+
+	quicgo "github.com/GridCastIO/quicquic-go"
+	"github.com/GridCastIO/quicquic-go/qlog"
+	"github.com/GridCastIO/quicquic-go/qlogwriter"
+)
+
+type ack619Bin struct {
+	SentPackets, SentQUICBytes, ReceivedPackets, ReceivedQUICBytes                           uint64
+	ACKOnlyPackets, ACKOnlyQUICBytes, PiggybackACKPackets, ACKFrames                         uint64
+	SentDatagramFrames, SentDatagramBytes, SentStreamFrames, SentStreamBytes                 uint64
+	ReceivedDatagramFrames, ReceivedDatagramBytes, ReceivedStreamFrames, ReceivedStreamBytes uint64
+	LossDeclarations, PTOExpiries                                                            uint64
+	RTTSamples, RTTSumNS, RTTMaxNS, CWNDMax                                                  uint64
+	ACKPacketNumberAdvance                                                                   map[uint64]uint64
+}
+
+type ack619Trace struct {
+	sync.Mutex
+	Path         string
+	Start        time.Time
+	Bins         map[int64]*ack619Bin
+	Client       bool
+	Controller   string
+	ACKThreshold int
+	producers    int
+	lastACK      uint64
+	haveACK      bool
+	lastPTO      uint32
+}
+
+func ack619Factory(controller string, threshold int) func(context.Context, bool, quicgo.ConnectionID) qlogwriter.Trace {
+	dir := os.Getenv("ACK619_TRACE_DIR")
+	if dir == "" {
+		return nil
+	}
+	return func(_ context.Context, client bool, cid quicgo.ConnectionID) qlogwriter.Trace {
+		return &ack619Trace{Path: filepath.Join(dir, fmt.Sprintf("%d-%s.json", os.Getpid(), cid)), Start: time.Now(), Client: client, Controller: controller, ACKThreshold: threshold, Bins: make(map[int64]*ack619Bin)}
+	}
+}
+
+func (t *ack619Trace) AddProducer() qlogwriter.Recorder {
+	t.Lock()
+	defer t.Unlock()
+	t.producers++
+	return t
+}
+func (*ack619Trace) SupportsSchemas(s string) bool { return s == qlog.EventSchema }
+func (t *ack619Trace) Close() error {
+	t.Lock()
+	defer t.Unlock()
+	t.producers--
+	if t.producers != 0 {
+		return nil
+	}
+	f, err := os.OpenFile(t.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
+	if err != nil {
+		fmt.Fprintln(os.Stderr, "ACK619 trace:", err)
+		return err
+	}
+	err = json.NewEncoder(f).Encode(t)
+	closeErr := f.Close()
+	if err != nil {
+		return err
+	}
+	return closeErr
+}
+func (t *ack619Trace) RecordEvent(event qlogwriter.Event) {
+	t.Lock()
+	defer t.Unlock()
+	sec := int64(time.Since(t.Start) / time.Second)
+	b := t.Bins[sec]
+	if b == nil {
+		b = &ack619Bin{ACKPacketNumberAdvance: make(map[uint64]uint64)}
+		t.Bins[sec] = b
+	}
+	switch e := event.(type) {
+	case qlog.PacketSent:
+		b.SentPackets++
+		b.SentQUICBytes += uint64(e.Raw.Length)
+		ack, other := false, false
+		for _, f := range e.Frames {
+			switch frame := f.Frame.(type) {
+			case *qlog.AckFrame:
+				ack = true
+				b.ACKFrames++
+				if len(frame.AckRanges) > 0 {
+					pn := uint64(frame.AckRanges[0].Largest)
+					if t.haveACK && pn >= t.lastACK {
+						delta := pn - t.lastACK
+						if delta > 1024 {
+							delta = 1025
+						}
+						b.ACKPacketNumberAdvance[delta]++
+					}
+					t.lastACK = pn
+					t.haveACK = true
+				}
+			case *qlog.DatagramFrame:
+				other = true
+				b.SentDatagramFrames++
+				b.SentDatagramBytes += uint64(frame.Length)
+			case *qlog.StreamFrame:
+				other = true
+				b.SentStreamFrames++
+				b.SentStreamBytes += uint64(frame.Length)
+			default:
+				other = true
+			}
+		}
+		if ack && !other {
+			b.ACKOnlyPackets++
+			b.ACKOnlyQUICBytes += uint64(e.Raw.Length)
+		} else if ack {
+			b.PiggybackACKPackets++
+		}
+	case qlog.PacketReceived:
+		b.ReceivedPackets++
+		b.ReceivedQUICBytes += uint64(e.Raw.Length)
+		for _, f := range e.Frames {
+			switch frame := f.Frame.(type) {
+			case *qlog.DatagramFrame:
+				b.ReceivedDatagramFrames++
+				b.ReceivedDatagramBytes += uint64(frame.Length)
+			case *qlog.StreamFrame:
+				b.ReceivedStreamFrames++
+				b.ReceivedStreamBytes += uint64(frame.Length)
+			}
+		}
+	case qlog.PacketLost:
+		b.LossDeclarations++
+	case qlog.PTOCountUpdated:
+		if e.PTOCount > t.lastPTO {
+			b.PTOExpiries += uint64(e.PTOCount - t.lastPTO)
+		}
+		t.lastPTO = e.PTOCount
+	case qlog.MetricsUpdated:
+		if e.LatestRTT > 0 {
+			b.RTTSamples++
+			b.RTTSumNS += uint64(e.LatestRTT)
+			b.RTTMaxNS = max(b.RTTMaxNS, uint64(e.LatestRTT))
+		}
+		if e.CongestionWindow > 0 {
+			b.CWNDMax = max(b.CWNDMax, uint64(e.CongestionWindow))
+		}
+	}
+}
--- /dev/null
+++ b/internal/nativequic/ack619_measurement_test.go
@@ -0,0 +1,57 @@
+package nativequic
+
+import (
+	"encoding/json"
+	"os"
+	"path/filepath"
+	"testing"
+	"time"
+
+	"github.com/GridCastIO/quicquic-go/qlog"
+	"github.com/GridSwarm/wiremux/internal/quicsettings"
+)
+
+func TestACK619BBRConservativeProbeOnWire(t *testing.T) {
+	t.Setenv("GRIDCAST_ACK16_PROBE", "1")
+	testNativeACKPolicyOnWire(t, quicsettings.Config{CongestionController: quicsettings.BBRv3, ACKPolicy: quicsettings.ACKConservative}, true)
+}
+
+func TestACK619AttributionAndProducerJoin(t *testing.T) {
+	p := filepath.Join(t.TempDir(), "trace.json")
+	trace := &ack619Trace{Path: p, Start: time.Now(), Bins: make(map[int64]*ack619Bin)}
+	first, second := trace.AddProducer(), trace.AddProducer()
+	first.RecordEvent(qlog.PacketSent{Raw: qlog.RawInfo{Length: 40}, Frames: []qlog.Frame{{Frame: &qlog.AckFrame{}}}})
+	second.RecordEvent(qlog.PacketSent{Raw: qlog.RawInfo{Length: 80}, Frames: []qlog.Frame{{Frame: &qlog.AckFrame{}}, {Frame: &qlog.StreamFrame{Length: 20}}}})
+	second.RecordEvent(qlog.PacketSent{Raw: qlog.RawInfo{Length: 1200}, Frames: []qlog.Frame{{Frame: &qlog.DatagramFrame{Length: 1100}}}})
+	if err := first.Close(); err != nil {
+		t.Fatal(err)
+	}
+	if _, err := os.Stat(p); !os.IsNotExist(err) {
+		t.Fatal("trace published before all producers joined")
+	}
+	if err := second.Close(); err != nil {
+		t.Fatal(err)
+	}
+	data, err := os.ReadFile(p)
+	if err != nil {
+		t.Fatal(err)
+	}
+	var result ack619Trace
+	if err := json.Unmarshal(data, &result); err != nil {
+		t.Fatal(err)
+	}
+	b := result.Bins[0]
+	if b == nil || b.ACKOnlyPackets != 1 || b.ACKOnlyQUICBytes != 40 || b.PiggybackACKPackets != 1 || b.ACKFrames != 2 || b.SentDatagramBytes != 1100 || b.SentStreamBytes != 20 || b.SentQUICBytes != 1320 {
+		t.Fatalf("incorrect frame attribution: %+v", b)
+	}
+}
+
+func BenchmarkACK619Recorder(b *testing.B) {
+	t := &ack619Trace{Start: time.Now(), Bins: make(map[int64]*ack619Bin)}
+	event := qlog.PacketSent{Raw: qlog.RawInfo{Length: 40}, Frames: []qlog.Frame{{Frame: &qlog.AckFrame{}}}}
+	b.ReportAllocs()
+	b.ResetTimer()
+	for i := 0; i < b.N; i++ {
+		t.RecordEvent(event)
+	}
+}

```

Recommendation: execute C now, retain every attempt and limitation, then use its evidence with the planned A/B measurements to assess ACK Frequency proposal #645. No runtime deployment or broader qualification is authorized.
