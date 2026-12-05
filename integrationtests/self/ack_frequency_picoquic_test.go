//go:build picoquic && ackfrequencyinterop

package self_test

import (
	"bytes"
	"context"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	quicproxy "github.com/GridCastIO/quicquic-go/integrationtests/tools/proxy"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
	"github.com/GridCastIO/quicquic-go/testutils/events"

	"github.com/stretchr/testify/require"
)

// Run against the ACK Frequency peer pin rather than the multipath peer inventory.
func TestPicoquicAckFrequency(t *testing.T) {
	binary := os.Getenv("ACK_FREQUENCY_PICOQUIC_BINARY")
	require.NotEmpty(t, binary, "set ACK_FREQUENCY_PICOQUIC_BINARY to the pinned picoquicdemo")
	payload := bytes.Repeat([]byte("picoquic ACK Frequency transfer\n"), 128*1024)
	for _, role := range []string{"client", "server"} {
		t.Run(role, func(t *testing.T) {
			dir := t.TempDir()
			clientTLS, serverTLS := picoquicControlTLS(t, dir)
			recorder := &picoquicAckFrequencyRecorder{}
			conf := &quic.Config{Versions: []quic.Version{quic.Version1}, Tracer: newTracer(recorder)}
			require.NoError(t, conf.ConfigureAckFrequencyV1(true, 16))
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if role == "client" {
				testOrdinaryPicoquicServer(t, ctx, binary, dir, payload, conf, clientTLS)
			} else {
				listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, conf)
				require.NoError(t, err)
				defer listener.Close()
				// Interrupt application feedback after a flight has begun. The Go
				// sender must emit an actual PTO probe to reopen the return path.
				var fullPackets atomic.Int32
				proxy := quicproxy.Proxy{Conn: newUDPConnLocalhost(t), ServerAddr: listener.Addr().(*net.UDPAddr),
					DropPacket: func(dir quicproxy.Direction, _, _ net.Addr, data []byte) bool {
						if dir == quicproxy.DirectionOutgoing && len(data) >= 1000 &&
							!wire.IsLongHeaderPacket(data[0]) && fullPackets.Add(1) == 32 {
							recorder.feedbackInterrupted.Store(true)
						}
						return dir == quicproxy.DirectionIncoming && recorder.feedbackInterrupted.Load() && recorder.probe.Load() == 0
					}}
				require.NoError(t, proxy.Start())
				defer proxy.Close()
				servePicoquicClient(t, ctx, listener, proxy.LocalAddr().(*net.UDPAddr), binary, dir, payload)
			}
			minimum := make(map[qlog.Initiator]time.Duration)
			for _, event := range recorder.Events(qlog.ParametersSet{}) {
				parameters := event.(qlog.ParametersSet)
				if parameters.MinAckDelay != nil && !parameters.Restore {
					minimum[parameters.Initiator] = *parameters.MinAckDelay
				}
			}
			require.Positive(t, minimum[qlog.InitiatorLocal], "Go must advertise a positive min_ack_delay to this peer")
			require.Positive(t, minimum[qlog.InitiatorRemote], "picoquic must advertise a positive min_ack_delay")
			t.Logf("advertised min_ack_delay: Go %v, picoquic %v", minimum[qlog.InitiatorLocal], minimum[qlog.InitiatorRemote])
			counter := packetCounter{recorder: &recorder.Recorder}
			sent := counter.getSentShortHeaderPackets()
			received := counter.getRcvdShortHeaderPackets()
			if role == "client" {
				checkPicoquicAckFrequencyRequest(t, received, sent)
			} else {
				checkPicoquicAckFrequencyRequest(t, sent, received)
				probe := recorder.probe.Load()
				require.NotZero(t, probe, "Go sender must emit IMMEDIATE_ACK following feedback interruption")
				require.True(t, peerAcknowledgedPacket(received, qlog.PacketNumber(probe-1)), "picoquic must ACK the probe packet")
				t.Logf("picoquic ACKed Go IMMEDIATE_ACK packet %d", probe-1)
			}
			t.Logf("verified %d payload bytes", len(payload))
		})
	}
}

type picoquicAckFrequencyRecorder struct {
	events.Recorder
	feedbackInterrupted atomic.Bool
	// The first post-interruption IMMEDIATE_ACK packet number plus one.
	probe atomic.Int64
}

func (r *picoquicAckFrequencyRecorder) RecordEvent(event qlogwriter.Event) {
	r.Recorder.RecordEvent(event)
	packet, ok := event.(qlog.PacketSent)
	if !ok || packet.Header.PacketType != qlog.PacketType1RTT || !r.feedbackInterrupted.Load() {
		return
	}
	for _, frame := range packet.Frames {
		if _, ok := frame.Frame.(*qlog.ImmediateAckFrame); ok {
			r.probe.CompareAndSwap(0, int64(packet.Header.PacketNumber)+1)
		}
	}
}

func checkPicoquicAckFrequencyRequest(t *testing.T, packets, replies []packet) {
	t.Helper()
	for _, p := range packets {
		for _, f := range p.frames {
			request, ok := f.Frame.(*qlog.AckFrequencyFrame)
			if ok && peerAcknowledgedPacket(replies, p.hdr.PacketNumber) {
				t.Logf("ACKed request in packet %d: sequence %d, threshold %d, delay %v, reordering %d",
					p.hdr.PacketNumber, request.SequenceNumber, request.AckElicitingThreshold, request.RequestMaxAckDelay, request.ReorderingThreshold)
				return
			}
		}
	}
	t.Fatal("transfer completed without an acknowledged ACK_FREQUENCY request from the data sender")
}

func peerAcknowledgedPacket(packets []packet, pn qlog.PacketNumber) bool {
	for _, p := range packets {
		for _, f := range p.frames {
			if ack, ok := f.Frame.(*qlog.AckFrame); ok && ack.AcksPacket(pn) {
				return true
			}
		}
	}
	return false
}
