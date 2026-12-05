package self_test

import (
	"bytes"
	"context"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/testutils/events"
	"github.com/GridCastIO/quicquic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

func TestAckFrequencyTransfer(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop bool
	}{{"lossless", false}, {"single loss", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ordinary := ackFrequencyTransfer(t, false, tc.drop)
			negotiated := ackFrequencyTransfer(t, true, tc.drop)
			t.Logf("ACK-only packets from receiver: ordinary %d, negotiated %d", ordinary, negotiated)
			if !tc.drop {
				require.Less(t, negotiated, ordinary)
			}
		})
	}
}

func ackFrequencyTransfer(t *testing.T, negotiated, drop bool) int {
	t.Helper()
	var ackOnly int
	synctest.Test(t, func(t *testing.T) {
		var dataPackets atomic.Int32
		router := &droppingRouter{Drop: func(p simnet.Packet) bool {
			// This one-way stream sends full-sized application packets from the client.
			return drop && p.To.String() == "1.0.0.2:9002" && len(p.Data) > 900 &&
				!wire.IsLongHeaderPacket(p.Data[0]) && dataPackets.Add(1) == 64
		}}
		clientSocket, serverSocket, closeLink := newSimnetLinkWithRouter(t, 40*time.Millisecond, router)
		defer closeLink(t)
		senderEvents := &events.Recorder{}
		receiverEvents := &events.Recorder{}
		sender := getQuicConfig(&quic.Config{Tracer: newTracer(senderEvents), DisablePathMTUDiscovery: true})
		receiver := getQuicConfig(&quic.Config{Tracer: newTracer(receiverEvents), DisablePathMTUDiscovery: true})
		if negotiated {
			require.NoError(t, sender.ConfigureAckFrequencyV1(true, 16))
			require.NoError(t, receiver.ConfigureAckFrequencyV1(true, 0))
		}

		listener, err := quic.Listen(serverSocket, getTLSConfig(), receiver)
		require.NoError(t, err)
		defer listener.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		client, err := quic.Dial(ctx, clientSocket, listener.Addr(), getTLSClientConfig(), sender)
		require.NoError(t, err)
		defer client.CloseWithError(0, "")
		server, err := listener.Accept(ctx)
		require.NoError(t, err)
		defer server.CloseWithError(0, "")
		stream, err := client.OpenUniStreamSync(ctx)
		require.NoError(t, err)
		payload := bytes.Repeat([]byte("ack-frequency stream fixture\n"), 64*1024)
		written := make(chan error, 1)
		go func() {
			_, err := stream.Write(payload)
			if err == nil {
				err = stream.Close()
			}
			written <- err
		}()
		in, err := server.AcceptUniStream(ctx)
		require.NoError(t, err)
		deadline, _ := ctx.Deadline()
		require.NoError(t, in.SetReadDeadline(deadline))
		got, err := io.ReadAll(in)
		require.NoError(t, err)
		require.Equal(t, payload, got)
		require.NoError(t, <-written)
		// Include the receiver's final delayed acknowledgment.
		time.Sleep(100 * time.Millisecond)

		var requests int
		for _, event := range receiverEvents.Events(qlog.PacketReceived{}) {
			packet := event.(qlog.PacketReceived)
			for _, f := range packet.Frames {
				if _, ok := f.Frame.(*qlog.AckFrequencyFrame); ok {
					require.Equal(t, qlog.PacketType1RTT, packet.Header.PacketType)
					requests++
				}
			}
		}
		require.Equal(t, negotiated, requests > 0)
		for _, event := range receiverEvents.Events(qlog.PacketSent{}) {
			packet := event.(qlog.PacketSent)
			if packet.Header.PacketType == qlog.PacketType1RTT && len(packet.Frames) == 1 {
				if _, ok := packet.Frames[0].Frame.(*qlog.AckFrame); ok {
					ackOnly++
				}
			}
		}
		require.Positive(t, ackOnly)
		var losses int
		for _, event := range senderEvents.Events(qlog.PacketLost{}) {
			if event.(qlog.PacketLost).Header.PacketType == qlog.PacketType1RTT {
				losses++
			}
		}
		if drop {
			require.GreaterOrEqual(t, dataPackets.Load(), int32(64))
			require.Equal(t, 1, losses)
		} else {
			require.Zero(t, losses)
		}
	})
	return ackOnly
}
