package quic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/handshake"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// These characterizations retain the real packer, frame producers, recovery and
// send queue. Only protection is transparent, so the socket boundary can decode
// output without establishing TLS. Native protection/GSO are measured separately.
func newEmissionTestConnection(t *testing.T, gso bool) *testConnection {
	t.Helper()
	return newConfiguredEmissionTestConnection(t, gso, &Config{InitialPacketSize: 1200, EnableDatagrams: true, DisablePathMTUDiscovery: true})
}

func newConfiguredEmissionTestConnection(t *testing.T, gso bool, config *Config) *testConnection {
	t.Helper()
	ctrl := gomock.NewController(t)
	tc := newServerTestConnection(t, ctrl, config, gso, connectionOptHandshakeConfirmed())
	c := tc.conn
	sealing := NewMockSealingManager(ctrl)
	sealing.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(ctrl), nil).AnyTimes()
	c.emission.packer.cryptoSetup = sealing
	c.sentPacketHandler.ReceivedBytes(1<<20, monotime.Now())
	c.sentPacketHandler.DropPackets(protocol.EncryptionInitial, monotime.Now())
	c.sentPacketHandler.DropPackets(protocol.EncryptionHandshake, monotime.Now())
	return tc
}

func TestEmissionDropsBlockedReportsOn0RTTRejection(t *testing.T) {
	c := newEmissionTestConnection(t, false).conn
	now := monotime.Now()
	ping := &wire.PingFrame{}
	lostEarlyFrame := c.retransmissionQueue.AckHandler(protocol.Encryption0RTT)
	lostEarlyFrame.OnLost(&wire.DataBlockedFrame{MaximumData: 0})
	lostEarlyFrame.OnLost(&wire.StreamDataBlockedFrame{StreamID: 4, MaximumStreamData: 0})
	lostEarlyFrame.OnLost(ping)

	c.dropEncryptionLevel(protocol.Encryption0RTT, now)
	compose := func() payload {
		var pl payload
		c.emission.packer.composeNextPacketInto(nil, ackhandler.AckCarriage{}, 1200, false, false, false, false, now, protocol.Version1, nil, &pl)
		return pl
	}
	packet := compose()
	require.Empty(t, packet.streamFrames)
	require.Len(t, packet.frames, 1)
	require.Same(t, ping, packet.frames[0].Frame)

	c.peerParams = &wire.TransportParameters{}
	c.streamsMap.UseResetMaps()
	c.streamsMap.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 1})
	str, err := c.OpenUniStream()
	require.NoError(t, err)
	n, err := str.Write([]byte("new write"))
	require.NoError(t, err)
	require.Equal(t, len("new write"), n)

	packet = compose()
	require.Empty(t, packet.streamFrames)
	require.Len(t, packet.frames, 2)
	require.Equal(t, &wire.StreamDataBlockedFrame{StreamID: str.StreamID(), MaximumStreamData: 0}, packet.frames[0].Frame)
	require.Equal(t, &wire.DataBlockedFrame{MaximumData: 0}, packet.frames[1].Frame)

	packet = compose()
	require.Empty(t, packet.frames)
	require.Empty(t, packet.streamFrames)
}

func TestEmissionDiscards0RTTStreamAndFlowControlFramesOnRejection(t *testing.T) {
	c := newClientTestConnection(t, gomock.NewController(t), &Config{
		InitialPacketSize:       1200,
		DisablePathMTUDiscovery: true,
	}, true).conn
	now := monotime.Now()
	earlyParams := &wire.TransportParameters{
		InitialMaxData:                 1024,
		InitialMaxStreamDataBidiLocal:  1024,
		InitialMaxStreamDataBidiRemote: 1024,
		MaxBidiStreamNum:               1,
		ActiveConnectionIDLimit:        2,
	}
	c.restoreTransportParameters(earlyParams)

	earlyStr, err := c.OpenStream()
	require.NoError(t, err)
	reusedStreamID := earlyStr.StreamID()
	earlyStr.CancelRead(42)

	// Reaching the restored 0-RTT stream limit queues a STREAMS_BLOCKED frame.
	_, err = c.OpenStream()
	var streamLimitErr *StreamLimitReachedError
	require.ErrorAs(t, err, &streamLimitErr)

	ncid := &wire.NewConnectionIDFrame{
		SequenceNumber: 2,
		ConnectionID:   protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
	}
	c.framer.QueueControlFrame(ncid)
	c.framer.QueueMaxData()
	ping := &wire.PingFrame{}
	c.framer.QueueControlFrame(ping)

	compose := func(ackAllowed bool) payload {
		var pl payload
		c.emission.packer.composeNextPacketInto(nil, ackhandler.AckCarriage{}, 1200, false, ackAllowed, false, false, now, protocol.Version1, nil, &pl)
		return pl
	}

	// Pack the 0-RTT packet through the real packer so it attaches frame-specific
	// handlers to STOP_SENDING and MAX_DATA, the shared retransmission handler to
	// STREAMS_BLOCKED and NEW_CONNECTION_ID, and no retransmission handler to PING.
	earlyPacket := compose(false)
	var sawStopSending, sawStreamsBlocked, sawMaxData, sawPing, sawNCID bool
	var preservedNonStream []wire.Frame
	for _, f := range earlyPacket.frames {
		switch f.Frame.(type) {
		case *wire.StopSendingFrame:
			require.NotNil(t, f.Handler)
			sawStopSending = true
		case *wire.StreamsBlockedFrame:
			require.NotNil(t, f.Handler)
			sawStreamsBlocked = true
		case *wire.MaxDataFrame:
			require.NotNil(t, f.Handler)
			sawMaxData = true
		case *wire.PingFrame:
			require.Nil(t, f.Handler)
			sawPing = true
		case *wire.NewConnectionIDFrame:
			require.NotNil(t, f.Handler)
			sawNCID = true
			preservedNonStream = append(preservedNonStream, f.Frame)
		default:
			require.NotNil(t, f.Handler)
			preservedNonStream = append(preservedNonStream, f.Frame)
		}
	}
	require.True(t, sawStopSending, "expected 0-RTT packet to pack STOP_SENDING")
	require.True(t, sawStreamsBlocked, "expected 0-RTT packet to pack STREAMS_BLOCKED")
	require.True(t, sawMaxData, "expected 0-RTT packet to pack MAX_DATA")
	require.True(t, sawPing, "expected 0-RTT packet to pack PING")
	require.True(t, sawNCID, "expected 0-RTT packet to pack NEW_CONNECTION_ID")

	// Register the 0-RTT packet and trigger Retry so recovery dispatches each frame's
	// loss handler (requeueing STREAMS_BLOCKED/NEW_CONNECTION_ID into retransmissionQueue,
	// STOP_SENDING onto the 0-RTT stream, MAX_DATA onto framer, and dropping PING).
	pn := c.sentPacketHandler.PopPacketNumber(protocol.Encryption0RTT)
	c.sentPacketHandler.SentPacket(now, pn, protocol.InvalidPacketNumber, earlyPacket.streamFrames, earlyPacket.frames, protocol.Encryption0RTT, protocol.ECNNon, 100, false, false)
	c.sentPacketHandler.ResetForRetry(now)

	// Also queue the remaining 0-RTT stream-scoped and flow-control frame types
	// through the 0-RTT loss handler.
	lostEarlyFrame := c.retransmissionQueue.AckHandler(protocol.Encryption0RTT)
	lostEarlyFrame.OnLost(&wire.MaxStreamDataFrame{StreamID: reusedStreamID, MaximumStreamData: 2048})
	lostEarlyFrame.OnLost(&wire.MaxDataFrame{MaximumData: 4096})
	lostEarlyFrame.OnLost(&wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 4})
	lostEarlyFrame.OnLost(&wire.DataBlockedFrame{MaximumData: 0})
	lostEarlyFrame.OnLost(&wire.StreamDataBlockedFrame{StreamID: reusedStreamID, MaximumStreamData: 0})

	// Reject 0-RTT and open a replacement 1-RTT stream reusing the same stream ID.
	c.dropEncryptionLevel(protocol.Encryption0RTT, now)
	c.streamsMap.UseResetMaps()
	c.streamsMap.HandleTransportParameters(&wire.TransportParameters{
		InitialMaxData:                 1024,
		InitialMaxStreamDataBidiLocal:  1024,
		InitialMaxStreamDataBidiRemote: 1024,
		MaxBidiStreamNum:               1,
	})
	c.connFlowController.UpdateSendWindow(1024)

	replacement, err := c.OpenStream()
	require.NoError(t, err)
	require.Equal(t, reusedStreamID, replacement.StreamID())
	n, err := replacement.Write([]byte("fresh"))
	require.NoError(t, err)
	require.Equal(t, len("fresh"), n)

	packet := compose(true)
	var emittedFrames []wire.Frame
	for _, f := range packet.frames {
		emittedFrames = append(emittedFrames, f.Frame)
	}
	require.Equal(t, preservedNonStream, emittedFrames)
	require.Len(t, packet.streamFrames, 1)
	require.Equal(t, reusedStreamID, packet.streamFrames[0].Frame.StreamID)
	require.Equal(t, []byte("fresh"), packet.streamFrames[0].Frame.Data)

	nextPacket := compose(true)
	require.Empty(t, nextPacket.frames)
	require.Empty(t, nextPacket.streamFrames)
}

func TestEmissionReceiveFairness(t *testing.T) {
	for _, gso := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "GSO"}[gso], func(t *testing.T) {
			tc := newEmissionTestConnection(t, gso)
			c := tc.conn
			first := &wire.DatagramFrame{DataLenPresent: true, Data: []byte("first short batch")}
			// Longer than first, so it cannot join first's batch as a short segment.
			next := &wire.DatagramFrame{DataLenPresent: true, Data: []byte("next batch, a longer one")}
			require.NoError(t, c.datagramQueue.Add(first))
			require.NoError(t, c.datagramQueue.Add(next))
			// A pending receive must get a turn before another batch. The receive
			// handler is outside this seam; the sentinel is never decoded.
			c.receivedPackets.PushBack(receivedPacket{})
			require.NoError(t, c.triggerSending(monotime.Now()).err)
			require.Same(t, next, c.datagramQueue.Peek())
			require.Equal(t, deadlineSendImmediately, c.pacingDeadline)
			q := c.emission.queue.(*sendQueue)
			require.Len(t, q.queue, 1)
			c.receivedPackets.PopFront()
			require.NoError(t, c.triggerSending(monotime.Now()).err)
			require.Nil(t, c.datagramQueue.Peek())
			require.Len(t, q.queue, 2)
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).Times(2)
			close(q.closeCalled)
			require.NoError(t, q.Run())
		})
	}
}

func TestEmissionFullQueueResume(t *testing.T) {
	for _, gso := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "GSO"}[gso], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tc := newEmissionTestConnection(t, gso)
				c := tc.conn
				q := c.emission.queue.(*sendQueue)
				for range sendQueueCapacity {
					buf := getPacketBuffer()
					buf.Data = append(buf.Data, 0xff)
					q.Send(buf, 0, protocol.ECNUnsupported, sendMetadata{})
				}
				first := &wire.DatagramFrame{DataLenPresent: true, Data: []byte("one available slot")}
				next := &wire.DatagramFrame{DataLenPresent: true, Data: []byte("resume after worker drains")}
				require.NoError(t, c.datagramQueue.Add(first))
				require.NoError(t, c.datagramQueue.Add(next))
				release := make(chan struct{})
				writes, output := 0, 0
				tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, _ uint16, _ protocol.ECN) error {
					writes++
					if writes == 1 {
						<-release
					}
					if len(b) > 1 {
						output++
					}
					return nil
				}).AnyTimes()
				errCh := make(chan error, 1)
				go func() { errCh <- c.run() }()
				released := false
				defer func() {
					if !released {
						close(release)
					}
					tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
					c.destroy(nil)
					synctest.Wait()
					require.NoError(t, <-errCh)
				}()
				c.scheduleSending()
				synctest.Wait()
				// Wake the connection after the worker has taken its first entry.
				// A worker advertises availability only after its syscall returns.
				c.scheduleSending()
				synctest.Wait()
				require.True(t, q.WouldBlock())
				require.Same(t, next, c.datagramQueue.Peek(), "full queue must not destructively pack the next batch")
				pn, _ := c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
				require.EqualValues(t, 1, pn)
				close(release)
				released = true
				synctest.Wait()
				require.Nil(t, c.datagramQueue.Peek())
				require.Equal(t, 2, output)
			})
		})
	}
}

func TestEmissionDatagramOutput(t *testing.T) {
	for _, gso := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "GSO"}[gso], func(t *testing.T) {
			tc := newEmissionTestConnection(t, gso)
			c := tc.conn
			_, pnLen := c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
			// Fill a segment, including the transparent sealer's seven-byte tag
			// and the DATAGRAM type and two-byte length.
			payloadSize := 1200 - int(wire.ShortHeaderLen(c.connIDManager.Get(), pnLen)) - 7 - 3
			want := [][]byte{bytes.Repeat([]byte{0x41}, payloadSize), bytes.Repeat([]byte{0x42}, payloadSize), []byte("last short datagram")}
			for _, payload := range want {
				require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: payload}))
			}
			require.NoError(t, c.triggerSending(monotime.Now()).err)
			var got [][]byte
			var packets []protocol.PacketNumber
			writes := 0
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, segment uint16, ecn protocol.ECN) error {
				writes++
				require.Equal(t, protocol.ECNUnsupported, ecn)
				if gso {
					require.EqualValues(t, 1200, segment)
				} else {
					require.Zero(t, segment)
				}
				for len(b) > 0 {
					n := len(b)
					if segment != 0 {
						n = min(n, int(segment))
					}
					packet := b[:n]
					b = b[n:]
					hdrLen, pn, _, _, err := wire.ParseShortHeader(packet, c.connIDManager.Get().Len())
					require.NoError(t, err)
					packets = append(packets, pn)
					parser := wire.NewFrameParser(true, false, false)
					payload := packet[hdrLen : n-7]
					typ, consumed, err := parser.ParseType(payload, protocol.Encryption1RTT)
					require.NoError(t, err)
					require.True(t, typ.IsDatagramFrameType())
					frame, consumedFrame, err := parser.ParseDatagramFrame(typ, payload[consumed:], protocol.Version1)
					require.NoError(t, err)
					require.Equal(t, len(payload), consumed+consumedFrame)
					got = append(got, bytes.Clone(frame.Data))
					// An ACK accepted at the socket boundary demonstrates registration
					// already happened, rather than happening after I/O completion.
					acked, err := c.sentPacketHandler.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}, protocol.Encryption1RTT, monotime.Now().Add(time.Millisecond))
					require.NoError(t, err)
					require.True(t, acked.Valid)
				}
				return nil
			}).AnyTimes()
			q := c.emission.queue.(*sendQueue)
			close(q.closeCalled)
			require.NoError(t, q.Run())
			require.Equal(t, want, got)
			require.Equal(t, []protocol.PacketNumber{0, 1, 2}, packets)
			require.Equal(t, map[bool]int{false: 3, true: 1}[gso], writes)
		})
	}
}

// As in observeConstructionBuffer, install an empty pool for sequential
// observations without a worker. Keep each allocation distinct until checked.
func observeEmissionBuffers(t *testing.T, gso bool) *[]*packetBuffer {
	t.Helper()
	pool, capacity := &bufferPool, protocol.MaxPacketBufferSize
	if gso {
		pool, capacity = &largeBufferPool, protocol.MaxLargePacketBufferSize
	}
	constructor := pool.New
	var observed []*packetBuffer
	*pool = sync.Pool{New: func() any {
		b := &packetBuffer{Data: make([]byte, 0, capacity)}
		observed = append(observed, b)
		return b
	}}
	t.Cleanup(func() { *pool = sync.Pool{New: constructor} })
	return &observed
}

func TestEmissionFatalCallerBuffer(t *testing.T) {
	for _, gso := range []bool{false, true} {
		for _, failAt := range []int{1, 2} {
			t.Run(fmt.Sprintf("gso=%t/append=%d", gso, failAt), func(t *testing.T) {
				tc := newEmissionTestConnection(t, gso)
				c := tc.conn
				cause := errors.New("fatal packet construction")
				ctrl := gomock.NewController(t)
				sealing := NewMockSealingManager(ctrl)
				sealer := newMockShortHeaderSealer(ctrl)
				appends := 0
				sealing.EXPECT().Get1RTTSealer().DoAndReturn(func() (handshake.ShortHeaderSealer, error) {
					appends++
					if appends == failAt {
						return nil, cause
					}
					return sealer, nil
				}).Times(failAt)
				c.emission.packer.cryptoSetup = sealing
				observed := observeEmissionBuffers(t, gso)
				_, pnLen := c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
				size := 1200 - int(wire.ShortHeaderLen(c.connIDManager.Get(), pnLen)) - 7 - 3
				for range 2 {
					require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{0x41}, size)}))
				}
				require.ErrorIs(t, c.triggerSending(monotime.Now()).err, cause)
				allocations := failAt
				if gso {
					allocations = 1
				}
				require.Len(t, *observed, allocations)
				if !gso && failAt == 2 {
					require.Equal(t, 1, (*observed)[0].refCount, "earlier ordinary output remains owned by the queue")
				}
				// No allocation follows emission: pool reuse cannot disguise release.
				require.Zero(t, (*observed)[allocations-1].refCount, "fatal caller-owned storage must be released")
				q := c.emission.queue.(*sendQueue)
				queued := 0
				if !gso {
					queued = failAt - 1
				}
				require.Len(t, q.queue, queued)
				pn, _ := c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
				require.EqualValues(t, failAt-1, pn, "fatal output must not refund packet numbers or registration")
				if failAt == 2 {
					acked, err := c.sentPacketHandler.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}}, protocol.Encryption1RTT, monotime.Now().Add(time.Millisecond))
					require.NoError(t, err)
					require.True(t, acked.Valid, "registration survives failed handoff")
				}
				for len(q.queue) > 0 {
					(<-q.queue).buf.Release()
				}
			})
		}
	}
}

func newJumboRefusalEmission(t *testing.T, controller ...string) *testConnection {
	t.Helper()
	config := &Config{InitialPacketSize: 1232, EnableDatagrams: true}
	tc := newConfiguredEmissionTestConnection(t, false, config)
	setJumboRefusalEmission(t, tc.conn, controller...)
	return tc
}

func setJumboRefusalEmission(t *testing.T, c *Conn, controller ...string) {
	t.Helper()
	c.packetCeiling = 8972
	if len(controller) > 0 {
		require.Equal(t, "bbrv3", controller[0])
		require.NoError(t, c.config.SetCongestionControlV1(controller[0]))
		c.emission.enableBBR(monotime.Now(), 8972)
		c.emission.enableBBRECN()
	}
	c.packetSizeFeedback.wakeup = make(chan struct{}, 1)
	c.mtuFallback.dropped = make(chan struct{})
	c.emission.refusals = &c.packetSizeFeedback
	c.emission.queue.(*sendQueue).refusals = &c.packetSizeFeedback
	c.peerParams = &wire.TransportParameters{MaxUDPPayloadSize: 8972}
	c.pathGeneration = 9
	c.mtuDiscoverer = c.newPathMTUFinder(1232, 8972)
	for !c.mtuDiscoverer.done() {
		ping, _ := c.mtuDiscoverer.GetPing(monotime.Now())
		ping.Handler.OnAcked(ping.Frame)
	}
	c.sentPacketHandler.SetMaxDatagramSize(c.maxPacketSize())
	c.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(c.maxPacketSize())))
}

func TestEmissionMaxStreamsCoalescingAndRecovery(t *testing.T) {
	const initialLimit = 8
	c := newConfiguredEmissionTestConnection(t, false, &Config{
		InitialPacketSize:       1200,
		DisablePathMTUDiscovery: true,
		MaxIncomingStreams:      initialLimit,
		MaxIncomingUniStreams:   initialLimit,
	}).conn
	now := monotime.Now()
	ctx := context.Background()
	c.peerParams = &wire.TransportParameters{}

	compose := func() payload {
		var pl payload
		c.emission.packer.composeNextPacketInto(nil, ackhandler.AckCarriage{}, 1200, false, false, false, false, now, protocol.Version1, nil, &pl)
		return pl
	}
	registerSent := func(frames []ackhandler.Frame) protocol.PacketNumber {
		pn := c.sentPacketHandler.PopPacketNumber(protocol.Encryption1RTT)
		c.sentPacketHandler.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, frames, protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
		return pn
	}
	extractMaxStreams := func(t *testing.T, frames []ackhandler.Frame, wantLimit protocol.StreamNum) (*wire.MaxStreamsFrame, *wire.MaxStreamsFrame) {
		t.Helper()
		require.Len(t, frames, 2)
		var uni, bidi *wire.MaxStreamsFrame
		for _, f := range frames {
			msf, ok := f.Frame.(*wire.MaxStreamsFrame)
			require.True(t, ok)
			require.Equal(t, wantLimit, msf.MaxStreamNum)
			switch msf.Type {
			case protocol.StreamTypeUni:
				uni = msf
			case protocol.StreamTypeBidi:
				bidi = msf
			}
		}
		require.NotNil(t, uni)
		require.NotNil(t, bidi)
		return uni, bidi
	}

	// Client-perspective peer tracks the cumulative credit received from the server.
	peer := newClientTestConnection(t, gomock.NewController(t), &Config{
		InitialPacketSize:       1200,
		DisablePathMTUDiscovery: true,
	}, false, connectionOptHandshakeConfirmed()).conn
	peer.peerParams = &wire.TransportParameters{}
	peer.streamsMap.HandleTransportParameters(&wire.TransportParameters{
		MaxBidiStreamNum: initialLimit,
		MaxUniStreamNum:  initialLimit,
	})

	// Peer opens all 8 initial streams of each type, exhausting both limits.
	var highestBidi, highestUni protocol.StreamID
	for range initialLimit {
		bs, err := peer.OpenStream()
		require.NoError(t, err)
		highestBidi = bs.StreamID()
		us, err := peer.OpenUniStream()
		require.NoError(t, err)
		highestUni = us.StreamID()
	}
	_, err := peer.OpenStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})
	_, err = peer.OpenUniStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})

	// Deliver the highest IDs first (sparse opening), implicitly opening the lower 7 of each type.
	_, err = c.streamsMap.getReceiveStream(highestBidi)
	require.NoError(t, err)
	_, err = c.streamsMap.getReceiveStream(highestUni)
	require.NoError(t, err)

	// Accept and delete all 8 incoming streams per type before packing.
	for i := range initialLimit {
		str, err := c.streamsMap.AcceptStream(ctx)
		require.NoError(t, err)
		require.Equal(t, protocol.FirstIncomingBidiStreamServer+4*protocol.StreamID(i), str.StreamID())
		require.NoError(t, c.streamsMap.DeleteStream(str.StreamID()))

		ustr, err := c.streamsMap.AcceptUniStream(ctx)
		require.NoError(t, err)
		require.Equal(t, protocol.FirstIncomingUniStreamServer+4*protocol.StreamID(i), ustr.StreamID())
		require.NoError(t, c.streamsMap.DeleteStream(ustr.StreamID()))
	}

	// Only one coalesced MAX_STREAMS frame per stream type should be packed.
	pkt1 := compose()
	require.Empty(t, pkt1.streamFrames)
	uni16, bidi16 := extractMaxStreams(t, pkt1.frames, 16)
	registerSent(pkt1.frames)
	require.False(t, c.retransmissionQueue.HasData(protocol.Encryption1RTT))
	require.False(t, c.framer.HasData())

	// Deliver limit 16 to the peer and exhaust the remaining 8 streams of each type.
	peer.streamsMap.HandleMaxStreamsFrame(uni16)
	peer.streamsMap.HandleMaxStreamsFrame(bidi16)
	var ninthBidi, ninthUni protocol.StreamID
	for i := range initialLimit {
		bs, err := peer.OpenStream()
		require.NoError(t, err)
		us, err := peer.OpenUniStream()
		require.NoError(t, err)
		if i == 0 {
			ninthBidi = bs.StreamID()
			ninthUni = us.StreamID()
		}
	}
	_, err = peer.OpenStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})
	_, err = peer.OpenUniStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})

	// Complete stream 9 of each type on the receiver to generate limit 17, then pack pkt2.
	_, err = c.streamsMap.getReceiveStream(ninthBidi)
	require.NoError(t, err)
	_, err = c.streamsMap.getReceiveStream(ninthUni)
	require.NoError(t, err)
	bstr, err := c.streamsMap.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, c.streamsMap.DeleteStream(bstr.StreamID()))
	ustr, err := c.streamsMap.AcceptUniStream(ctx)
	require.NoError(t, err)
	require.NoError(t, c.streamsMap.DeleteStream(ustr.StreamID()))

	pkt2 := compose()
	extractMaxStreams(t, pkt2.frames, 17)
	registerSent(pkt2.frames)
	require.False(t, c.framer.HasData())

	// Drive packet-threshold loss via sentPacketHandler for both pkt1 (superseded 16) and pkt2 (current 17).
	var ackPN protocol.PacketNumber
	for range 3 {
		ackPN = registerSent([]ackhandler.Frame{{Frame: &wire.PingFrame{}}})
	}
	_, err = c.sentPacketHandler.ReceivedAck(
		&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: ackPN, Largest: ackPN}}},
		protocol.Encryption1RTT,
		now.Add(time.Millisecond),
	)
	require.NoError(t, err)

	// Superseded limit-16 frames are skipped; current limit-17 frames are requeued on the framer, not retransmissionQueue.
	require.False(t, c.retransmissionQueue.HasData(protocol.Encryption1RTT))
	require.True(t, c.framer.HasData())

	// Peer remains blocked on both stream types until the recovered limit-17 updates arrive.
	_, err = peer.OpenStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})
	_, err = peer.OpenUniStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})

	retransmit := compose()
	uni17, bidi17 := extractMaxStreams(t, retransmit.frames, 17)
	require.False(t, c.framer.HasData())

	// Deliver the recovered limit-17 frames and verify the peer opens client bidi ID 64 and uni ID 66.
	peer.streamsMap.HandleMaxStreamsFrame(uni17)
	peer.streamsMap.HandleMaxStreamsFrame(bidi17)
	bs17, err := peer.OpenStream()
	require.NoError(t, err)
	require.Equal(t, protocol.StreamID(64), bs17.StreamID())
	us17, err := peer.OpenUniStream()
	require.NoError(t, err)
	require.Equal(t, protocol.StreamID(66), us17.StreamID())

	_, err = peer.OpenStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})
	_, err = peer.OpenUniStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})
}

func TestEmissionDropsMaxStreamsOn0RTTRejection(t *testing.T) {
	const initialLimit = 8
	c := newConfiguredEmissionTestConnection(t, false, &Config{
		InitialPacketSize:       1200,
		DisablePathMTUDiscovery: true,
		MaxIncomingStreams:      initialLimit,
		MaxIncomingUniStreams:   initialLimit,
	}).conn
	now := monotime.Now()
	ctx := context.Background()

	compose := func() payload {
		var pl payload
		c.emission.packer.composeNextPacketInto(nil, ackhandler.AckCarriage{}, 1200, false, false, false, false, now, protocol.Version1, nil, &pl)
		return pl
	}

	// Queue two credit increases per type (limits 9 -> 10) before 0-RTT rejection.
	c.peerParams = &wire.TransportParameters{}
	for i := range 2 {
		bidiID := protocol.FirstIncomingBidiStreamServer + 4*protocol.StreamID(i)
		uniID := protocol.FirstIncomingUniStreamServer + 4*protocol.StreamID(i)
		_, err := c.streamsMap.getReceiveStream(bidiID)
		require.NoError(t, err)
		_, err = c.streamsMap.getReceiveStream(uniID)
		require.NoError(t, err)
		bstr, err := c.streamsMap.AcceptStream(ctx)
		require.NoError(t, err)
		require.NoError(t, c.streamsMap.DeleteStream(bstr.StreamID()))
		ustr, err := c.streamsMap.AcceptUniStream(ctx)
		require.NoError(t, err)
		require.NoError(t, c.streamsMap.DeleteStream(ustr.StreamID()))
	}
	require.True(t, c.framer.HasData())

	// 0-RTT rejection discards the pending MAX_STREAMS state.
	c.dropEncryptionLevel(protocol.Encryption0RTT, now)
	require.False(t, c.framer.HasData())
	require.Empty(t, compose().frames)

	// Fresh credit updates (limit 9, lower than pre-rejection 10) pack cleanly after reset.
	c.streamsMap.UseResetMaps()
	_, err := c.streamsMap.getReceiveStream(protocol.FirstIncomingBidiStreamServer)
	require.NoError(t, err)
	_, err = c.streamsMap.getReceiveStream(protocol.FirstIncomingUniStreamServer)
	require.NoError(t, err)
	bstr, err := c.streamsMap.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, c.streamsMap.DeleteStream(bstr.StreamID()))
	ustr, err := c.streamsMap.AcceptUniStream(ctx)
	require.NoError(t, err)
	require.NoError(t, c.streamsMap.DeleteStream(ustr.StreamID()))

	pkt := compose()
	require.Len(t, pkt.frames, 2)
	require.Equal(t, &wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 9}, pkt.frames[0].Frame)
	require.Equal(t, &wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 9}, pkt.frames[1].Frame)
	require.False(t, c.framer.HasData())
}

func TestEmissionMaxDataCoalescingAndRecovery(t *testing.T) {
	const initialWindow = protocol.ByteCount(1000)
	c := newConfiguredEmissionTestConnection(t, false, &Config{
		InitialPacketSize:              1200,
		DisablePathMTUDiscovery:        true,
		InitialConnectionReceiveWindow: uint64(initialWindow),
		MaxConnectionReceiveWindow:     uint64(initialWindow),
	}).conn
	now := monotime.Now()

	compose := func() payload {
		var pl payload
		c.emission.packer.composeNextPacketInto(nil, ackhandler.AckCarriage{}, 1200, false, false, false, false, now, protocol.Version1, nil, &pl)
		return pl
	}
	registerSent := func(frames []ackhandler.Frame) protocol.PacketNumber {
		pn := c.sentPacketHandler.PopPacketNumber(protocol.Encryption1RTT)
		c.sentPacketHandler.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, frames, protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
		return pn
	}
	ackRangesForSent := func(pns []protocol.PacketNumber) []wire.AckRange {
		// Merge only consecutive sent packet numbers so skipped numbers are never acknowledged.
		var ranges []wire.AckRange
		for _, pn := range slices.Backward(pns) {
			if len(ranges) != 0 && ranges[len(ranges)-1].Smallest == pn+1 {
				ranges[len(ranges)-1].Smallest = pn
			} else {
				ranges = append(ranges, wire.AckRange{Smallest: pn, Largest: pn})
			}
		}
		return ranges
	}

	// Two prepareEmission calls before packing coalesce into a single MAX_DATA at the latest window.
	require.True(t, c.connFlowController.AddBytesRead(500))
	c.prepareEmission(now)
	require.True(t, c.connFlowController.AddBytesRead(500))
	c.prepareEmission(now)

	pkt1 := compose()
	require.Empty(t, pkt1.streamFrames)
	require.Len(t, pkt1.frames, 1)
	require.Equal(t, &wire.MaxDataFrame{MaximumData: 2000}, pkt1.frames[0].Frame)
	require.NotNil(t, pkt1.frames[0].Handler)
	pn1 := registerSent(pkt1.frames)
	require.False(t, c.retransmissionQueue.HasData(protocol.Encryption1RTT))
	require.False(t, c.framer.HasData())

	// Advance window and send a superseding MAX_DATA, then trigger packet-threshold loss of pn1.
	require.True(t, c.connFlowController.AddBytesRead(500))
	c.prepareEmission(now)
	pkt2 := compose()
	require.Len(t, pkt2.frames, 1)
	require.Equal(t, &wire.MaxDataFrame{MaximumData: 2500}, pkt2.frames[0].Frame)
	pn2 := registerSent(pkt2.frames)

	ackedPNs := []protocol.PacketNumber{pn2}
	for range 3 {
		ackedPNs = append(ackedPNs, registerSent([]ackhandler.Frame{{Frame: &wire.PingFrame{}}}))
	}
	// ACK pn2 and the trailing packets so pn1 is declared lost while pn2 is ACKed.
	_, err := c.sentPacketHandler.ReceivedAck(&wire.AckFrame{
		AckRanges: ackRangesForSent(ackedPNs),
	}, protocol.Encryption1RTT, now.Add(time.Millisecond))
	require.NoError(t, err)
	require.Greater(t, ackedPNs[len(ackedPNs)-1], pn1)
	require.False(t, c.retransmissionQueue.HasData(protocol.Encryption1RTT))
	require.False(t, c.framer.HasData(), "loss of superseded MAX_DATA must not re-queue")
	require.Empty(t, compose().frames)

	// Advance window again, lose the current MAX_DATA packet via packet-threshold loss,
	// and verify framerMaxDataHandler re-queues it without using retransmissionQueue.
	require.True(t, c.connFlowController.AddBytesRead(500))
	c.prepareEmission(now)
	pkt3 := compose()
	require.Len(t, pkt3.frames, 1)
	require.Equal(t, &wire.MaxDataFrame{MaximumData: 3000}, pkt3.frames[0].Frame)
	pn3 := registerSent(pkt3.frames)

	tailPNs := make([]protocol.PacketNumber, 0, 3)
	for range 3 {
		tailPNs = append(tailPNs, registerSent([]ackhandler.Frame{{Frame: &wire.PingFrame{}}}))
	}
	_, err = c.sentPacketHandler.ReceivedAck(&wire.AckFrame{
		AckRanges: ackRangesForSent(tailPNs),
	}, protocol.Encryption1RTT, now.Add(2*time.Millisecond))
	require.NoError(t, err)
	require.Greater(t, tailPNs[0], pn3)
	require.False(t, c.retransmissionQueue.HasData(protocol.Encryption1RTT))
	require.True(t, c.framer.HasData(), "loss of current MAX_DATA must re-queue")

	retx := compose()
	require.Len(t, retx.frames, 1)
	require.Equal(t, &wire.MaxDataFrame{MaximumData: 3000}, retx.frames[0].Frame)
	require.False(t, c.framer.HasData())
}
