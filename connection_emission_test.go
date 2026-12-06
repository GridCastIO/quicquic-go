package quic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
		return c.emission.packer.composeNextPacket(nil, ackhandler.AckCarriage{}, 1200, false, false, false, false, now, protocol.Version1, nil)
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
		return c.emission.packer.composeNextPacket(nil, ackhandler.AckCarriage{}, 1200, false, false, false, false, now, protocol.Version1, nil)
	}

	// Peer client streamsMap tracks the cumulative credit received from the server.
	peer := newConfiguredEmissionTestConnection(t, false, &Config{
		InitialPacketSize:       1200,
		DisablePathMTUDiscovery: true,
	}).conn
	peer.peerParams = &wire.TransportParameters{}
	peer.streamsMap.HandleTransportParameters(&wire.TransportParameters{
		MaxBidiStreamNum: initialLimit,
		MaxUniStreamNum:  initialLimit,
	})

	// Open the highest allowed bidi and uni stream IDs first (sparse sequence),
	// implicitly opening the lower 7 streams of each type.
	highestBidi := protocol.StreamNum(initialLimit).StreamID(protocol.StreamTypeBidi, protocol.PerspectiveClient)
	highestUni := protocol.StreamNum(initialLimit).StreamID(protocol.StreamTypeUni, protocol.PerspectiveClient)
	_, err := c.streamsMap.getReceiveStream(highestBidi)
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
	require.Len(t, pkt1.frames, 2)
	var uni16, bidi16 ackhandler.Frame
	for _, f := range pkt1.frames {
		msf, ok := f.Frame.(*wire.MaxStreamsFrame)
		require.True(t, ok)
		switch msf.Type {
		case protocol.StreamTypeUni:
			require.Equal(t, protocol.StreamNum(16), msf.MaxStreamNum)
			uni16 = f
		case protocol.StreamTypeBidi:
			require.Equal(t, protocol.StreamNum(16), msf.MaxStreamNum)
			bidi16 = f
		}
	}
	require.NotNil(t, uni16.Frame)
	require.NotNil(t, bidi16.Frame)
	require.False(t, c.retransmissionQueue.HasData(protocol.Encryption1RTT))
	require.False(t, c.framer.HasData())

	// Open, accept, and delete one more stream of each type (limit 17) and pack it.
	nextBidi := protocol.StreamNum(initialLimit+1).StreamID(protocol.StreamTypeBidi, protocol.PerspectiveClient)
	nextUni := protocol.StreamNum(initialLimit+1).StreamID(protocol.StreamTypeUni, protocol.PerspectiveClient)
	_, err = c.streamsMap.getReceiveStream(nextBidi)
	require.NoError(t, err)
	_, err = c.streamsMap.getReceiveStream(nextUni)
	require.NoError(t, err)
	bstr, err := c.streamsMap.AcceptStream(ctx)
	require.NoError(t, err)
	require.NoError(t, c.streamsMap.DeleteStream(bstr.StreamID()))
	ustr, err := c.streamsMap.AcceptUniStream(ctx)
	require.NoError(t, err)
	require.NoError(t, c.streamsMap.DeleteStream(ustr.StreamID()))

	pkt2 := compose()
	require.Len(t, pkt2.frames, 2)
	var uni17, bidi17 ackhandler.Frame
	for _, f := range pkt2.frames {
		msf, ok := f.Frame.(*wire.MaxStreamsFrame)
		require.True(t, ok)
		switch msf.Type {
		case protocol.StreamTypeUni:
			require.Equal(t, protocol.StreamNum(17), msf.MaxStreamNum)
			uni17 = f
		case protocol.StreamTypeBidi:
			require.Equal(t, protocol.StreamNum(17), msf.MaxStreamNum)
			bidi17 = f
		}
	}

	// Loss of superseded limits (16) produces no stale frame and does not touch retransmissionQueue.
	uni16.Handler.OnLost(uni16.Frame)
	bidi16.Handler.OnLost(bidi16.Frame)
	require.False(t, c.retransmissionQueue.HasData(protocol.Encryption1RTT))
	require.False(t, c.framer.HasData())
	require.Empty(t, compose().frames)

	// Loss of the current bidi limit (17) re-arms only bidi and leaves uni untouched.
	bidi17.Handler.OnLost(bidi17.Frame)
	require.False(t, c.retransmissionQueue.HasData(protocol.Encryption1RTT))
	require.True(t, c.framer.HasData())
	retransmit := compose()
	require.Len(t, retransmit.frames, 1)
	require.Equal(t, &wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 17}, retransmit.frames[0].Frame)
	require.False(t, c.framer.HasData())

	// Deliver the latest updates (uni17 + retransmitted bidi17) to the peer and verify cumulative credit.
	peer.streamsMap.HandleMaxStreamsFrame(uni17.Frame.(*wire.MaxStreamsFrame))
	peer.streamsMap.HandleMaxStreamsFrame(retransmit.frames[0].Frame.(*wire.MaxStreamsFrame))
	for range 17 {
		_, err := peer.OpenStream()
		require.NoError(t, err)
		_, err = peer.OpenUniStream()
		require.NoError(t, err)
	}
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
		return c.emission.packer.composeNextPacket(nil, ackhandler.AckCarriage{}, 1200, false, false, false, false, now, protocol.Version1, nil)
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
