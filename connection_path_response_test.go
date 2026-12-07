package quic

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type recordedPacketWrite struct {
	data    []byte
	addr    net.Addr
	oob     []byte
	gsoSize uint16
	ecn     protocol.ECN
}

type recordingRawConn struct {
	localAddr net.Addr
	mu        sync.Mutex
	writes    []recordedPacketWrite
	written   chan struct{}
	hold      func(recordedPacketWrite) bool
	gate      chan struct{}
}

func newRecordingRawConn(localAddr net.Addr) *recordingRawConn {
	return &recordingRawConn{
		localAddr: localAddr,
		written:   make(chan struct{}, 32),
		gate:      make(chan struct{}),
	}
}

func (c *recordingRawConn) ReadPacket() (receivedPacket, error) {
	return receivedPacket{}, net.ErrClosed
}
func (c *recordingRawConn) LocalAddr() net.Addr             { return c.localAddr }
func (c *recordingRawConn) SetReadDeadline(time.Time) error { return nil }
func (c *recordingRawConn) Close() error                    { return nil }
func (c *recordingRawConn) capabilities() connCapabilities  { return connCapabilities{} }

func (c *recordingRawConn) WritePacket(b []byte, addr net.Addr, packetInfoOOB []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	w := recordedPacketWrite{
		data:    bytes.Clone(b),
		addr:    addr,
		oob:     bytes.Clone(packetInfoOOB),
		gsoSize: gsoSize,
		ecn:     ecn,
	}
	if c.hold != nil && c.hold(w) {
		<-c.gate
	}
	c.mu.Lock()
	c.writes = append(c.writes, w)
	c.mu.Unlock()
	select {
	case c.written <- struct{}{}:
	default:
	}
	return len(b), nil
}

func (c *recordingRawConn) release() {
	select {
	case <-c.gate:
	default:
		close(c.gate)
	}
}

func (c *recordingRawConn) snapshot() []recordedPacketWrite {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]recordedPacketWrite, len(c.writes))
	copy(out, c.writes)
	return out
}

func (c *recordingRawConn) findPathResponses(t *testing.T, connIDLen int) []struct {
	write recordedPacketWrite
	frame *wire.PathResponseFrame
} {
	t.Helper()
	var matches []struct {
		write recordedPacketWrite
		frame *wire.PathResponseFrame
	}
	for i, w := range c.snapshot() {
		frames, err := decodeSchedulingFrames(w.data, connIDLen)
		require.NoError(t, err, "write %d", i)
		for _, f := range frames {
			if pr, ok := f.(*wire.PathResponseFrame); ok {
				matches = append(matches, struct {
					write recordedPacketWrite
					frame *wire.PathResponseFrame
				}{write: w, frame: pr})
			}
		}
	}
	return matches
}

func newWildcardServerLegacyConnection(
	t *testing.T,
	ctrl *gomock.Controller,
	activePeer *net.UDPAddr,
	activeInfo packetInfo,
) (*testConnection, *MockUnpacker, *recordingRawConn) {
	t.Helper()
	unpacker := NewMockUnpacker(ctrl)
	tc := newServerTestConnection(
		t,
		ctrl,
		&Config{DisablePathMTUDiscovery: true},
		false,
		connectionOptUnpacker(unpacker),
		connectionOptHandshakeConfirmed(),
		connectionOptRTT(time.Second),
	)
	useSchedulingPacketPacker(t, ctrl, tc, nil)
	raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
	sc := newSendConn(raw, activePeer, activeInfo, utils.DefaultLogger)
	q := newSendQueue(sc, &tc.conn.handshakeSendFeedback)
	tc.conn.conn = sc
	tc.conn.emission.queue = q
	tc.remoteAddr = activePeer
	require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456}))
	return tc, unpacker, raw
}

func makeShortHeaderPayload(t *testing.T, frames ...wire.Frame) []byte {
	t.Helper()
	var payload []byte
	for _, f := range frames {
		var err error
		payload, err = f.Append(payload, protocol.Version1)
		require.NoError(t, err)
	}
	return payload
}

func enqueueServerShortPacket(c *Conn, remote net.Addr, info packetInfo, size int) {
	buf := getPacketBuffer()
	buf.Data = buf.Data[:size]
	clear(buf.Data)
	// Initialize a valid 1-RTT short-header first byte (form=0, fixed=1) so
	// recycled long-header buffers from earlier tests are never misclassified.
	buf.Data[0] = 0x40
	c.handlePacket(receivedPacket{
		data:       buf.Data,
		buffer:     buf,
		remoteAddr: remote,
		info:       info,
		rcvTime:    monotime.Now(),
	})
}

func TestServerPathResponseLegacySteadyActivePath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
		connIDLen := tc.conn.connIDManager.Get().Len()

		errChan := make(chan error, 1)
		defer func() {
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-errChan)
		}()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		challenge := [8]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
		payload := makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: challenge})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
		)

		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		synctest.Wait()

		responses := raw.findPathResponses(t, connIDLen)
		require.Len(t, responses, 1)
		require.Equal(t, challenge, responses[0].frame.Data)
		require.Equal(t, peerA, responses[0].write.addr)
		require.Equal(t, localA.OOB(), responses[0].write.oob)
		require.Nil(t, tc.conn.pathManager, "steady active-path challenge must not create candidate path state")
	})
}

func TestServerPathResponseLegacySameBatchRebind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
		connIDLen := tc.conn.connIDManager.Get().Len()

		// Step 1: validate candidate (peerB, localB) before starting the run loop so
		// a single non-probing packet from (peerB, localB) will rebind immediately.
		errChan := make(chan error, 1)
		defer func() {
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-errChan)
		}()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		// Probe candidate path (peerB, localB) with a 1200-byte probing packet.
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0}, nil,
		)
		enqueueServerShortPacket(tc.conn, peerB, localB, protocol.MinInitialPacketSize)
		synctest.Wait()

		// Find the server's PATH_CHALLENGE sent to (peerB, localB).
		var serverChallenge *wire.PathChallengeFrame
		for _, w := range raw.snapshot() {
			if addrsEqual(w.addr, peerB) {
				frames, err := decodeSchedulingFrames(w.data, connIDLen)
				require.NoError(t, err)
				for _, f := range frames {
					if pc, ok := f.(*wire.PathChallengeFrame); ok {
						serverChallenge = pc
					}
				}
			}
		}
		require.NotNil(t, serverChallenge, "expected candidate PATH_CHALLENGE on new tuple")

		// Validate candidate (peerB, localB) by returning its PATH_RESPONSE in a probing packet
		// (no migration yet because no non-probing packet arrived on peerB).
		valPayload := makeShortHeaderPayload(t, &wire.PathResponseFrame{Data: serverChallenge.Data})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(11), protocol.PacketNumberLen2, protocol.KeyPhaseZero, valPayload, nil,
		)
		enqueueServerShortPacket(tc.conn, peerB, localB, 100)
		synctest.Wait()
		require.Equal(t, peerA, tc.conn.RemoteAddr(), "must remain on peerA until non-probing packet arrives on peerB")

		// Step 2: deliver active-path PATH_CHALLENGE on (peerA, localA) and
		// non-probing rebind trigger on (peerB, localB) in the SAME receive batch.
		challenge := [8]byte{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44}
		chPayload := makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: challenge})
		rebindPayload := makeShortHeaderPayload(t, &wire.PingFrame{})
		gomock.InOrder(
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero, chPayload, nil,
			),
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero, rebindPayload, nil,
			),
		)

		// Enqueue both packets before yielding so handlePackets drains both in one batch.
		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		enqueueServerShortPacket(tc.conn, peerB, localB, 100)
		synctest.Wait()

		require.Equal(t, peerB, tc.conn.RemoteAddr(), "connection should have rebound to peerB")

		responses := raw.findPathResponses(t, connIDLen)
		require.Len(t, responses, 1)
		require.Equal(t, challenge, responses[0].frame.Data)
		require.Equal(t, peerA, responses[0].write.addr, "PATH_RESPONSE must use challenge's peer address")
		require.Equal(t, localA.OOB(), responses[0].write.oob, "PATH_RESPONSE must use challenge's local endpoint")
	})
}

func TestServerPathResponseLegacySecondLocalIP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
		connIDLen := tc.conn.connIDManager.Get().Len()

		errChan := make(chan error, 1)
		defer func() {
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-errChan)
		}()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		challenge := [8]byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
		payload := makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: challenge})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
		)

		enqueueServerShortPacket(tc.conn, peerA, localB, 100)
		synctest.Wait()

		responses := raw.findPathResponses(t, connIDLen)
		require.Len(t, responses, 1)
		require.Equal(t, challenge, responses[0].frame.Data)
		require.Equal(t, peerA, responses[0].write.addr)
		require.Equal(t, localB.OOB(), responses[0].write.oob, "response must leave from the second local IP")
		require.NotNil(t, tc.conn.pathManager, "second local IP must route through candidate pathManager")
		require.NotNil(t, tc.conn.pathManager.getPath(peerA, localB))
	})
}

func TestServerPathResponseLegacyInQueueRebindAndRegistrationOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
		connIDLen := tc.conn.connIDManager.Get().Len()

		// Hold the send worker on an occupying write so the queued PATH_RESPONSE stays
		// in sendQueue.queue while rebindPath updates sconn.remoteAddrInfo.
		raw.hold = func(w recordedPacketWrite) bool {
			return bytes.Equal(w.data, []byte("occupy worker"))
		}
		q := tc.conn.emission.queue.(*sendQueue)
		q.Send(getPacketWithContents([]byte("occupy worker")), 0, protocol.ECNUnsupported, sendMetadata{})

		errChan := make(chan error, 1)
		defer func() {
			raw.release()
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-errChan)
		}()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		beforePN, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
		challenge := [8]byte{0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49}
		payload := makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: challenge})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
		)

		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		synctest.Wait()

		// Recovery registration must have already occurred while the worker is still blocked.
		afterPN, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
		require.Greater(t, afterPN, beforePN, "recovery registration must precede asynchronous socket I/O")
		require.Empty(t, raw.snapshot(), "response must not be written synchronously while send worker is blocked")

		// Rebind sconn to (peerB, localB) while the response is still queued in sendQueue.
		tc.conn.emission.rebindPath(peerB, localB)
		raw.release()
		synctest.Wait()

		// Decode only QUIC packets (skip the raw "occupy worker" sentinel).
		var found []*wire.PathResponseFrame
		var foundWrite recordedPacketWrite
		for _, w := range raw.snapshot() {
			if bytes.Equal(w.data, []byte("occupy worker")) {
				continue
			}
			frames, err := decodeSchedulingFrames(w.data, connIDLen)
			require.NoError(t, err)
			for _, f := range frames {
				if pr, ok := f.(*wire.PathResponseFrame); ok {
					found = append(found, pr)
					foundWrite = w
				}
			}
		}
		require.Len(t, found, 1)
		require.Equal(t, challenge, found[0].Data)
		require.Equal(t, peerA, foundWrite.addr, "queued PATH_RESPONSE must keep its pinned peer address across rebind")
		require.Equal(t, localA.OOB(), foundWrite.oob, "queued PATH_RESPONSE must keep its pinned local endpoint across rebind")
	})
}

func TestServerPathResponseLegacyBBRSameBatchRebind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		conf := &Config{DisablePathMTUDiscovery: true}
		require.NoError(t, conf.SetCongestionControlV1("bbrv3"))

		unpacker := NewMockUnpacker(ctrl)
		tc := newServerTestConnection(
			t,
			ctrl,
			conf,
			false,
			connectionOptUnpacker(unpacker),
			connectionOptHandshakeConfirmed(),
			connectionOptRTT(time.Second),
		)
		useSchedulingPacketPacker(t, ctrl, tc, nil)
		raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
		sc := newSendConn(raw, peerA, localA, utils.DefaultLogger)
		q := newSendQueue(sc, &tc.conn.handshakeSendFeedback)
		tc.conn.conn = sc
		tc.conn.emission.queue = q
		tc.remoteAddr = peerA
		require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456}))
		connIDLen := tc.conn.connIDManager.Get().Len()

		errChan := make(chan error, 1)
		defer func() {
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-errChan)
		}()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		// Validate candidate (peerB, localB).
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0}, nil,
		)
		enqueueServerShortPacket(tc.conn, peerB, localB, protocol.MinInitialPacketSize)
		synctest.Wait()

		var serverChallenge *wire.PathChallengeFrame
		for _, w := range raw.snapshot() {
			if addrsEqual(w.addr, peerB) {
				frames, err := decodeSchedulingFrames(w.data, connIDLen)
				require.NoError(t, err)
				for _, f := range frames {
					if pc, ok := f.(*wire.PathChallengeFrame); ok {
						serverChallenge = pc
					}
				}
			}
		}
		require.NotNil(t, serverChallenge)

		valPayload := makeShortHeaderPayload(t, &wire.PathResponseFrame{Data: serverChallenge.Data})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(11), protocol.PacketNumberLen2, protocol.KeyPhaseZero, valPayload, nil,
		)
		enqueueServerShortPacket(tc.conn, peerB, localB, 100)
		synctest.Wait()

		challenge := [8]byte{0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98}
		chPayload := makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: challenge})
		rebindPayload := makeShortHeaderPayload(t, &wire.PingFrame{})
		gomock.InOrder(
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero, chPayload, nil,
			),
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero, rebindPayload, nil,
			),
		)

		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		enqueueServerShortPacket(tc.conn, peerB, localB, 100)
		synctest.Wait()

		responses := raw.findPathResponses(t, connIDLen)
		require.Len(t, responses, 1)
		require.Equal(t, challenge, responses[0].frame.Data)
		require.Equal(t, peerA, responses[0].write.addr)
		require.Equal(t, localA.OOB(), responses[0].write.oob)
	})
}

func TestSendQueueBatchSplitsAroundTargetedEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type targetedWrite struct {
			data []byte
			addr net.Addr
			info packetInfo
		}
		var targetedWrites []targetedWrite
		base := &fakeBatchSendConn{
			accept: func(_ int, bufs [][]byte) (int, error) { return len(bufs), nil },
		}
		conn := &recordingBatchTargetConn{
			fakeBatchSendConn: base,
			onWriteTo: func(b []byte, addr net.Addr, info packetInfo) error {
				targetedWrites = append(targetedWrites, targetedWrite{
					data: bytes.Clone(b),
					addr: addr,
					info: info,
				})
				return nil
			},
		}
		q := newSendQueue(conn, nil)

		peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 99), Port: 4444}
		info := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		q.Send(getPacketWithContents([]byte("ord0")), 0, protocol.ECNUnsupported, sendMetadata{})
		q.Send(getPacketWithContents([]byte("ord1")), 0, protocol.ECNUnsupported, sendMetadata{})
		q.Send(getPacketWithContents([]byte("resp")), 0, protocol.ECNUnsupported, sendMetadata{target: newSendTarget(peer, info)})
		q.Send(getPacketWithContents([]byte("ord2")), 0, protocol.ECNUnsupported, sendMetadata{})
		q.Send(getPacketWithContents([]byte("ord3")), 0, protocol.ECNUnsupported, sendMetadata{})

		startAndFinishQueue(t, q, nil)

		require.Len(t, base.batches, 2, "targeted entry must split batches around it")
		require.Equal(t, [][]byte{[]byte("ord0"), []byte("ord1")}, base.batches[0])
		require.Equal(t, [][]byte{[]byte("ord2"), []byte("ord3")}, base.batches[1])
		require.Len(t, targetedWrites, 1)
		require.Equal(t, []byte("resp"), targetedWrites[0].data)
		require.Equal(t, peer, targetedWrites[0].addr)
		require.Equal(t, info, targetedWrites[0].info)
	})
}

type recordingBatchTargetConn struct {
	*fakeBatchSendConn
	onWriteTo func([]byte, net.Addr, packetInfo) error
}

func (c *recordingBatchTargetConn) WriteTo(b []byte, addr net.Addr, info packetInfo) error {
	return c.onWriteTo(b, addr, info)
}

func TestServerPathResponseBoundedQueueAndBackpressure(t *testing.T) {
	ctrl := gomock.NewController(t)
	peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
	localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
	tc, _, _ := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)

	// Cap at maxPathResponses without panic or unbounded growth.
	for i := range maxPathResponses + 10 {
		tc.conn.emission.queuePathResponse([8]byte{byte(i)}, peerA, localA)
	}
	require.Len(t, tc.conn.emission.pendingPathResponses, maxPathResponses)

	// Fill sendQueue to capacity and verify sendPendingPathResponse defers without dropping.
	q := tc.conn.emission.queue.(*sendQueue)
	for range sendQueueCapacity {
		q.Send(getPacketWithContents([]byte("fill")), 0, protocol.ECNUnsupported, sendMetadata{})
	}
	require.True(t, q.WouldBlock())
	beforePN, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
	res := tc.conn.emission.send(monotime.Now(), true)
	require.NoError(t, res.err)
	require.Equal(t, emissionQueueFull, res.stop)
	require.NotNil(t, res.available)
	require.Len(t, tc.conn.emission.pendingPathResponses, maxPathResponses, "full sendQueue must not drop pending response")
	afterPN, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
	require.Equal(t, beforePN, afterPN, "full sendQueue must not consume packet number")

	// Drain one slot and confirm one response is packed, registered, and queued.
	(<-q.queue).release()
	res = tc.conn.emission.send(monotime.Now(), true)
	require.NoError(t, res.err)
	require.True(t, res.progress)
	require.Len(t, tc.conn.emission.pendingPathResponses, maxPathResponses-1)

	for len(q.queue) > 0 {
		(<-q.queue).release()
	}
}

func TestPathManagerDistinctLocalIPCandidates(t *testing.T) {
	connIDs := []protocol.ConnectionID{
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		protocol.ParseConnectionID([]byte{5, 6, 7, 8}),
	}
	var retired []protocol.ConnectionID
	pm := newPathManager(
		func(id pathID) (protocol.ConnectionID, bool) { return connIDs[id], true },
		func(id pathID) { retired = append(retired, connIDs[id]) },
		func() time.Duration { return 200 * time.Millisecond },
		utils.DefaultLogger,
	)

	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 50), Port: 6000}
	local1 := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
	local2 := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
	mappedLocal1 := packetInfo{addr: netip.MustParseAddr("::ffff:127.0.0.1")}
	require.True(t, packetInfoEqual(local1, mappedLocal1))
	require.False(t, packetInfoEqual(local1, local2))

	now := monotime.Now()
	cid1, frames1, _ := pm.HandlePacket(peer, local1, now, 1200, nil, false)
	require.Equal(t, connIDs[0], cid1)
	require.Len(t, frames1, 1)

	cid2, frames2, _ := pm.HandlePacket(peer, local2, now, 1200, nil, false)
	require.Equal(t, connIDs[1], cid2)
	require.Len(t, frames2, 1)

	p1 := pm.getPath(peer, local1)
	p2 := pm.getPath(peer, local2)
	require.NotNil(t, p1)
	require.NotNil(t, p2)
	require.NotSame(t, p1, p2)
	require.Same(t, p1, pm.getPath(peer, mappedLocal1))

	pm.SwitchToPath(peer, local2)
	require.Equal(t, []protocol.ConnectionID{connIDs[0]}, retired)
}

func TestServerPathResponseLegacyEmptyInfoPreservesActiveSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		// Start with active secondary local IP (localB).
		tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localB)
		connIDLen := tc.conn.connIDManager.Get().Len()

		errChan := make(chan error, 1)
		defer func() {
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-errChan)
		}()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		// Validate candidate (peerB, localA).
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0}, nil,
		)
		enqueueServerShortPacket(tc.conn, peerB, localA, protocol.MinInitialPacketSize)
		synctest.Wait()

		var serverChallenge *wire.PathChallengeFrame
		for _, w := range raw.snapshot() {
			if addrsEqual(w.addr, peerB) {
				frames, err := decodeSchedulingFrames(w.data, connIDLen)
				require.NoError(t, err)
				for _, f := range frames {
					if pc, ok := f.(*wire.PathChallengeFrame); ok {
						serverChallenge = pc
					}
				}
			}
		}
		require.NotNil(t, serverChallenge)

		valPayload := makeShortHeaderPayload(t, &wire.PathResponseFrame{Data: serverChallenge.Data})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(11), protocol.PacketNumberLen2, protocol.KeyPhaseZero, valPayload, nil,
		)
		enqueueServerShortPacket(tc.conn, peerB, localA, 100)
		synctest.Wait()

		// Deliver active-path challenge with empty packetInfo{}, followed in the same batch
		// by a rebind to (peerB, localA). The response must snapshot active localB.
		challenge := [8]byte{0xc2, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
		chPayload := makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: challenge})
		rebindPayload := makeShortHeaderPayload(t, &wire.PingFrame{})
		gomock.InOrder(
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero, chPayload, nil,
			),
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero, rebindPayload, nil,
			),
		)
		enqueueServerShortPacket(tc.conn, peerA, packetInfo{}, 100)
		enqueueServerShortPacket(tc.conn, peerB, localA, 100)
		synctest.Wait()

		responses := raw.findPathResponses(t, connIDLen)
		require.Len(t, responses, 1)
		require.Equal(t, challenge, responses[0].frame.Data)
		require.Equal(t, peerA, responses[0].write.addr)
		require.Equal(t, localB.OOB(), responses[0].write.oob, "peer-only match must preserve active source metadata across rebind")
	})
}

func TestServerPathResponseActiveCongestionAccounting(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
			conf := &Config{DisablePathMTUDiscovery: true}
			require.NoError(t, conf.SetCongestionControlV1(controller))

			unpacker := NewMockUnpacker(ctrl)
			tc := newServerTestConnection(
				t,
				ctrl,
				conf,
				false,
				connectionOptUnpacker(unpacker),
				connectionOptHandshakeConfirmed(),
				connectionOptRTT(100*time.Millisecond),
			)
			useSchedulingPacketPacker(t, ctrl, tc, nil)
			raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
			sc := newSendConn(raw, peerA, localA, utils.DefaultLogger)
			q := newSendQueue(sc, &tc.conn.handshakeSendFeedback).(*sendQueue)
			tc.conn.conn = sc
			tc.conn.emission.queue = q
			tc.remoteAddr = peerA
			require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456}))

			// Fill the active congestion window so SendMode cannot admit another 1200B packet.
			now := monotime.Now()
			var fillerPNs []protocol.PacketNumber
			for i := range 64 {
				if tc.conn.sentPacketHandler.SendMode(now) != ackhandler.SendAny {
					break
				}
				if bbr, ok := tc.conn.sentPacketHandler.(boundedRecovery); ok {
					bbr.PrepareBBRSend(now)
					if _, allowance := bbr.SendAllowance(now); allowance < protocol.MinInitialPacketSize {
						break
					}
				}
				pn := tc.conn.sentPacketHandler.PopPacketNumber(protocol.Encryption1RTT)
				tc.conn.sentPacketHandler.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []ackhandler.Frame{{Frame: &wire.PingFrame{}, Handler: emptyHandler{}}}, protocol.Encryption1RTT, protocol.ECNNon, protocol.MinInitialPacketSize, false, false)
				fillerPNs = append(fillerPNs, pn)
				_ = i
			}
			require.NotEmpty(t, fillerPNs)

			challenge := [8]byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0}
			tc.conn.emission.queuePathResponse(challenge, peerA, localA)

			// While congestion-limited, the steady active-path response must wait.
			beforePN, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
			res := tc.conn.emission.send(now, true)
			require.NoError(t, res.err)
			require.Len(t, tc.conn.emission.pendingPathResponses, 1, "active-path response must wait while cwnd is exhausted")
			afterPN, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
			require.Equal(t, beforePN, afterPN)

			// Acknowledge the in-flight filler packets (excluding any randomly skipped PNs)
			// so send allowance reopens deterministically.
			now = now.Add(20 * time.Millisecond)
			var ackRanges []wire.AckRange
			for i := len(fillerPNs) - 1; i >= 0; i-- {
				pn := fillerPNs[i]
				if len(ackRanges) > 0 && pn == ackRanges[len(ackRanges)-1].Smallest-1 {
					ackRanges[len(ackRanges)-1].Smallest = pn
				} else {
					ackRanges = append(ackRanges, wire.AckRange{Smallest: pn, Largest: pn})
				}
			}
			_, err := tc.conn.sentPacketHandler.ReceivedAck(
				&wire.AckFrame{AckRanges: ackRanges},
				protocol.Encryption1RTT,
				now,
			)
			require.NoError(t, err)

			// Now the response must emit and charge its 1200B to active-path in-flight accounting.
			var beforeAllowance protocol.ByteCount
			if bbr, ok := tc.conn.sentPacketHandler.(boundedRecovery); ok {
				bbr.PrepareBBRSend(now)
				_, beforeAllowance = bbr.SendAllowance(now)
			}
			res = tc.conn.emission.send(now, true)
			require.NoError(t, res.err)
			require.True(t, res.progress)
			require.Empty(t, tc.conn.emission.pendingPathResponses)
			require.Equal(t, 1, len(q.queue))
			entry := <-q.queue
			require.EqualValues(t, protocol.MinInitialPacketSize, entry.buf.Len())
			require.NotNil(t, entry.metadata.target)
			require.Equal(t, peerA, entry.metadata.target.addr)
			require.Equal(t, localA.OOB(), entry.metadata.target.oob)
			if bbr, ok := tc.conn.sentPacketHandler.(boundedRecovery); ok {
				bbr.PrepareBBRSend(now)
				_, afterAllowance := bbr.SendAllowance(now)
				require.Equal(t, beforeAllowance-protocol.MinInitialPacketSize, afterAllowance, "active-path response must deduct 1200B from BBR send allowance")
			}
			// Drain entry cleanly.
			entry.release()
			// Confirm in-flight charge via ordinary appData history: acknowledging the response PN succeeds and counts as valid.
			acked, err := tc.conn.sentPacketHandler.ReceivedAck(
				&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: beforePN, Largest: beforePN}}},
				protocol.Encryption1RTT,
				now.Add(10*time.Millisecond),
			)
			require.NoError(t, err)
			require.True(t, acked.Valid)
		})
	}
}

func TestServerPathResponseOldTupleStaysOffReplacementWindowWhenProbeHistoryFull(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
			localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			conf := &Config{DisablePathMTUDiscovery: true}
			require.NoError(t, conf.SetCongestionControlV1(controller))

			unpacker := NewMockUnpacker(ctrl)
			tc := newServerTestConnection(
				t,
				ctrl,
				conf,
				false,
				connectionOptUnpacker(unpacker),
				connectionOptHandshakeConfirmed(),
				connectionOptRTT(100*time.Millisecond),
			)
			useSchedulingPacketPacker(t, ctrl, tc, nil)
			raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
			sc := newSendConn(raw, peerB, localB, utils.DefaultLogger)
			q := newSendQueue(sc, &tc.conn.handshakeSendFeedback).(*sendQueue)
			tc.conn.conn = sc
			tc.conn.emission.queue = q
			tc.remoteAddr = peerB
			require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456}))

			// Saturate the shared path-probe history so CanSendPathProbe() returns false.
			now := monotime.Now()
			for tc.conn.sentPacketHandler.CanSendPathProbe() {
				pn := tc.conn.sentPacketHandler.PopPacketNumber(protocol.Encryption1RTT)
				tc.conn.sentPacketHandler.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []ackhandler.Frame{{Frame: &wire.PathChallengeFrame{Data: [8]byte{1}}, Handler: emptyHandler{}}}, protocol.Encryption1RTT, protocol.ECNNon, protocol.MinInitialPacketSize, false, true)
			}
			require.False(t, tc.conn.sentPacketHandler.CanSendPathProbe())

			// Queue an old-tuple response (peerA, localA) followed by an active-tuple
			// response (peerB, localB) while active tuple is (peerB, localB).
			oldChallenge := [8]byte{0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10}
			activeChallenge := [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
			tc.conn.emission.queuePathResponse(oldChallenge, peerA, localA)
			tc.conn.emission.queuePathResponse(activeChallenge, peerB, localB)

			// Forward mixed-queue order: the blocked old-tuple head must stay pending
			// without hiding the eligible active-tuple response behind it.
			res := tc.conn.emission.send(now, true)
			require.NoError(t, res.err)
			require.True(t, res.progress)
			require.Len(t, tc.conn.emission.pendingPathResponses, 1, "old-tuple response must stay pending while active-tuple response emits")
			require.Equal(t, oldChallenge, tc.conn.emission.pendingPathResponses[0].data)
			require.Equal(t, 1, len(q.queue))
			entry := <-q.queue
			require.NotNil(t, entry.metadata.target)
			require.Equal(t, peerB, entry.metadata.target.addr)
			require.Equal(t, localB.OOB(), entry.metadata.target.oob)
			entry.release()

			// With only the blocked old-tuple response remaining, a second send must not
			// consume a packet number or enter active-path congestion emission.
			beforePN, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
			res = tc.conn.emission.send(now, true)
			require.NoError(t, res.err)
			require.Len(t, tc.conn.emission.pendingPathResponses, 1, "old-tuple response must stay pending and never enter active-path congestion emission")
			afterPN, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
			require.Equal(t, beforePN, afterPN)
			require.Empty(t, q.queue)
		})
	}
}

func TestServerPathResponseMixedQueueReverseOrderEmitsOldBehindCongestionLimitedActive(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
			localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			conf := &Config{DisablePathMTUDiscovery: true}
			require.NoError(t, conf.SetCongestionControlV1(controller))

			unpacker := NewMockUnpacker(ctrl)
			tc := newServerTestConnection(
				t,
				ctrl,
				conf,
				false,
				connectionOptUnpacker(unpacker),
				connectionOptHandshakeConfirmed(),
				connectionOptRTT(100*time.Millisecond),
			)
			useSchedulingPacketPacker(t, ctrl, tc, nil)
			raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
			sc := newSendConn(raw, peerB, localB, utils.DefaultLogger)
			q := newSendQueue(sc, &tc.conn.handshakeSendFeedback).(*sendQueue)
			tc.conn.conn = sc
			tc.conn.emission.queue = q
			tc.remoteAddr = peerB
			require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456}))

			// Exhaust the active path's congestion window while keeping path-probe history open.
			now := monotime.Now()
			for range 64 {
				if tc.conn.sentPacketHandler.SendMode(now) != ackhandler.SendAny {
					break
				}
				if bbr, ok := tc.conn.sentPacketHandler.(boundedRecovery); ok {
					bbr.PrepareBBRSend(now)
					if _, allowance := bbr.SendAllowance(now); allowance < protocol.MinInitialPacketSize {
						break
					}
				}
				pn := tc.conn.sentPacketHandler.PopPacketNumber(protocol.Encryption1RTT)
				tc.conn.sentPacketHandler.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []ackhandler.Frame{{Frame: &wire.PingFrame{}, Handler: emptyHandler{}}}, protocol.Encryption1RTT, protocol.ECNNon, protocol.MinInitialPacketSize, false, false)
			}
			require.True(t, tc.conn.sentPacketHandler.CanSendPathProbe())

			// Queue a congestion-limited active-tuple response at index 0 ahead of an
			// eligible old-tuple response at index 1.
			activeChallenge := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
			oldChallenge := [8]byte{0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00}
			tc.conn.emission.queuePathResponse(activeChallenge, peerB, localB)
			tc.conn.emission.queuePathResponse(oldChallenge, peerA, localA)

			res := tc.conn.emission.send(now, true)
			require.NoError(t, res.err)
			require.True(t, res.progress)
			require.Len(t, tc.conn.emission.pendingPathResponses, 1, "active-tuple response must stay pending while old-tuple response behind it emits")
			require.Equal(t, activeChallenge, tc.conn.emission.pendingPathResponses[0].data)
			require.Equal(t, 1, len(q.queue))
			entry := <-q.queue
			require.NotNil(t, entry.metadata.target)
			require.Equal(t, peerA, entry.metadata.target.addr)
			require.Equal(t, localA.OOB(), entry.metadata.target.oob)
			entry.release()
		})
	}
}
