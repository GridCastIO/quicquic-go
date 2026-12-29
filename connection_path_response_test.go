package quic

import (
	"bytes"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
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

type serverShortPacketSpec struct {
	remote net.Addr
	info   packetInfo
	size   int
}

// enqueueServerShortPacketBatch pushes every packet under receivedPacketMx before
// notifying the connection loop so handlePackets deterministically processes
// them in one receive batch.
func enqueueServerShortPacketBatch(c *Conn, specs ...serverShortPacketSpec) {
	now := monotime.Now()
	c.receivedPacketMx.Lock()
	for _, spec := range specs {
		buf := getPacketBuffer()
		buf.Data = buf.Data[:spec.size]
		clear(buf.Data)
		// Initialize a valid 1-RTT short-header first byte (form=0, fixed=1) so
		// recycled long-header buffers from earlier tests are never misclassified.
		buf.Data[0] = 0x40
		c.receivedPackets.PushBack(receivedPacket{
			data:       buf.Data,
			buffer:     buf,
			remoteAddr: spec.remote,
			info:       spec.info,
			rcvTime:    now,
		})
	}
	c.receivedPacketMx.Unlock()
	select {
	case c.notifyReceivedPacket <- struct{}{}:
	default:
	}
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
		enqueueServerShortPacketBatch(tc.conn,
			serverShortPacketSpec{remote: peerA, info: localA, size: 100},
			serverShortPacketSpec{remote: peerB, info: localB, size: 100},
		)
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

		enqueueServerShortPacketBatch(tc.conn,
			serverShortPacketSpec{remote: peerA, info: localA, size: 100},
			serverShortPacketSpec{remote: peerB, info: localB, size: 100},
		)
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
	cid1, frames1, _ := pm.HandlePacket(peer, local1, now, 1, 1200, nil, false)
	require.Equal(t, connIDs[0], cid1)
	require.Len(t, frames1, 1)

	cid2, frames2, _ := pm.HandlePacket(peer, local2, now, 2, 1200, nil, false)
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
		enqueueServerShortPacketBatch(tc.conn,
			serverShortPacketSpec{remote: peerA, info: packetInfo{}, size: 100},
			serverShortPacketSpec{remote: peerB, info: localA, size: 100},
		)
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
			for _, pn := range slices.Backward(fillerPNs) {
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

func shortHeaderDestConnID(t *testing.T, packet []byte, connIDLen int) protocol.ConnectionID {
	t.Helper()
	require.GreaterOrEqual(t, len(packet), 1+connIDLen)
	require.Zero(t, packet[0]&0x80, "expected 1-RTT short header packet")
	return protocol.ParseConnectionID(packet[1 : 1+connIDLen])
}

func configureServerDestConnIDs(
	t *testing.T,
	tc *testConnection,
	activeCID protocol.ConnectionID,
	spares ...protocol.ConnectionID,
) {
	t.Helper()
	tc.connRunner.EXPECT().AddResetToken(gomock.Any(), tc.conn).AnyTimes()
	tc.connRunner.EXPECT().RemoveResetToken(gomock.Any()).AnyTimes()
	tc.conn.connIDManager.ChangeInitialConnID(protocol.ParseConnectionID([]byte{0x00, 0x00, 0x00, 0x00}))
	tc.conn.connIDManager.SetHandshakeComplete()
	require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		RetirePriorTo:       1,
		ConnectionID:        activeCID,
		StatelessResetToken: protocol.StatelessResetToken{0xaa, 1},
	}))
	for i, spare := range spares {
		seq := uint64(i + 2)
		require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      seq,
			ConnectionID:        spare,
			StatelessResetToken: protocol.StatelessResetToken{0xbb, byte(seq)},
		}))
	}
	require.Equal(t, activeCID, tc.conn.connIDManager.Get())
	// Drain and acknowledge the synthetic seq-0 retirement from setup so callers start
	// from a clean post-handshake state without a pending setup RETIRE_CONNECTION_ID(0).
	sendAndAckRetireFrames(tc.conn.connIDManager)
}

func TestServerPathResponseLegacyCandidateAndPromotedCID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
		cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
		const connIDLen = 4

		tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
		tc.conn.droppedInitialKeys = true
		configureServerDestConnIDs(t, tc, cidA, cidB)

		errChan := make(chan error, 1)
		defer func() {
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-errChan)
		}()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		// Step 1: probe and validate second-local-IP candidate (peerA, localB).
		beforeProbe := len(raw.snapshot())
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0}, nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localB, protocol.MinInitialPacketSize)
		synctest.Wait()

		var serverChallenge *wire.PathChallengeFrame
		for _, w := range raw.snapshot()[beforeProbe:] {
			frames, err := decodeSchedulingFrames(w.data, connIDLen)
			require.NoError(t, err)
			for _, f := range frames {
				if pc, ok := f.(*wire.PathChallengeFrame); ok {
					require.True(t, addrsEqual(peerA, w.addr))
					requireEqualOOB(t, localB.OOB(), w.oob)
					require.Equal(t, cidB, shortHeaderDestConnID(t, w.data, connIDLen), "initial candidate probe must use cidB")
					serverChallenge = pc
				}
			}
		}
		require.NotNil(t, serverChallenge)

		valPayload := makeShortHeaderPayload(t, &wire.PathResponseFrame{Data: serverChallenge.Data})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(11), protocol.PacketNumberLen2, protocol.KeyPhaseZero, valPayload, nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localB, 100)
		synctest.Wait()
		require.Equal(t, localA, tc.conn.activeLocalInfo())

		// Step 2: probing-only PATH_CHALLENGE on validated unpromoted candidate (peerA, localB).
		unpromotedChallenge := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
			makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: unpromotedChallenge}), nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localB, 100)
		synctest.Wait()
		require.Equal(t, localA, tc.conn.activeLocalInfo(), "probing-only challenge must not promote candidate")

		// Step 3: highest-numbered non-probing packet + PATH_CHALLENGE promotes (peerA, localB).
		promotedChallenge := [8]byte{0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01}
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
			makeShortHeaderPayload(t, &wire.PingFrame{}, &wire.PathChallengeFrame{Data: promotedChallenge}), nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localB, 100)
		synctest.Wait()
		require.Equal(t, localB, tc.conn.activeLocalInfo(), "candidate must promote to localB")

		// Step 4: send an ordinary packet after promotion and verify its wire CID, localB OOB, and RETIRE_CONNECTION_ID(1).
		beforeOrd := len(raw.snapshot())
		tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
		tc.conn.scheduleSending()
		synctest.Wait()

		responses := raw.findPathResponses(t, connIDLen)
		require.Len(t, responses, 2)
		require.Equal(t, unpromotedChallenge, responses[0].frame.Data)
		require.True(t, addrsEqual(peerA, responses[0].write.addr), "unpromoted candidate PATH_RESPONSE must target peerA")
		requireEqualOOB(t, localB.OOB(), responses[0].write.oob)
		require.Equal(t, cidB, shortHeaderDestConnID(t, responses[0].write.data, connIDLen), "unpromoted validated candidate PATH_RESPONSE must use cidB")

		require.Equal(t, promotedChallenge, responses[1].frame.Data)
		require.True(t, addrsEqual(peerA, responses[1].write.addr), "promoted candidate PATH_RESPONSE must target peerA")
		requireEqualOOB(t, localB.OOB(), responses[1].write.oob)
		require.Equal(t, cidB, shortHeaderDestConnID(t, responses[1].write.data, connIDLen), "promoted candidate PATH_RESPONSE must use cidB")

		writes := raw.snapshot()
		require.Greater(t, len(writes), beforeOrd, "expected ordinary packet after promotion")
		var sawOrdPingOnB, sawRetireSeq1 bool
		for _, w := range writes[beforeOrd:] {
			frames, err := decodeSchedulingFrames(w.data, connIDLen)
			require.NoError(t, err)
			for _, f := range frames {
				if _, ok := f.(*wire.PingFrame); ok {
					require.True(t, addrsEqual(peerA, w.addr), "ordinary post-promotion PING must target peerA")
					requireEqualOOB(t, localB.OOB(), w.oob, "ordinary post-promotion PING must leave from localB")
					require.Equal(t, cidB, shortHeaderDestConnID(t, w.data, connIDLen), "ordinary post-promotion PING must use cidB")
					sawOrdPingOnB = true
				}
			}
		}
		for _, w := range writes {
			frames, err := decodeSchedulingFrames(w.data, connIDLen)
			require.NoError(t, err)
			for _, f := range frames {
				if rc, ok := f.(*wire.RetireConnectionIDFrame); ok && rc.SequenceNumber == 1 {
					sawRetireSeq1 = true
				}
			}
		}
		require.True(t, sawOrdPingOnB, "expected ordinary PING packet on (peerA, localB) with cidB")
		require.True(t, sawRetireSeq1, "displaced active CID seq 1 must be retired after promotion")
	})
}

func validateLegacyCandidate(
	t *testing.T,
	tc *testConnection,
	unpacker *MockUnpacker,
	raw *recordingRawConn,
	peer *net.UDPAddr,
	info packetInfo,
	connIDLen int,
	wantProbeCID protocol.ConnectionID,
	pnProbe, pnResp protocol.PacketNumber,
) {
	t.Helper()
	before := len(raw.snapshot())
	unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
		pnProbe, protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0}, nil,
	)
	enqueueServerShortPacket(tc.conn, peer, info, protocol.MinInitialPacketSize)
	synctest.Wait()

	var serverChallenge *wire.PathChallengeFrame
	for _, w := range raw.snapshot()[before:] {
		frames, err := decodeSchedulingFrames(w.data, connIDLen)
		require.NoError(t, err)
		for _, f := range frames {
			if pc, ok := f.(*wire.PathChallengeFrame); ok {
				require.True(t, addrsEqual(w.addr, peer))
				requireEqualOOB(t, info.OOB(), w.oob)
				require.Equal(t, wantProbeCID, shortHeaderDestConnID(t, w.data, connIDLen), "candidate probe must use reserved CID")
				serverChallenge = pc
			}
		}
	}
	require.NotNil(t, serverChallenge, "expected candidate PATH_CHALLENGE")

	unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
		pnResp, protocol.PacketNumberLen2, protocol.KeyPhaseZero,
		makeShortHeaderPayload(t, &wire.PathResponseFrame{Data: serverChallenge.Data}), nil,
	)
	enqueueServerShortPacket(tc.conn, peer, info, 100)
	synctest.Wait()
}

func TestServerPathResponseLegacySameBatchPromotionPreservesPriorTupleCID(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller+"/retains displaced CID then retires after emit", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
				peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
				localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
				localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
				cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
				cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
				const connIDLen = 4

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
					connectionOptRTT(time.Second),
				)
				useSchedulingPacketPacker(t, ctrl, tc, nil)
				raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
				sc := newSendConn(raw, peerA, localA, utils.DefaultLogger)
				tc.conn.conn = sc
				tc.conn.emission.queue = newSendQueue(sc, &tc.conn.handshakeSendFeedback)
				tc.remoteAddr = peerA
				require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456}))
				configureServerDestConnIDs(t, tc, cidA, cidB)

				errChan := make(chan error, 1)
				defer func() {
					tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
					tc.conn.destroy(nil)
					synctest.Wait()
					require.NoError(t, <-errChan)
				}()
				go func() { errChan <- tc.conn.run() }()
				synctest.Wait()

				validateLegacyCandidate(t, tc, unpacker, raw, peerB, localB, connIDLen, cidB, 10, 11)
				require.Equal(t, peerA, tc.conn.RemoteAddr())

				// Same receive batch: active-path PATH_CHALLENGE on (peerA, localA) + promotion on (peerB, localB).
				oldChallenge := [8]byte{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44}
				gomock.InOrder(
					unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
						protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
						makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: oldChallenge}), nil,
					),
					unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
						protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
						makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
					),
				)
				beforeBatch := len(raw.snapshot())
				enqueueServerShortPacketBatch(tc.conn,
					serverShortPacketSpec{remote: peerA, info: localA, size: 100},
					serverShortPacketSpec{remote: peerB, info: localB, size: 100},
				)
				synctest.Wait()

				require.Equal(t, peerB, tc.conn.RemoteAddr())
				require.Equal(t, localB, tc.conn.activeLocalInfo())

				// Ensure an ordinary packet carries RETIRE_CONNECTION_ID(1) if not already emitted.
				tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
				tc.conn.scheduleSending()
				synctest.Wait()

				writes := raw.snapshot()[beforeBatch:]
				respIdx, retireIdx := -1, -1
				for i, w := range writes {
					dcid := shortHeaderDestConnID(t, w.data, connIDLen)
					frames, err := decodeSchedulingFrames(w.data, connIDLen)
					require.NoError(t, err)
					if addrsEqual(w.addr, peerA) && bytes.Equal(w.oob, localA.OOB()) {
						require.Equal(t, cidA, dcid, "prior tuple must never use promoted cidB")
					}
					if addrsEqual(w.addr, peerB) && bytes.Equal(w.oob, localB.OOB()) {
						require.Equal(t, cidB, dcid, "promoted tuple must use cidB")
					}
					for _, f := range frames {
						if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == oldChallenge {
							require.Equal(t, peerA, w.addr)
							requireEqualOOB(t, localA.OOB(), w.oob)
							require.Equal(t, cidA, dcid)
							respIdx = i
						}
						if rc, ok := f.(*wire.RetireConnectionIDFrame); ok && rc.SequenceNumber == 1 {
							require.Equal(t, peerB, w.addr)
							requireEqualOOB(t, localB.OOB(), w.oob)
							require.Equal(t, cidB, dcid)
							retireIdx = i
						}
					}
				}
				require.NotEqual(t, -1, respIdx, "expected prior-tuple PATH_RESPONSE")
				require.NotEqual(t, -1, retireIdx, "expected RETIRE_CONNECTION_ID(1) after prior-tuple response")
				require.Less(t, respIdx, retireIdx, "prior-tuple response must precede RETIRE_CONNECTION_ID(1)")
			})
		})
	}

	t.Run("omits prior-tuple response when displaced CID retired with no spares", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
			localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
			cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
			cidC := protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4})
			const connIDLen = 4

			tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
			configureServerDestConnIDs(t, tc, cidA, cidB)

			errChan := make(chan error, 1)
			defer func() {
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				tc.conn.destroy(nil)
				synctest.Wait()
				require.NoError(t, <-errChan)
			}()
			go func() { errChan <- tc.conn.run() }()
			synctest.Wait()

			validateLegacyCandidate(t, tc, unpacker, raw, peerB, localB, connIDLen, cidB, 10, 11)

			// Same batch:
			// 1. Active-path PATH_CHALLENGE on (peerA, localA)
			// 2. Promotion on (peerB, localB) -> cidB active, cidA moved to displaced lease
			// 3. NEW_CONNECTION_ID(seq=3, RetirePriorTo=3, cidC) -> retires cidA and cidB,
			//    rotates active on B to cidC, leaving queue empty (no eligible CID for A).
			oldChallenge := [8]byte{0xde, 0xad, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05}
			gomock.InOrder(
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: oldChallenge}), nil,
				),
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
				),
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(14), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.NewConnectionIDFrame{
						SequenceNumber:      3,
						RetirePriorTo:       3,
						ConnectionID:        cidC,
						StatelessResetToken: protocol.StatelessResetToken{0xcc, 3},
					}), nil,
				),
			)
			beforeBatch := len(raw.snapshot())
			enqueueServerShortPacketBatch(tc.conn,
				serverShortPacketSpec{remote: peerA, info: localA, size: 100},
				serverShortPacketSpec{remote: peerB, info: localB, size: 100},
				serverShortPacketSpec{remote: peerB, info: localB, size: 100},
			)
			synctest.Wait()

			require.Empty(t, tc.conn.emission.pendingPathResponses, "exhausted displaced response must be omitted")
			for _, w := range raw.snapshot()[beforeBatch:] {
				require.False(t, addrsEqual(w.addr, peerA) && bytes.Equal(w.oob, localA.OOB()),
					"must not send retired or cross-tuple CID on displaced tuple A")
				require.Equal(t, cidC, shortHeaderDestConnID(t, w.data, connIDLen),
					"active tuple B must emit with replacement cidC")
			}
		})
	})
}

func TestServerPathResponseLegacyCandidateRetirePriorTo(t *testing.T) {
	t.Run("replacement before candidate response packing and promotion", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
			cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
			cidC := protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4})
			cidD := protocol.ParseConnectionID([]byte{0xd1, 0xd2, 0xd3, 0xd4})
			const connIDLen = 4

			tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
			configureServerDestConnIDs(t, tc, cidA, cidB)

			errChan := make(chan error, 1)
			defer func() {
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				tc.conn.destroy(nil)
				synctest.Wait()
				require.NoError(t, <-errChan)
			}()
			go func() { errChan <- tc.conn.run() }()
			synctest.Wait()

			validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, connIDLen, cidB, 10, 11)

			// Retire cidA (seq 1) and cidB (seq 2); cidC (seq 3) becomes active on localA, cidD (seq 4) is spare.
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t,
					&wire.NewConnectionIDFrame{SequenceNumber: 3, RetirePriorTo: 3, ConnectionID: cidC, StatelessResetToken: protocol.StatelessResetToken{0xcc, 3}},
					&wire.NewConnectionIDFrame{SequenceNumber: 4, RetirePriorTo: 3, ConnectionID: cidD, StatelessResetToken: protocol.StatelessResetToken{0xdd, 4}},
				), nil,
			)
			enqueueServerShortPacket(tc.conn, peerA, localA, 100)
			synctest.Wait()
			require.Equal(t, cidC, tc.conn.connIDManager.Get())

			// Unpromoted candidate PATH_CHALLENGE on localB must use replacement cidD.
			ch1 := [8]byte{0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28}
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: ch1}), nil,
			)
			beforeResp := len(raw.snapshot())
			enqueueServerShortPacket(tc.conn, peerA, localB, 100)
			synctest.Wait()

			var sawCh1 bool
			for _, w := range raw.snapshot()[beforeResp:] {
				if bytes.Equal(w.oob, localB.OOB()) {
					require.Equal(t, cidD, shortHeaderDestConnID(t, w.data, connIDLen), "candidate response must use replacement cidD")
					frames, err := decodeSchedulingFrames(w.data, connIDLen)
					require.NoError(t, err)
					for _, f := range frames {
						if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == ch1 {
							sawCh1 = true
						}
					}
				}
			}
			require.True(t, sawCh1)

			// Promote localB: promotion response and subsequent ordinary packet must use cidD.
			ch2 := [8]byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38}
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(14), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PingFrame{}, &wire.PathChallengeFrame{Data: ch2}), nil,
			)
			beforePromo := len(raw.snapshot())
			enqueueServerShortPacket(tc.conn, peerA, localB, 100)
			synctest.Wait()
			require.Equal(t, localB, tc.conn.activeLocalInfo())
			require.Equal(t, cidD, tc.conn.connIDManager.Get())

			var sawCh2 bool
			for _, w := range raw.snapshot()[beforePromo:] {
				if bytes.Equal(w.oob, localB.OOB()) {
					require.Equal(t, cidD, shortHeaderDestConnID(t, w.data, connIDLen))
					frames, err := decodeSchedulingFrames(w.data, connIDLen)
					require.NoError(t, err)
					for _, f := range frames {
						if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == ch2 {
							sawCh2 = true
						}
					}
				}
			}
			require.True(t, sawCh2)
		})
	})

	t.Run("replacement directly on promotion", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
			cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
			cidC := protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4})
			cidD := protocol.ParseConnectionID([]byte{0xd1, 0xd2, 0xd3, 0xd4})
			const connIDLen = 4

			tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
			configureServerDestConnIDs(t, tc, cidA, cidB)

			errChan := make(chan error, 1)
			defer func() {
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				tc.conn.destroy(nil)
				synctest.Wait()
				require.NoError(t, <-errChan)
			}()
			go func() { errChan <- tc.conn.run() }()
			synctest.Wait()

			validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, connIDLen, cidB, 10, 11)

			// Retire cidA and cidB; cidC becomes active on localA and cidD sits unused in queue.
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t,
					&wire.NewConnectionIDFrame{SequenceNumber: 3, RetirePriorTo: 3, ConnectionID: cidC, StatelessResetToken: protocol.StatelessResetToken{0xcc, 3}},
					&wire.NewConnectionIDFrame{SequenceNumber: 4, RetirePriorTo: 3, ConnectionID: cidD, StatelessResetToken: protocol.StatelessResetToken{0xdd, 4}},
				), nil,
			)
			enqueueServerShortPacket(tc.conn, peerA, localA, 100)
			synctest.Wait()

			// Immediate promotion on localB with no prior unpromoted challenge: must pop cidD directly on promotion.
			ch := [8]byte{0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78}
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PingFrame{}, &wire.PathChallengeFrame{Data: ch}), nil,
			)
			beforePromo := len(raw.snapshot())
			enqueueServerShortPacket(tc.conn, peerA, localB, 100)
			synctest.Wait()
			require.Equal(t, localB, tc.conn.activeLocalInfo())
			require.Equal(t, cidD, tc.conn.connIDManager.Get())

			var sawCh bool
			for _, w := range raw.snapshot()[beforePromo:] {
				if bytes.Equal(w.oob, localB.OOB()) {
					require.Equal(t, cidD, shortHeaderDestConnID(t, w.data, connIDLen))
					frames, err := decodeSchedulingFrames(w.data, connIDLen)
					require.NoError(t, err)
					for _, f := range frames {
						if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == ch {
							sawCh = true
						}
					}
				}
			}
			require.True(t, sawCh)
		})
	})

	t.Run("exhaustion withholds candidate response, defers promotion, preserves active route, and resumes on replenish", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
			cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
			cidC := protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4})
			cidD := protocol.ParseConnectionID([]byte{0xd1, 0xd2, 0xd3, 0xd4})
			const connIDLen = 4

			tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
			configureServerDestConnIDs(t, tc, cidA, cidB)

			errChan := make(chan error, 1)
			defer func() {
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				tc.conn.destroy(nil)
				synctest.Wait()
				require.NoError(t, <-errChan)
			}()
			go func() { errChan <- tc.conn.run() }()
			synctest.Wait()

			validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, connIDLen, cidB, 10, 11)

			// Retire seq 1 and seq 2 with only seq 3 arriving -> active rotates to cidC, queue is empty!
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.NewConnectionIDFrame{
					SequenceNumber:      3,
					RetirePriorTo:       3,
					ConnectionID:        cidC,
					StatelessResetToken: protocol.StatelessResetToken{0xcc, 3},
				}), nil,
			)
			enqueueServerShortPacket(tc.conn, peerA, localA, 100)
			synctest.Wait()
			require.Equal(t, cidC, tc.conn.connIDManager.Get())

			// 1. Probing PATH_CHALLENGE on localB must be withheld (no write on localB, no reuse of cidC or retired cidB).
			withheldCh := [8]byte{0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48}
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: withheldCh}), nil,
			)
			beforeExhausted := len(raw.snapshot())
			enqueueServerShortPacket(tc.conn, peerA, localB, 100)
			synctest.Wait()

			// 2. Highest-numbered non-probing packet on localB must defer promotion and preserve active localA + cidC.
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(14), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
			)
			enqueueServerShortPacket(tc.conn, peerA, localB, 100)
			synctest.Wait()

			require.Equal(t, localA, tc.conn.activeLocalInfo(), "exhausted candidate must not promote")
			require.Equal(t, cidC, tc.conn.connIDManager.Get(), "active CID must stay cidC")
			require.NotNil(t, tc.conn.pathManager.getPath(peerA, localB), "candidate must stay tracked for later promotion")

			// 3. Active route localA must remain usable while localB response is withheld.
			tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
			tc.conn.scheduleSending()
			synctest.Wait()

			var sawActiveOnA bool
			distinguishOOB := oobDistinguishesSources(localA, localB)
			for _, w := range raw.snapshot()[beforeExhausted:] {
				require.True(t, addrsEqual(peerA, w.addr))
				dcid := shortHeaderDestConnID(t, w.data, connIDLen)
				frames, err := decodeSchedulingFrames(w.data, connIDLen)
				require.NoError(t, err)
				for _, f := range frames {
					if pr, ok := f.(*wire.PathResponseFrame); ok {
						require.NotEqual(t, withheldCh, pr.Data, "withheld candidate response must not emit while exhausted")
					}
				}
				if distinguishOOB {
					require.False(t, bytes.Equal(w.oob, localB.OOB()), "no packet may leave on exhausted localB")
					if bytes.Equal(w.oob, localA.OOB()) {
						require.Equal(t, cidC, dcid)
						sawActiveOnA = true
					}
				} else {
					require.Equal(t, cidC, dcid, "only active cidC packets may emit while localB is exhausted")
					sawActiveOnA = true
				}
			}
			require.True(t, sawActiveOnA, "active route on localA must stay usable while localB is withheld")

			// 4. Newer non-probing traffic arrives on active tuple localA while localB is deferred,
			// followed by CID replenishment (seq 4, cidD) and a probing-only challenge on localB.
			// localB must NOT promote on the probing-only packet (RFC 9000 §9.3); its candidate
			// responses must emit with cidD on localB while ordinary traffic stays on localA with cidC.
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(15), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t,
					&wire.PingFrame{},
					&wire.NewConnectionIDFrame{
						SequenceNumber:      4,
						RetirePriorTo:       3,
						ConnectionID:        cidD,
						StatelessResetToken: protocol.StatelessResetToken{0xdd, 4},
					},
				), nil,
			)
			beforeReplenish := len(raw.snapshot())
			enqueueServerShortPacket(tc.conn, peerA, localA, 100)
			synctest.Wait()

			probeOnlyCh := [8]byte{0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50}
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(16), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: probeOnlyCh}), nil,
			)
			enqueueServerShortPacket(tc.conn, peerA, localB, 100)
			synctest.Wait()

			require.Equal(t, localA, tc.conn.activeLocalInfo(), "probing-only packet after superseding active non-probing packet must not promote localB")
			require.Equal(t, cidC, tc.conn.connIDManager.Get())

			// Ordinary traffic still leaves on active tuple localA with cidC.
			tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
			tc.conn.scheduleSending()
			synctest.Wait()

			var sawResumed, sawProbeOnly, sawOrdOnA bool
			for _, w := range raw.snapshot()[beforeReplenish:] {
				require.True(t, addrsEqual(peerA, w.addr))
				dcid := shortHeaderDestConnID(t, w.data, connIDLen)
				frames, err := decodeSchedulingFrames(w.data, connIDLen)
				require.NoError(t, err)
				isLocalB := (distinguishOOB && bytes.Equal(w.oob, localB.OOB())) || (!distinguishOOB && dcid == cidD)
				isLocalA := (distinguishOOB && bytes.Equal(w.oob, localA.OOB())) || (!distinguishOOB && dcid == cidC)
				if isLocalB {
					require.Equal(t, peerA, w.addr)
					require.Equal(t, cidD, dcid, "candidate responses on localB must use replacement cidD")
					for _, f := range frames {
						if pr, ok := f.(*wire.PathResponseFrame); ok {
							if pr.Data == withheldCh {
								sawResumed = true
							}
							if pr.Data == probeOnlyCh {
								sawProbeOnly = true
							}
						}
					}
				} else if isLocalA {
					require.Equal(t, cidC, dcid, "ordinary traffic must remain on localA with cidC")
					sawOrdOnA = true
				}
			}
			require.True(t, sawResumed, "withheld candidate response must emit after NEW_CONNECTION_ID replenishment")
			require.True(t, sawProbeOnly, "candidate probing challenge after replenish must emit on localB with cidD")
			require.True(t, sawOrdOnA, "ordinary traffic must stay on active localA")

			// 5. Next highest-numbered non-probing packet on localB now promotes cleanly with cidD!
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(17), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
			)
			enqueueServerShortPacket(tc.conn, peerA, localB, 100)
			synctest.Wait()
			require.Equal(t, localB, tc.conn.activeLocalInfo())
			require.Equal(t, cidD, tc.conn.connIDManager.Get())
		})
	})

	t.Run("omits discarded candidate response when another candidate promotes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			localC := packetInfo{addr: netip.MustParseAddr("127.0.0.3")}
			cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
			cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
			cidC := protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4})
			cidD := protocol.ParseConnectionID([]byte{0xd1, 0xd2, 0xd3, 0xd4})
			const connIDLen = 4

			tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
			configureServerDestConnIDs(t, tc, cidA, cidB, cidC, cidD)

			errChan := make(chan error, 1)
			defer func() {
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				tc.conn.destroy(nil)
				synctest.Wait()
				require.NoError(t, <-errChan)
			}()
			go func() { errChan <- tc.conn.run() }()
			synctest.Wait()

			validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, connIDLen, cidB, 10, 11)
			validateLegacyCandidate(t, tc, unpacker, raw, peerA, localC, connIDLen, cidC, 12, 13)

			// Same batch: challenge on candidate B, then promotion of candidate C (retires B).
			deadCh := [8]byte{0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58}
			gomock.InOrder(
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(14), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: deadCh}), nil,
				),
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(15), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
				),
			)
			beforeBatch := len(raw.snapshot())
			enqueueServerShortPacketBatch(
				tc.conn,
				serverShortPacketSpec{remote: peerA, info: localB, size: 100},
				serverShortPacketSpec{remote: peerA, info: localC, size: 100},
			)
			synctest.Wait()

			require.Equal(t, localC, tc.conn.activeLocalInfo())
			require.Equal(t, cidC, tc.conn.connIDManager.Get())
			require.Empty(t, tc.conn.emission.pendingPathResponses, "discarded candidate B response must be omitted")
			// Spare cidD must not have been consumed by discarded candidate B.
			require.True(t, tc.conn.connIDManager.HasConnIDForPath(99), "spare cidD must remain unconsumed")
			for _, w := range raw.snapshot()[beforeBatch:] {
				if oobDistinguishesSources(localB, localC) {
					require.False(t, bytes.Equal(w.oob, localB.OOB()), "no packet may leave on discarded candidate B")
				}
				frames, err := decodeSchedulingFrames(w.data, connIDLen)
				require.NoError(t, err)
				for _, f := range frames {
					if pr, ok := f.(*wire.PathResponseFrame); ok {
						require.NotEqual(t, deadCh, pr.Data, "discarded candidate B response must not emit")
					}
				}
			}
		})
	})
}

func TestServerPathResponseZeroLengthSuccessivePromotionsPreservesResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
		peerC := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 30), Port: 6000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		localC := packetInfo{addr: netip.MustParseAddr("127.0.0.3")}

		tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
		require.Zero(t, tc.conn.connIDManager.Get().Len(), "fixture must use zero-length CID")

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

		// Validate candidate B.
		validateLegacyCandidate(t, tc, unpacker, raw, peerB, localB, 0, protocol.ConnectionID{}, 10, 11)

		// Exhaust active cwnd so B's queued response stays in pendingPathResponses across A->B and B->C promotions.
		now := monotime.Now()
		for range 64 {
			if tc.conn.sentPacketHandler.SendMode(now) != ackhandler.SendAny {
				break
			}
			pn := tc.conn.sentPacketHandler.PopPacketNumber(protocol.Encryption1RTT)
			tc.conn.sentPacketHandler.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []ackhandler.Frame{{Frame: &wire.PingFrame{}, Handler: emptyHandler{}}}, protocol.Encryption1RTT, protocol.ECNNon, protocol.MinInitialPacketSize, false, false)
		}

		// Hold the send worker on one write, then fill sendQueue to capacity so B's
		// response stays in pendingPathResponses across both A->B and B->C promotions.
		q := tc.conn.emission.queue.(*sendQueue)
		raw.hold = func(w recordedPacketWrite) bool { return bytes.HasPrefix(w.data, []byte("hold-")) }
		q.Send(getPacketWithContents([]byte("hold-worker")), 0, protocol.ECNUnsupported, sendMetadata{})
		synctest.Wait()
		for !q.WouldBlock() {
			q.Send(getPacketWithContents([]byte("hold-fill")), 0, protocol.ECNUnsupported, sendMetadata{})
		}
		require.True(t, q.WouldBlock())

		bChallenge := [8]byte{0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7}
		gomock.InOrder(
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: bChallenge}), nil,
			),
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
			),
		)
		enqueueServerShortPacketBatch(tc.conn,
			serverShortPacketSpec{remote: peerB, info: localB, size: 100},
			serverShortPacketSpec{remote: peerB, info: localB, size: 100},
		)
		synctest.Wait()
		require.Equal(t, peerB, tc.conn.RemoteAddr())
		require.Equal(t, localB, tc.conn.activeLocalInfo())
		require.Len(t, tc.conn.emission.pendingPathResponses, 1, "B's response must stay pending while sendQueue is full")

		// Validate candidate C (direct probe uses WriteTo, bypassing sendQueue) and promote B -> C.
		beforeC := len(raw.snapshot())
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(14), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0}, nil,
		)
		enqueueServerShortPacket(tc.conn, peerC, localC, protocol.MinInitialPacketSize)
		synctest.Wait()

		var cChallenge *wire.PathChallengeFrame
		for _, w := range raw.snapshot()[beforeC:] {
			if addrsEqual(w.addr, peerC) && bytes.Equal(w.oob, localC.OOB()) {
				frames, err := decodeSchedulingFrames(w.data, 0)
				require.NoError(t, err)
				for _, f := range frames {
					if pc, ok := f.(*wire.PathChallengeFrame); ok {
						cChallenge = pc
					}
				}
			}
		}
		require.NotNil(t, cChallenge)

		gomock.InOrder(
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(15), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PathResponseFrame{Data: cChallenge.Data}), nil,
			),
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(16), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
			),
		)
		enqueueServerShortPacketBatch(tc.conn,
			serverShortPacketSpec{remote: peerC, info: localC, size: 100},
			serverShortPacketSpec{remote: peerC, info: localC, size: 100},
		)
		synctest.Wait()
		require.Equal(t, peerC, tc.conn.RemoteAddr())
		require.Equal(t, localC, tc.conn.activeLocalInfo())

		// Release writer: B's normalized response must emit to (peerB, localB) with empty short-header CID.
		raw.release()
		synctest.Wait()

		var found bool
		for _, w := range raw.snapshot() {
			if bytes.HasPrefix(w.data, []byte("hold-")) {
				continue
			}
			frames, err := decodeSchedulingFrames(w.data, 0)
			require.NoError(t, err)
			for _, f := range frames {
				if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == bChallenge {
					require.Equal(t, peerB, w.addr)
					requireEqualOOB(t, localB.OOB(), w.oob)
					require.Equal(t, protocol.ConnectionID{}, shortHeaderDestConnID(t, w.data, 0))
					found = true
				}
			}
		}
		require.True(t, found, "zero-length CID response queued on candidate B must survive A->B and B->C promotions")
	})
}

func TestServerPathResponseActiveAdmissionUnderWithheldCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
		cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
		cidC := protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4})
		const connIDLen = 4

		tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
		tc.conn.droppedInitialKeys = true
		configureServerDestConnIDs(t, tc, cidA, cidB)

		errChan := make(chan error, 1)
		defer func() {
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-errChan)
		}()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, connIDLen, cidB, 10, 11)
		candB := tc.conn.pathManager.getPath(peerA, localB)
		require.NotNil(t, candB)

		// Exhaust candidate CID via RetirePriorTo=3 (active becomes cidC, queue empty).
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
			makeShortHeaderPayload(t, &wire.NewConnectionIDFrame{
				SequenceNumber:      3,
				RetirePriorTo:       3,
				ConnectionID:        cidC,
				StatelessResetToken: protocol.StatelessResetToken{0xcc, 3},
			}), nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		synctest.Wait()

		// Fill pendingPathResponses to the global 256-entry cap with withheld candidate responses.
		for i := range maxPathResponses {
			tc.conn.emission.queueCandidatePathResponse([8]byte{0xee, byte(i)}, peerA, localB, candB.id)
		}
		require.Len(t, tc.conn.emission.pendingPathResponses, maxPathResponses)

		// Deliver an active-tuple PATH_CHALLENGE: must evict a withheld candidate entry (keeping cap <= 256)
		// and emit the active response on (peerA, localA) with cidC.
		activeCh := [8]byte{0xaa, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
			makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: activeCh}), nil,
		)
		beforeActive := len(raw.snapshot())
		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		synctest.Wait()

		require.LessOrEqual(t, len(tc.conn.emission.pendingPathResponses), maxPathResponses)
		var sawActive bool
		distinguishOOB := oobDistinguishesSources(localA, localB)
		for _, w := range raw.snapshot()[beforeActive:] {
			if distinguishOOB {
				require.False(t, bytes.Equal(w.oob, localB.OOB()), "withheld candidate must not emit")
			}
			frames, err := decodeSchedulingFrames(w.data, connIDLen)
			require.NoError(t, err)
			for _, f := range frames {
				if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == activeCh {
					require.Equal(t, peerA, w.addr)
					requireEqualOOB(t, localA.OOB(), w.oob)
					require.Equal(t, cidC, shortHeaderDestConnID(t, w.data, connIDLen))
					sawActive = true
				}
			}
		}
		require.True(t, sawActive, "active-tuple response must be admitted and delivered even when withheld entries fill the cap")
	})
}

func assertNoSelfRetiringPacket(t *testing.T, writes []recordedPacketWrite, connIDLen int, cidBySeq map[uint64]protocol.ConnectionID) {
	t.Helper()
	for i, w := range writes {
		dcid := shortHeaderDestConnID(t, w.data, connIDLen)
		frames, err := decodeSchedulingFrames(w.data, connIDLen)
		require.NoError(t, err, "write %d", i)
		for _, f := range frames {
			if rc, ok := f.(*wire.RetireConnectionIDFrame); ok {
				if retiredCID, known := cidBySeq[rc.SequenceNumber]; known {
					require.NotEqual(t, retiredCID, dcid, "write %d: RFC 9000 §19.16 forbids carrying RETIRE_CONNECTION_ID(%d) with that CID as DCID", i, rc.SequenceNumber)
				}
			}
		}
	}
}

func TestServerActiveCIDWithdrawalSuppressesActiveSendsAndRecovers(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		for _, recovery := range []string{"spare-arrival", "candidate-promotion", "close-without-cid"} {
			t.Run(controller+"/"+recovery, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctrl := gomock.NewController(t)
					peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
					localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
					localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
					cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
					cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
					cidC := protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4})
					cidBySeq := map[uint64]protocol.ConnectionID{1: cidA, 2: cidB, 3: cidC}
					const connIDLen = 4

					conf := &Config{DisablePathMTUDiscovery: false}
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
					tc.conn.conn = sc
					tc.conn.emission.queue = newSendQueue(sc, &tc.conn.handshakeSendFeedback)
					tc.remoteAddr = peerA
					require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456}))
					configureServerDestConnIDs(t, tc, cidA, cidB)

					errChan := make(chan error, 1)
					closedByTest := false
					defer func() {
						tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
						if !closedByTest {
							tc.conn.destroy(nil)
						}
						synctest.Wait()
						<-errChan
					}()
					go func() { errChan <- tc.conn.run() }()
					synctest.Wait()

					validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, connIDLen, cidB, 10, 11)

					// Withdraw active cidA (seq 1) by re-advertising owned candidate cidB (seq 2) with RetirePriorTo=2 while queue is empty.
					unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
						protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
						makeShortHeaderPayload(t, &wire.NewConnectionIDFrame{
							SequenceNumber:      2,
							RetirePriorTo:       2,
							ConnectionID:        cidB,
							StatelessResetToken: protocol.StatelessResetToken{0xbb, 2},
						}), nil,
					)
					beforeWithdraw := len(raw.snapshot())
					enqueueServerShortPacket(tc.conn, peerA, localA, 100)
					synctest.Wait()
					require.False(t, tc.conn.hasActiveDestConnID(), "active CID must be ineligible immediately after peer withdrawal")

					// Exercise all active-route send triggers while withdrawn:
					// 1. Ordinary data (PING + pending RETIRE_CONNECTION_ID(1))
					// 2. Active PATH_RESPONSE
					// 3. ACK-only / PTO / MTU probe / packet-size recovery direct entry points
					activeCh := [8]byte{0xa1, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
					unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
						protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
						makeShortHeaderPayload(t, &wire.PingFrame{}, &wire.PathChallengeFrame{Data: activeCh}), nil,
					)
					enqueueServerShortPacket(tc.conn, peerA, localA, 100)
					synctest.Wait()

					// Advance virtual time past ACK delay + PTO + MTU probe interval: none may emit on active tuple with cidA.
					time.Sleep(2 * time.Second)
					synctest.Wait()

					// Direct checks of packetSizeRecovery, mtuProbe, maybeSendAckOnlyPacket, and close while withdrawn.
					now := monotime.Now()
					ackSent, ackErr := tc.conn.emission.maybeSendAckOnlyPacket(now, true)
					require.NoError(t, ackErr)
					require.False(t, ackSent, "ACK-only packet must be suppressed while active CID is withdrawn")
					psrRes := tc.conn.emission.packetSizeRecovery(packetSizeRecoveryIntent{
						probe: &packetSizeRecoveryProbe{size: 1200, timeout: time.Second},
					}, now)
					require.NoError(t, psrRes.err)
					require.False(t, psrRes.progress, "packet-size recovery must be suppressed while active CID is withdrawn")
					mtuRes := tc.conn.emission.mtuProbe(tc.conn.mtuDiscoverer, now)
					require.NoError(t, mtuRes.err)
					require.False(t, mtuRes.progress, "MTU probe must be suppressed while active CID is withdrawn")

					// Candidate PATH_RESPONSE on localB must STILL work using candidate's reserved cidB!
					candCh := [8]byte{0xb1, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
					unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
						protocol.PacketNumber(14), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
						makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: candCh}), nil,
					)
					enqueueServerShortPacket(tc.conn, peerA, localB, 100)
					synctest.Wait()

					var sawCandResp bool
					distinguishOOB := oobDistinguishesSources(localA, localB)
					for _, w := range raw.snapshot()[beforeWithdraw:] {
						dcid := shortHeaderDestConnID(t, w.data, connIDLen)
						require.NotEqual(t, cidA, dcid, "withdrawn cidA must never be packed")
						if distinguishOOB {
							require.False(t, bytes.Equal(w.oob, localA.OOB()), "no active-tuple packet may emit while active CID is withdrawn")
						}
						if !distinguishOOB || bytes.Equal(w.oob, localB.OOB()) {
							require.Equal(t, cidB, dcid)
							frames, err := decodeSchedulingFrames(w.data, connIDLen)
							require.NoError(t, err)
							for _, f := range frames {
								if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == candCh {
									sawCandResp = true
								}
							}
						}
					}
					require.True(t, sawCandResp, "eligible candidate response must still emit during active-CID withdrawal")

					switch recovery {
					case "close-without-cid":
						// Closing without a usable active CID must emit NO CONNECTION_CLOSE carrying withdrawn cidA
						// and install a nil closed-handler packet.
						tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).Do(
							func(_ []protocol.ConnectionID, packet []byte, _ time.Duration) {
								require.Nil(t, packet, "closed handler must not retain a CONNECTION_CLOSE with a retired CID")
							},
						)
						beforeClose := len(raw.snapshot())
						closedByTest = true
						require.NoError(t, tc.conn.CloseWithError(0x42, "closing while withdrawn"))
						synctest.Wait()
						require.Empty(t, raw.snapshot()[beforeClose:], "close without usable destination CID must not emit CONNECTION_CLOSE")

					case "spare-arrival":
						// Eligible spare seq 3 arrives even with smaller RetirePriorTo=0 -> restores active sending on localA with cidC.
						unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
							protocol.PacketNumber(15), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
							makeShortHeaderPayload(t, &wire.NewConnectionIDFrame{
								SequenceNumber:      3,
								RetirePriorTo:       0,
								ConnectionID:        cidC,
								StatelessResetToken: protocol.StatelessResetToken{0xcc, 3},
							}), nil,
						)
						beforeRestore := len(raw.snapshot())
						enqueueServerShortPacket(tc.conn, peerA, localA, 100)
						synctest.Wait()

						require.True(t, tc.conn.hasActiveDestConnID())
						require.Equal(t, cidC, tc.conn.connIDManager.Get())
						var sawActiveResp, sawRetire1 bool
						for _, w := range raw.snapshot()[beforeRestore:] {
							requireEqualOOB(t, localA.OOB(), w.oob)
							require.Equal(t, cidC, shortHeaderDestConnID(t, w.data, connIDLen))
							frames, err := decodeSchedulingFrames(w.data, connIDLen)
							require.NoError(t, err)
							for _, f := range frames {
								if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == activeCh {
									sawActiveResp = true
								}
								if rc, ok := f.(*wire.RetireConnectionIDFrame); ok && rc.SequenceNumber == 1 {
									sawRetire1 = true
								}
							}
						}
						require.True(t, sawActiveResp, "queued active PATH_RESPONSE must emit after spare restores active CID")
						require.True(t, sawRetire1, "RETIRE_CONNECTION_ID(1) must emit under replacement cidC")

					case "candidate-promotion":
						// Eligible candidate localB promotes during withdrawal -> installs cidB, omits withdrawn old-tuple response,
						// and resumes active sending on localB with cidB carrying RETIRE_CONNECTION_ID(1).
						unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
							protocol.PacketNumber(15), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
							makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
						)
						beforePromo := len(raw.snapshot())
						enqueueServerShortPacket(tc.conn, peerA, localB, 100)
						synctest.Wait()

						require.True(t, tc.conn.hasActiveDestConnID())
						require.Equal(t, localB, tc.conn.activeLocalInfo())
						require.Equal(t, cidB, tc.conn.connIDManager.Get())
						require.Empty(t, tc.conn.emission.pendingPathResponses, "withdrawn old-tuple active response must be omitted on promotion")
						var sawRetire1 bool
						for _, w := range raw.snapshot()[beforePromo:] {
							requireEqualOOB(t, localB.OOB(), w.oob)
							require.Equal(t, cidB, shortHeaderDestConnID(t, w.data, connIDLen))
							frames, err := decodeSchedulingFrames(w.data, connIDLen)
							require.NoError(t, err)
							for _, f := range frames {
								if rc, ok := f.(*wire.RetireConnectionIDFrame); ok && rc.SequenceNumber == 1 {
									sawRetire1 = true
								}
							}
						}
						require.True(t, sawRetire1, "RETIRE_CONNECTION_ID(1) must emit under promoted cidB")
					}

					assertNoSelfRetiringPacket(t, raw.snapshot(), connIDLen, cidBySeq)
				})
			})
		}
	}
}

func oobDistinguishesSources(a, b packetInfo) bool {
	return !bytes.Equal(a.OOB(), b.OOB())
}

func requireEqualOOB(t *testing.T, want, got []byte, msgAndArgs ...any) {
	t.Helper()
	require.True(t, bytes.Equal(want, got), msgAndArgs...)
}

func TestServerPathResponseEmptyLocalInfoDisplacedAcrossPromotion(t *testing.T) {
	t.Run("eligible displaced nonzero CID", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			localEmpty := packetInfo{}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
			cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
			const connIDLen = 4

			tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localEmpty)
			configureServerDestConnIDs(t, tc, cidA, cidB)

			errChan := make(chan error, 1)
			defer func() {
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				tc.conn.destroy(nil)
				synctest.Wait()
				require.NoError(t, <-errChan)
			}()
			go func() { errChan <- tc.conn.run() }()
			synctest.Wait()

			validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, connIDLen, cidB, 10, 11)

			// Same batch: active-tuple challenge with empty local metadata, then promotion to explicit localB.
			priorCh := [8]byte{0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68}
			gomock.InOrder(
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: priorCh}), nil,
				),
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
				),
			)
			beforeBatch := len(raw.snapshot())
			enqueueServerShortPacketBatch(tc.conn,
				serverShortPacketSpec{remote: peerA, info: localEmpty, size: 100},
				serverShortPacketSpec{remote: peerA, info: localB, size: 100},
			)
			synctest.Wait()

			require.Equal(t, localB, tc.conn.activeLocalInfo())
			require.Equal(t, cidB, tc.conn.connIDManager.Get())
			var sawDisplaced bool
			for _, w := range raw.snapshot()[beforeBatch:] {
				frames, err := decodeSchedulingFrames(w.data, connIDLen)
				require.NoError(t, err)
				for _, f := range frames {
					if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == priorCh {
						require.True(t, addrsEqual(peerA, w.addr), "displaced response must target pinned peerA")
						requireEqualOOB(t, localEmpty.OOB(), w.oob, "displaced response must preserve empty source metadata")
						require.Equal(t, cidA, shortHeaderDestConnID(t, w.data, connIDLen), "displaced response must use displaced cidA, never promoted cidB")
						sawDisplaced = true
					}
				}
			}
			require.True(t, sawDisplaced, "displaced response with empty local metadata must emit with cidA")
		})
	})

	t.Run("withdrawn nonzero active CID yields zero lease and omits displaced response", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			localEmpty := packetInfo{}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
			cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
			const connIDLen = 4

			tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localEmpty)
			configureServerDestConnIDs(t, tc, cidA, cidB)

			errChan := make(chan error, 1)
			defer func() {
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				tc.conn.destroy(nil)
				synctest.Wait()
				require.NoError(t, <-errChan)
			}()
			go func() { errChan <- tc.conn.run() }()
			synctest.Wait()

			validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, connIDLen, cidB, 10, 11)

			// Withdraw active cidA, queue an active challenge with empty local metadata, then promote localB.
			priorCh := [8]byte{0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78}
			gomock.InOrder(
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t,
						&wire.NewConnectionIDFrame{
							SequenceNumber:      2,
							RetirePriorTo:       2,
							ConnectionID:        cidB,
							StatelessResetToken: protocol.StatelessResetToken{0xbb, 2},
						},
						&wire.PathChallengeFrame{Data: priorCh},
					), nil,
				),
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
				),
			)
			beforeBatch := len(raw.snapshot())
			enqueueServerShortPacketBatch(tc.conn,
				serverShortPacketSpec{remote: peerA, info: localEmpty, size: 100},
				serverShortPacketSpec{remote: peerA, info: localB, size: 100},
			)
			synctest.Wait()

			require.Equal(t, localB, tc.conn.activeLocalInfo())
			require.Equal(t, cidB, tc.conn.connIDManager.Get())
			require.Empty(t, tc.conn.emission.pendingPathResponses, "withdrawn displaced response must be omitted")
			for _, w := range raw.snapshot()[beforeBatch:] {
				frames, err := decodeSchedulingFrames(w.data, connIDLen)
				require.NoError(t, err)
				for _, f := range frames {
					if pr, ok := f.(*wire.PathResponseFrame); ok {
						require.NotEqual(t, priorCh, pr.Data, "withdrawn displaced response must never be emitted with promoted cidB")
					}
				}
			}
		})
	})

	t.Run("zero-length CID preserves displaced response across promotion", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			localEmpty := packetInfo{}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}

			tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localEmpty)
			tc.conn.connIDManager = newConnIDManager(
				protocol.ConnectionID{},
				func(protocol.StatelessResetToken) {},
				func(protocol.StatelessResetToken) {},
				nil,
			)
			tc.conn.framer.connIDManager = tc.conn.connIDManager
			tc.conn.connIDManager.SetHandshakeComplete()

			errChan := make(chan error, 1)
			defer func() {
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				tc.conn.destroy(nil)
				synctest.Wait()
				require.NoError(t, <-errChan)
			}()
			go func() { errChan <- tc.conn.run() }()
			synctest.Wait()

			validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, 0, protocol.ConnectionID{}, 10, 11)

			priorCh := [8]byte{0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88}
			gomock.InOrder(
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: priorCh}), nil,
				),
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
				),
			)
			beforeBatch := len(raw.snapshot())
			enqueueServerShortPacketBatch(tc.conn,
				serverShortPacketSpec{remote: peerA, info: localEmpty, size: 100},
				serverShortPacketSpec{remote: peerA, info: localB, size: 100},
			)
			synctest.Wait()

			require.Equal(t, localB, tc.conn.activeLocalInfo())
			var sawDisplaced bool
			for _, w := range raw.snapshot()[beforeBatch:] {
				frames, err := decodeSchedulingFrames(w.data, 0)
				require.NoError(t, err)
				for _, f := range frames {
					if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == priorCh {
						require.True(t, addrsEqual(peerA, w.addr))
						requireEqualOOB(t, localEmpty.OOB(), w.oob)
						require.Empty(t, shortHeaderDestConnID(t, w.data, 0).Bytes())
						sawDisplaced = true
					}
				}
			}
			require.True(t, sawDisplaced, "zero-length CID displaced response must emit on pinned prior tuple")
		})
	})
}

func TestServerActiveCIDWithdrawalProbeHistoryExpiryResumesCandidate(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
				localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
				localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
				cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
				cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
				const connIDLen = 4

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
				tc.conn.conn = sc
				tc.conn.emission.queue = newSendQueue(sc, &tc.conn.handshakeSendFeedback)
				tc.remoteAddr = peerA
				require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456}))
				configureServerDestConnIDs(t, tc, cidA, cidB)

				errChan := make(chan error, 1)
				defer func() {
					tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
					tc.conn.destroy(nil)
					synctest.Wait()
					require.NoError(t, <-errChan)
				}()
				go func() { errChan <- tc.conn.run() }()
				synctest.Wait()

				validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, connIDLen, cidB, 10, 11)

				// Withdraw active cidA while candidate localB holds cidB.
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.NewConnectionIDFrame{
						SequenceNumber:      2,
						RetirePriorTo:       2,
						ConnectionID:        cidB,
						StatelessResetToken: protocol.StatelessResetToken{0xbb, 2},
					}), nil,
				)
				enqueueServerShortPacket(tc.conn, peerA, localA, 100)
				synctest.Wait()
				require.False(t, tc.conn.hasActiveDestConnID())

				// Occupy all 32 path-probe history slots with unacked probes on localB,
				// then queue one more challenge on localB that must wait for probe expiry.
				var pn protocol.PacketNumber = 13
				for tc.conn.sentPacketHandler.CanSendPathProbe() {
					ch := [8]byte{0x90, byte(pn)}
					unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
						pn, protocol.PacketNumberLen2, protocol.KeyPhaseZero,
						makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: ch}), nil,
					)
					enqueueServerShortPacket(tc.conn, peerA, localB, 100)
					synctest.Wait()
					pn++
				}
				require.False(t, tc.conn.sentPacketHandler.CanSendPathProbe(), "path-probe history must be full")

				waitingCh := [8]byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					pn, protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: waitingCh}), nil,
				)
				beforeWaiting := len(raw.snapshot())
				enqueueServerShortPacket(tc.conn, peerA, localB, 100)
				synctest.Wait()
				require.Empty(t, raw.snapshot()[beforeWaiting:], "waiting candidate response cannot send while probe history is full")

				// Advance virtual time past pathProbePacketLossTimeout (~1s) with NO further ingress,
				// NO spare arrival, and NO promotion: candidate response must resume on cidB while active stays suppressed.
				time.Sleep(1500 * time.Millisecond)
				synctest.Wait()

				var sawWaiting bool
				distinguishOOB := oobDistinguishesSources(localA, localB)
				for _, w := range raw.snapshot()[beforeWaiting:] {
					dcid := shortHeaderDestConnID(t, w.data, connIDLen)
					require.NotEqual(t, cidA, dcid, "active route must stay suppressed during probe expiry")
					if distinguishOOB {
						require.False(t, bytes.Equal(w.oob, localA.OOB()))
					}
					frames, err := decodeSchedulingFrames(w.data, connIDLen)
					require.NoError(t, err)
					for _, f := range frames {
						if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == waitingCh {
							require.True(t, addrsEqual(peerA, w.addr))
							requireEqualOOB(t, localB.OOB(), w.oob)
							require.Equal(t, cidB, dcid)
							sawWaiting = true
						}
					}
				}
				require.True(t, sawWaiting, "candidate response must emit on reserved cidB after probe-history expiry without ingress")
				require.False(t, tc.conn.hasActiveDestConnID(), "active CID must remain withdrawn")
			})
		})
	}
}

func TestServerConnIDConflictEmitsProtocolViolationClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
		cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
		const connIDLen = 4

		tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
		tc.conn.droppedInitialKeys = true
		configureServerDestConnIDs(t, tc, cidA, cidB)

		errChan := make(chan error, 1)
		tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		// Conflicting CID for live spare sequence 2 must close with PROTOCOL_VIOLATION.
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
			makeShortHeaderPayload(t, &wire.NewConnectionIDFrame{
				SequenceNumber:      2,
				ConnectionID:        protocol.ParseConnectionID([]byte{0x99, 0x99, 0x99, 0x99}),
				StatelessResetToken: protocol.StatelessResetToken{0xbb, 2},
			}), nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		synctest.Wait()

		runErr := <-errChan
		var terr *qerr.TransportError
		require.ErrorAs(t, runErr, &terr)
		require.Equal(t, qerr.ProtocolViolation, terr.ErrorCode)

		var sawClose bool
		for _, w := range raw.snapshot() {
			frames, err := decodeSchedulingFrames(w.data, connIDLen)
			require.NoError(t, err)
			for _, f := range frames {
				if cc, ok := f.(*wire.ConnectionCloseFrame); ok {
					require.False(t, cc.IsApplicationError)
					require.Equal(t, uint64(qerr.ProtocolViolation), cc.ErrorCode)
					sawClose = true
				}
			}
		}
		require.True(t, sawClose, "expected CONNECTION_CLOSE with PROTOCOL_VIOLATION on wire")
	})
}

func TestServerClosedLocalConnReplayBoundToPromotedTupleLegacy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
		cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
		const connIDLen = 4

		tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
		tc.conn.droppedInitialKeys = true
		configureServerDestConnIDs(t, tc, cidA, cidB)

		localCID := tc.conn.connIDGenerator.activeSrcConnIDs[0]
		tr := &Transport{
			conn:       raw,
			connIDLen:  localCID.Len(),
			logger:     utils.DefaultLogger,
			listening:  make(chan struct{}),
			closeQueue: make(chan closePacket, 8),
			handlers:   make(map[protocol.ConnectionID]packetHandlerEntry),
		}
		workerDone := make(chan struct{})
		go func() {
			tr.runSendQueue()
			close(workerDone)
		}()
		defer func() {
			close(tr.listening)
			<-workerDone
		}()
		handlers := (*packetHandlerMap)(tr)
		require.NoError(t, tc.conn.connIDGenerator.AddConnRunner(handlers, connectionRunnerCallbacks(handlers, tc.conn)))

		errChan := make(chan error, 1)
		tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, connIDLen, cidB, 10, 11)
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
			makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localB, 100)
		synctest.Wait()
		require.Equal(t, localB, tc.conn.activeLocalInfo())
		require.Equal(t, cidB, tc.conn.connIDManager.Get())

		require.NoError(t, tc.conn.CloseWithError(0x42, "promoted local close"))
		synctest.Wait()
		<-errChan

		closedHandler, found := handlers.Get(localCID)
		require.True(t, found, "expected closed local handler registered on transport")

		// 1. Delayed post-close packet arriving on prior tuple (peerA, localA):
		// replay must NEVER leave on (peerA, localA) carrying promoted cidB.
		beforePriorTrigger := len(raw.snapshot())
		closedHandler.handlePacket(receivedPacket{
			remoteAddr: peerA,
			info:       localA,
			buffer:     getPacketBuffer(),
		})
		synctest.Wait()
		priorReplayWrites := raw.snapshot()[beforePriorTrigger:]
		require.Len(t, priorReplayWrites, 1)
		require.True(t, addrsEqual(peerA, priorReplayWrites[0].addr))
		if oobDistinguishesSources(localA, localB) {
			require.False(t, bytes.Equal(priorReplayWrites[0].oob, localA.OOB()), "prior tuple must never receive promoted-CID close replay")
			requireEqualOOB(t, localB.OOB(), priorReplayWrites[0].oob)
		}
		require.Equal(t, cidB, shortHeaderDestConnID(t, priorReplayWrites[0].data, connIDLen))

		// 2. Same-tuple post-close packet on promoted (peerA, localB): replay works on (peerA, localB) with cidB.
		beforeSameTrigger := len(raw.snapshot())
		closedHandler.handlePacket(receivedPacket{
			remoteAddr: peerA,
			info:       localB,
			buffer:     getPacketBuffer(),
		})
		synctest.Wait()
		sameReplayWrites := raw.snapshot()[beforeSameTrigger:]
		require.Len(t, sameReplayWrites, 1)
		require.True(t, addrsEqual(peerA, sameReplayWrites[0].addr))
		requireEqualOOB(t, localB.OOB(), sameReplayWrites[0].oob)
		require.Equal(t, cidB, shortHeaderDestConnID(t, sameReplayWrites[0].data, connIDLen))

		// 3. Nil close payload (e.g. active-CID withdrawal) installs a silent closed handler with no replay.
		withdrawnCID := protocol.ParseConnectionID([]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06})
		require.True(t, handlers.Add(withdrawnCID, newClosedRemoteConn()))
		handlers.ReplaceWithClosedTuple([]protocol.ConnectionID{withdrawnCID}, nil, peerA, localB, time.Second)
		silentHandler, found := handlers.Get(withdrawnCID)
		require.True(t, found)
		beforeSilent := len(raw.snapshot())
		silentHandler.handlePacket(receivedPacket{remoteAddr: peerA, info: localB, buffer: getPacketBuffer()})
		synctest.Wait()
		require.Empty(t, raw.snapshot()[beforeSilent:], "nil close payload must not replay any packet")
	})
}

func TestServerPathResponseReturnMigrationAppliesActiveSuppression(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
		cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
		cidC := protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4})
		cidD := protocol.ParseConnectionID([]byte{0xd1, 0xd2, 0xd3, 0xd4})
		const connIDLen = 4

		tc, unpacker, raw := newWildcardServerLegacyConnection(t, ctrl, peerA, localA)
		tc.conn.droppedInitialKeys = true
		configureServerDestConnIDs(t, tc, cidA, cidB, cidC)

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

		validateLegacyCandidate(t, tc, unpacker, raw, peerA, localB, connIDLen, cidB, 10, 11)

		// Hold the writer so the queued response on A stays pending across A -> B -> A.
		raw.hold = func(w recordedPacketWrite) bool { return bytes.Equal(w.data, []byte("hold-worker")) }
		q := tc.conn.emission.queue.(*sendQueue)
		q.Send(getPacketWithContents([]byte("hold-worker")), 0, protocol.ECNNon, sendMetadata{})
		synctest.Wait()
		for !q.WouldBlock() {
			q.Send(getPacketWithContents([]byte("fill")), 0, protocol.ECNNon, sendMetadata{})
		}

		// Queue response on active A, then promote A -> B (displacing A with lease for cidA).
		returnCh := [8]byte{0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98}
		gomock.InOrder(
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: returnCh}), nil,
			),
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
			),
		)
		enqueueServerShortPacketBatch(tc.conn,
			serverShortPacketSpec{remote: peerA, info: localA, size: 100},
			serverShortPacketSpec{remote: peerA, info: localB, size: 100},
		)
		synctest.Wait()
		require.Equal(t, localB, tc.conn.activeLocalInfo())
		require.Equal(t, cidB, tc.conn.connIDManager.Get())
		require.Len(t, tc.conn.emission.pendingPathResponses, 1)
		require.Equal(t, pathResponseDisplaced, tc.conn.emission.pendingPathResponses[0].kind)
		oldLease := tc.conn.emission.pendingPathResponses[0].displacedLease
		require.NotZero(t, oldLease)

		// Validate localA as a candidate while active is localB (reserves cidC),
		// then promote B -> A (returns to localA with cidC), and immediately withdraw active cidC
		// in the same batch (RetirePriorTo=4 via spare seq 4? No: re-advertise seq 3? Wait:
		// withdraw cidC via an owned candidate or direct peer threshold!).
		// First reserve cidC on candidate localA and mark it validated, then promote back to localA.
		candA, ok := tc.conn.pathManager.getPath(peerA, localA), false
		if candA == nil {
			// Directly trigger candidate creation on localA with a packet and validate it.
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(14), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0}, nil,
			)
			enqueueServerShortPacket(tc.conn, peerA, localA, protocol.MinInitialPacketSize)
			synctest.Wait()
			candA = tc.conn.pathManager.getPath(peerA, localA)
			require.NotNil(t, candA)
			candA.validated = true
			candA.mtuValidated = true
			ok = true
		}
		require.True(t, ok)

		// Promote B -> A: pending response on localA must reconcile back to pathResponseActive
		// and release its displaced lease immediately.
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(15), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
			makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		synctest.Wait()
		require.Equal(t, localA, tc.conn.activeLocalInfo())
		require.Equal(t, cidC, tc.conn.connIDManager.Get())
		require.False(t, tc.conn.connIDManager.HasDisplacedConnID(oldLease), "stale displaced lease must be released on return migration")
		require.Len(t, tc.conn.emission.pendingPathResponses, 1)
		require.Equal(t, pathResponseActive, tc.conn.emission.pendingPathResponses[0].kind)
		require.Zero(t, tc.conn.emission.pendingPathResponses[0].displacedLease)

		// Now add cidD for candidate localB, withdraw active cidC (RetirePriorTo=4 via owned seq 4),
		// and release the writer: the reconciled response on active localA MUST stay suppressed while cidC is withdrawn!
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(16), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
			makeShortHeaderPayload(t, &wire.NewConnectionIDFrame{
				SequenceNumber:      4,
				ConnectionID:        cidD,
				StatelessResetToken: protocol.StatelessResetToken{0xdd, 4},
			}), nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		synctest.Wait()
		_, reserved := tc.conn.connIDManager.GetConnIDForPath(99)
		require.True(t, reserved)

		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(17), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
			makeShortHeaderPayload(t, &wire.NewConnectionIDFrame{
				SequenceNumber:      4,
				RetirePriorTo:       4,
				ConnectionID:        cidD,
				StatelessResetToken: protocol.StatelessResetToken{0xdd, 4},
			}), nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		synctest.Wait()
		require.False(t, tc.conn.hasActiveDestConnID())

		beforeRelease := len(raw.snapshot())
		raw.release()
		synctest.Wait()
		for _, w := range raw.snapshot()[beforeRelease:] {
			if bytes.Equal(w.data, []byte("fill")) || bytes.Equal(w.data, []byte("hold-worker")) {
				continue
			}
			frames, err := decodeSchedulingFrames(w.data, connIDLen)
			require.NoError(t, err)
			for _, f := range frames {
				if pr, ok := f.(*wire.PathResponseFrame); ok {
					require.NotEqual(t, returnCh, pr.Data, "reconciled active response must stay suppressed while active CID is withdrawn")
				}
			}
		}
		require.Len(t, tc.conn.emission.pendingPathResponses, 1, "suppressed active response must remain queued until active CID is restored")
	})
}

func TestServerOrdinaryPromotionHeldWriterDiscardsStaleQueuedPackets(t *testing.T) {
	for _, cc := range []string{"reno", "bbrv3"} {
		t.Run(cc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
				peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
				localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
				localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
				cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
				cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
				const connIDLen = 4

				conf := &Config{
					EnableDatagrams:         true,
					DisablePathMTUDiscovery: true,
				}
				if cc == "bbrv3" {
					require.NoError(t, conf.SetCongestionControlV1("bbrv3"))
				}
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
				q := newSendQueue(sc, &tc.conn.handshakeSendFeedback).(*sendQueue)
				tc.conn.conn = sc
				tc.conn.emission.queue = q
				tc.remoteAddr = peerA
				tc.conn.droppedInitialKeys = true
				require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
					MaxUDPPayloadSize:    1456,
					MaxDatagramFrameSize: 1200,
				}))
				configureServerDestConnIDs(t, tc, cidA, cidB)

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

				// Validate candidate (peerB, localB) so a subsequent non-probing packet promotes it.
				validateLegacyCandidate(t, tc, unpacker, raw, peerB, localB, connIDLen, cidB, 10, 11)

				// Hold the send worker on an in-flight pre-promotion packet bound to (peerA, localA).
				inFlightPayload := []byte("inflight-old-gen")
				staleQueuedPayload := []byte("stale-queued-old-gen")
				freshPayload := []byte("fresh-promoted-gen")
				raw.hold = func(w recordedPacketWrite) bool {
					return bytes.Contains(w.data, inFlightPayload)
				}

				require.NoError(t, tc.conn.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: inFlightPayload}))
				tc.conn.scheduleSending()
				synctest.Wait()

				// Queue a second pre-promotion untargeted packet while the worker is held on the first.
				require.NoError(t, tc.conn.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: staleQueuedPayload}))
				tc.conn.scheduleSending()
				synctest.Wait()
				require.GreaterOrEqual(t, len(q.queue), 1, "stale pre-promotion packet must be queued behind held writer")

				// Trigger ordinary server path promotion to (peerB, localB) with cidB.
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
				)
				enqueueServerShortPacket(tc.conn, peerB, localB, 100)
				synctest.Wait()

				require.EqualValues(t, 1, tc.conn.pathGeneration)
				require.True(t, addrsEqual(peerB, tc.conn.RemoteAddr()))
				require.Equal(t, localB, tc.conn.activeLocalInfo())
				require.Equal(t, cidB, tc.conn.connIDManager.Get())

				var promotedCWND protocol.ByteCount
				var promotedTokens int64
				beforeReleaseWrites := len(raw.snapshot())
				if cc == "bbrv3" {
					bbr := tc.conn.emission.bbr
					bbr.credit.mu.Lock()
					pendingBefore := bbr.credit.pending
					currentBefore := bbr.credit.current
					genBefore := bbr.credit.generation
					bbr.credit.mu.Unlock()
					require.Greater(t, pendingBefore, currentBefore, "held and queued old-gen reservations must remain pending beyond any gen-1 control reservation")
					require.EqualValues(t, 1, genBefore)
					promotedCWND = bbr.controller.GetCongestionWindow()
					promotedTokens = bbr.tokens
				}

				// Release the held worker first so old-generation completion and discard settle
				// before any fresh post-promotion data is enqueued.
				raw.release()
				synctest.Wait()

				if cc == "bbrv3" {
					bbr := tc.conn.emission.bbr
					bbr.credit.mu.Lock()
					pendingAfterDiscard := bbr.credit.pending
					currentAfterDiscard := bbr.credit.current
					bbr.credit.mu.Unlock()
					require.Zero(t, pendingAfterDiscard, "every old-gen local byte reservation must be released")
					require.Zero(t, currentAfterDiscard)
					require.Equal(t, promotedCWND, bbr.controller.GetCongestionWindow(),
						"old-generation discard must preserve new-generation BBR congestion window")
					// Only new-generation paced packets written on (peerB, localB) (e.g. RETIRE_CONNECTION_ID)
					// may draw from promotedTokens; old-generation completion/discard draws zero.
					var pacedGen1Bytes int64
					for _, w := range raw.snapshot()[beforeReleaseWrites:] {
						if !addrsEqual(peerB, w.addr) || !bytes.Equal(localB.OOB(), w.oob) {
							continue
						}
						frames, err := decodeSchedulingFrames(w.data, connIDLen)
						require.NoError(t, err)
						for _, f := range frames {
							if _, ok := f.(*wire.AckFrame); !ok {
								pacedGen1Bytes += int64(len(w.data))
								break
							}
						}
					}
					require.Equal(t, promotedTokens-pacedGen1Bytes*1e9, bbr.tokens,
						"old-generation completion/discard must preserve new-generation BBR pacing credit")
				}

				// Now enqueue fresh post-promotion data and verify it leaves on the promoted tuple with cidB.
				require.NoError(t, tc.conn.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: freshPayload}))
				tc.conn.scheduleSending()
				synctest.Wait()

				var sawInFlightOnA, sawStaleAnywhere, sawFreshOnB bool
				for _, w := range raw.snapshot() {
					if addrsEqual(peerB, w.addr) && bytes.Equal(localB.OOB(), w.oob) {
						require.Equal(t, cidB, shortHeaderDestConnID(t, w.data, connIDLen),
							"promoted tuple must never carry a stale destination CID")
					}
					if bytes.Contains(w.data, inFlightPayload) {
						require.True(t, addrsEqual(peerA, w.addr), "in-flight packet already bound to old snapshot finishes on old peer")
						requireEqualOOB(t, localA.OOB(), w.oob)
						require.Equal(t, cidA, shortHeaderDestConnID(t, w.data, connIDLen))
						sawInFlightOnA = true
					}
					if bytes.Contains(w.data, staleQueuedPayload) {
						sawStaleAnywhere = true
					}
					if bytes.Contains(w.data, freshPayload) {
						require.True(t, addrsEqual(peerB, w.addr), "fresh post-promotion packet must use promoted peer")
						requireEqualOOB(t, localB.OOB(), w.oob)
						require.Equal(t, cidB, shortHeaderDestConnID(t, w.data, connIDLen))
						sawFreshOnB = true
					}
				}
				require.True(t, sawInFlightOnA, "already-bound in-flight packet should complete on old tuple")
				require.False(t, sawStaleAnywhere, "stale queued pre-promotion packet must be discarded before submission")
				require.True(t, sawFreshOnB, "fresh post-promotion packet must be written on promoted tuple with cidB")

				if cc == "bbrv3" {
					bbr := tc.conn.emission.bbr
					bbr.credit.mu.Lock()
					pendingAfter := bbr.credit.pending
					currentAfter := bbr.credit.current
					bbr.credit.mu.Unlock()
					require.Zero(t, pendingAfter, "every old- and new-gen local byte reservation must be released")
					require.Zero(t, currentAfter)
				}
			})
		})
	}
}
