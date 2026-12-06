//go:build darwin || linux || freebsd

package quic

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type recordedNativeWrite struct {
	data        []byte
	oob         []byte
	destination netip.AddrPort
}

type recordingNativeEndpointSocket struct {
	mu     sync.Mutex
	writes []recordedNativeWrite
	hold   func(recordedNativeWrite) bool
	gate   chan struct{}
}

func newRecordingNativeEndpointSocket() *recordingNativeEndpointSocket {
	return &recordingNativeEndpointSocket{gate: make(chan struct{})}
}

func (s *recordingNativeEndpointSocket) SetWriteDeadline(time.Time) error { return nil }

func (s *recordingNativeEndpointSocket) WriteMsgUDPAddrPort(data, oob []byte, destination netip.AddrPort) (int, int, error) {
	w := recordedNativeWrite{
		data:        bytes.Clone(data),
		oob:         bytes.Clone(oob),
		destination: destination,
	}
	s.mu.Lock()
	s.writes = append(s.writes, w)
	s.mu.Unlock()
	if s.hold != nil && s.hold(w) {
		<-s.gate
	}
	return len(data), 0, nil
}

func (s *recordingNativeEndpointSocket) release() {
	select {
	case <-s.gate:
	default:
		close(s.gate)
	}
}

func (s *recordingNativeEndpointSocket) snapshot() []recordedNativeWrite {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]recordedNativeWrite, len(s.writes))
	copy(out, s.writes)
	return out
}

func (s *recordingNativeEndpointSocket) findPathResponses(t *testing.T, connIDLen int) []struct {
	write recordedNativeWrite
	frame *wire.PathResponseFrame
} {
	t.Helper()
	var matches []struct {
		write recordedNativeWrite
		frame *wire.PathResponseFrame
	}
	for i, w := range s.snapshot() {
		frames, err := decodeSchedulingFrames(w.data, connIDLen)
		require.NoError(t, err, "write %d", i)
		for _, f := range frames {
			if pr, ok := f.(*wire.PathResponseFrame); ok {
				matches = append(matches, struct {
					write recordedNativeWrite
					frame *wire.PathResponseFrame
				}{write: w, frame: pr})
			}
		}
	}
	return matches
}

func newWildcardServerNativeConnection(
	t *testing.T,
	ctrl *gomock.Controller,
	activePeer *net.UDPAddr,
	activeInfo packetInfo,
) (*testConnection, *MockUnpacker, *recordingNativeEndpointSocket, *nativeOrdinarySender) {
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
	tc.conn.conn = sc
	tc.remoteAddr = activePeer
	require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456}))

	socket := newRecordingNativeEndpointSocket()
	endpoint := startNativeEndpoint(socket, 100*time.Millisecond, nil)
	t.Cleanup(func() {
		socket.release()
		<-endpoint.stop()
	})
	dest, ok := nativeDestination(activePeer)
	require.True(t, ok)
	require.NoError(t, tc.conn.useNativeOrdinary(endpoint, dest, activeInfo))
	sender := tc.conn.emission.local.(*nativeOrdinarySender)
	return tc, unpacker, socket, sender
}

func TestServerPathResponseNativeSteadyActivePath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		tc, unpacker, socket, _ := newWildcardServerNativeConnection(t, ctrl, peerA, localA)
		connIDLen := tc.conn.connIDManager.Get().Len()
		wantDest, ok := nativeDestination(peerA)
		require.True(t, ok)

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

		responses := socket.findPathResponses(t, connIDLen)
		require.Len(t, responses, 1)
		require.Equal(t, challenge, responses[0].frame.Data)
		require.Equal(t, wantDest, responses[0].write.destination)
		require.Equal(t, localA.OOB(), responses[0].write.oob)
		require.Nil(t, tc.conn.pathManager, "steady active-path challenge must not create candidate path state")
	})
}

func TestServerPathResponseNativeSameBatchRebind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		tc, unpacker, socket, sender := newWildcardServerNativeConnection(t, ctrl, peerA, localA)
		connIDLen := tc.conn.connIDManager.Get().Len()
		wantDestA, ok := nativeDestination(peerA)
		require.True(t, ok)
		wantDestB, ok := nativeDestination(peerB)
		require.True(t, ok)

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

		var serverChallenge *wire.PathChallengeFrame
		for _, w := range socket.snapshot() {
			if w.destination == wantDestB {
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

		// Validate candidate (peerB, localB) via probing packet carrying PATH_RESPONSE.
		valPayload := makeShortHeaderPayload(t, &wire.PathResponseFrame{Data: serverChallenge.Data})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(11), protocol.PacketNumberLen2, protocol.KeyPhaseZero, valPayload, nil,
		)
		enqueueServerShortPacket(tc.conn, peerB, localB, 100)
		synctest.Wait()
		require.Equal(t, peerA, tc.conn.RemoteAddr())

		// Deliver active-path PATH_CHALLENGE on (peerA, localA) and rebind on (peerB, localB) in one batch.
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

		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		enqueueServerShortPacket(tc.conn, peerB, localB, 100)
		synctest.Wait()

		require.Equal(t, peerB, tc.conn.RemoteAddr())
		require.Equal(t, localB, sender.routeInfo(), "rebind must update native sender local info")

		responses := socket.findPathResponses(t, connIDLen)
		require.Len(t, responses, 1)
		require.Equal(t, challenge, responses[0].frame.Data)
		require.Equal(t, wantDestA, responses[0].write.destination, "PATH_RESPONSE must use challenge's peer address")
		require.Equal(t, localA.OOB(), responses[0].write.oob, "PATH_RESPONSE must use challenge's local endpoint")
	})
}

func TestServerPathResponseNativeSecondLocalIP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		tc, unpacker, socket, _ := newWildcardServerNativeConnection(t, ctrl, peerA, localA)
		connIDLen := tc.conn.connIDManager.Get().Len()
		wantDestA, ok := nativeDestination(peerA)
		require.True(t, ok)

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

		responses := socket.findPathResponses(t, connIDLen)
		require.Len(t, responses, 1)
		require.Equal(t, challenge, responses[0].frame.Data)
		require.Equal(t, wantDestA, responses[0].write.destination)
		require.Equal(t, localB.OOB(), responses[0].write.oob, "response must leave from the second local IP")
		require.NotNil(t, tc.conn.pathManager, "second local IP must route through candidate pathManager")
		require.NotNil(t, tc.conn.pathManager.getPath(peerA, localB))
	})
}

func TestServerPathResponseNativeInFlightRebindAndRegistrationOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		tc, unpacker, socket, sender := newWildcardServerNativeConnection(t, ctrl, peerA, localA)
		connIDLen := tc.conn.connIDManager.Get().Len()
		wantDestA, ok := nativeDestination(peerA)
		require.True(t, ok)

		// Occupy the native endpoint writer so the queued PATH_RESPONSE remains in
		// nativeEndpoint's queue when rebindPath invokes cancelGeneration.
		socket.hold = func(w recordedNativeWrite) bool {
			return bytes.Equal(w.data, []byte("occupy native"))
		}
		require.NoError(t, sender.endpoint.offer(sender.participant, 0, endpointTestRequest(sender.participant.id, "occupy native")))

		errChan := make(chan error, 1)
		defer func() {
			socket.release()
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-errChan)
		}()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		beforePN, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
		challenge := [8]byte{0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58}
		payload := makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: challenge})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
		)

		enqueueServerShortPacket(tc.conn, peerA, localA, 100)
		synctest.Wait()

		// Recovery registration precedes native writer completion.
		afterPN, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
		require.Greater(t, afterPN, beforePN, "recovery registration must precede asynchronous native handoff")
		require.Len(t, socket.snapshot(), 1, "only the occupying write should be in flight while writer is held")

		// Rebind advances sender generation and runs cancelGeneration, which must not
		// revoke the already-queued pinned active-path PATH_RESPONSE.
		tc.conn.emission.rebindPath(peerB, localB)
		require.Equal(t, localB, sender.routeInfo())
		socket.release()
		synctest.Wait()

		var found []*wire.PathResponseFrame
		var foundWrite recordedNativeWrite
		for _, w := range socket.snapshot() {
			if bytes.Equal(w.data, []byte("occupy native")) {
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
		require.Equal(t, wantDestA, foundWrite.destination, "in-flight PATH_RESPONSE must keep its pinned peer address")
		require.Equal(t, localA.OOB(), foundWrite.oob, "in-flight PATH_RESPONSE must keep its pinned local endpoint")
	})
}
