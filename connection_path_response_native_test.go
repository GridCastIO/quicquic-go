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

	"github.com/GridCastIO/quicquic-go/internal/monotime"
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

		enqueueServerShortPacketBatch(tc.conn,
			serverShortPacketSpec{remote: peerA, info: localA, size: 100},
			serverShortPacketSpec{remote: peerB, info: localB, size: 100},
		)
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

func TestServerPathResponseNativeEmptyInfoPreservesActiveSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		tc, unpacker, socket, _ := newWildcardServerNativeConnection(t, ctrl, peerA, localB)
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

		// Validate candidate (peerB, localA).
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0}, nil,
		)
		enqueueServerShortPacket(tc.conn, peerB, localA, protocol.MinInitialPacketSize)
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
		require.NotNil(t, serverChallenge)

		valPayload := makeShortHeaderPayload(t, &wire.PathResponseFrame{Data: serverChallenge.Data})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(11), protocol.PacketNumberLen2, protocol.KeyPhaseZero, valPayload, nil,
		)
		enqueueServerShortPacket(tc.conn, peerB, localA, 100)
		synctest.Wait()

		challenge := [8]byte{0xc2, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17}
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

		responses := socket.findPathResponses(t, connIDLen)
		require.Len(t, responses, 1)
		require.Equal(t, challenge, responses[0].frame.Data)
		require.Equal(t, wantDestA, responses[0].write.destination)
		require.Equal(t, localB.OOB(), responses[0].write.oob, "peer-only match must preserve active source metadata across rebind")
	})
}

func TestServerPathResponseNativePromotionKeepsResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		tc, unpacker, socket, sender := newWildcardServerNativeConnection(t, ctrl, peerA, localA)
		connIDLen := tc.conn.connIDManager.Get().Len()
		wantDestA, ok := nativeDestination(peerA)
		require.True(t, ok)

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

		// Step 1: validate second-IP candidate (peerA, localB) with a probing packet.
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0}, nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localB, protocol.MinInitialPacketSize)
		synctest.Wait()

		var serverChallenge *wire.PathChallengeFrame
		for _, w := range socket.snapshot() {
			if bytes.Equal(w.oob, localB.OOB()) {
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
		enqueueServerShortPacket(tc.conn, peerA, localB, 100)
		synctest.Wait()
		require.Equal(t, localA, sender.routeInfo(), "must stay on localA until non-probing packet arrives on localB")

		// Step 2: hold the writer with admission room, then deliver a highest-numbered
		// packet carrying BOTH PING (promotion trigger) and PATH_CHALLENGE on (peerA, localB).
		socket.hold = func(w recordedNativeWrite) bool {
			return bytes.Equal(w.data, []byte("occupy native"))
		}
		require.NoError(t, sender.endpoint.offer(sender.participant, 0, endpointTestRequest(sender.participant.id, "occupy native")))
		synctest.Wait()

		challenge := [8]byte{0xc6, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
		promoPayload := makeShortHeaderPayload(t, &wire.PingFrame{}, &wire.PathChallengeFrame{Data: challenge})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero, promoPayload, nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localB, 100)
		synctest.Wait()
		require.Equal(t, localB, sender.routeInfo(), "candidate must have promoted to localB")

		// Release writer and confirm the response was not revoked by SwitchToPath or rebind.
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
		require.Equal(t, wantDestA, foundWrite.destination)
		require.Equal(t, localB.OOB(), foundWrite.oob)
	})

	t.Run("separate challenge and promotion packets in same batch", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			tc, unpacker, socket, sender := newWildcardServerNativeConnection(t, ctrl, peerA, localA)
			connIDLen := tc.conn.connIDManager.Get().Len()
			wantDestA, ok := nativeDestination(peerA)
			require.True(t, ok)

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

			// Step 1: validate second-IP candidate (peerA, localB) with a probing packet.
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0}, nil,
			)
			enqueueServerShortPacket(tc.conn, peerA, localB, protocol.MinInitialPacketSize)
			synctest.Wait()

			var serverChallenge *wire.PathChallengeFrame
			for _, w := range socket.snapshot() {
				if bytes.Equal(w.oob, localB.OOB()) {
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
			enqueueServerShortPacket(tc.conn, peerA, localB, 100)
			synctest.Wait()
			require.Equal(t, localA, sender.routeInfo())

			// Step 2: hold the writer, then deliver a separate challenge-only packet followed
			// in the same receive batch by a non-probing promotion packet on (peerA, localB).
			socket.hold = func(w recordedNativeWrite) bool {
				return bytes.Equal(w.data, []byte("occupy native"))
			}
			require.NoError(t, sender.endpoint.offer(sender.participant, 0, endpointTestRequest(sender.participant.id, "occupy native")))
			synctest.Wait()

			challenge := [8]byte{0xc9, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
			chPayload := makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: challenge})
			promoPayload := makeShortHeaderPayload(t, &wire.PingFrame{})
			gomock.InOrder(
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero, chPayload, nil,
				),
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero, promoPayload, nil,
				),
			)
			enqueueServerShortPacketBatch(tc.conn,
				serverShortPacketSpec{remote: peerA, info: localB, size: 100},
				serverShortPacketSpec{remote: peerA, info: localB, size: 100},
			)
			synctest.Wait()
			require.Equal(t, localB, sender.routeInfo(), "second-IP candidate must have promoted")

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
			require.Len(t, found, 1, "admitted second-IP response must survive promotion of its own tuple")
			require.Equal(t, challenge, found[0].Data)
			require.Equal(t, wantDestA, foundWrite.destination)
			require.Equal(t, localB.OOB(), foundWrite.oob)
		})
	})
}

func TestServerPathResponseNativeBackpressureRetry(t *testing.T) {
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
			socket.release()
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-errChan)
		}()
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()

		// Validate candidate (peerB, localB) first.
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
		require.NotNil(t, serverChallenge)

		valPayload := makeShortHeaderPayload(t, &wire.PathResponseFrame{Data: serverChallenge.Data})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(11), protocol.PacketNumberLen2, protocol.KeyPhaseZero, valPayload, nil,
		)
		enqueueServerShortPacket(tc.conn, peerB, localB, 100)
		synctest.Wait()

		// Fill all 4 participant retained slots on the native endpoint while holding the writer.
		socket.hold = func(w recordedNativeWrite) bool {
			return bytes.HasPrefix(w.data, []byte("occupy-"))
		}
		for i := range 4 {
			req := endpointTestRequest(sender.participant.id, "occupy-"+string(rune('0'+i)))
			req.identity.generation = 0 // do not cancel on rebind so slots stay full
			require.NoError(t, sender.endpoint.offer(sender.participant, 0, req))
		}
		synctest.Wait()

		// Deliver same-batch active-path PATH_CHALLENGE + rebind to (peerB, localB).
		challenge := [8]byte{0xc9, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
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

		// Participant retained slots are full: the old-tuple response stages on lane 0
		// with generation 0 and a non-zero registration sequence (no control-lane waiter).
		require.Empty(t, tc.conn.emission.pendingPathResponses)
		var staged *ordinaryLocalRecord
		for i := range sender.records {
			if sender.records[i].state == ordinaryStaged {
				staged = &sender.records[i]
				break
			}
		}
		require.NotNil(t, staged, "old-tuple response must remain staged on lane 0 while endpoint slots are full")
		require.Zero(t, staged.identity.generation)
		require.NotZero(t, staged.identity.registration)
		sender.endpoint.do(func(*endpointState) {
			require.True(t, sender.participant.wait[0].pending, "lane-0 staging readiness must stay armed")
			require.False(t, sender.participant.wait[nativeProbeLane].pending, "control lane must carry no persistent waiter")
		})
		for _, w := range socket.snapshot() {
			if bytes.HasPrefix(w.data, []byte("occupy-")) {
				continue
			}
			frames, err := decodeSchedulingFrames(w.data, connIDLen)
			require.NoError(t, err)
			for _, f := range frames {
				_, isResp := f.(*wire.PathResponseFrame)
				require.False(t, isResp, "no PATH_RESPONSE may leave while writer is held")
			}
		}

		// Release writer: retained slots drain, pre-select consumeLocal/serviceParticipant
		// admits the staged response without any unrelated ingress, and it emits once.
		socket.release()
		synctest.Wait()

		require.Empty(t, tc.conn.emission.pendingPathResponses)
		var found []*wire.PathResponseFrame
		var foundWrite recordedNativeWrite
		for _, w := range socket.snapshot() {
			if bytes.HasPrefix(w.data, []byte("occupy-")) {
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
		require.Equal(t, wantDestA, foundWrite.destination)
		require.Equal(t, localA.OOB(), foundWrite.oob)
	})
}

func TestServerPathResponseNativeControlLaneSaturationAllowsDataAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		tc, _, socket, sender := newWildcardServerNativeConnection(t, ctrl, peerB, localB)
		connIDLen := tc.conn.connIDManager.Get().Len()
		wantDestA, ok := nativeDestination(peerA)
		require.True(t, ok)
		wantDestB, ok := nativeDestination(peerB)
		require.True(t, ok)

		// Exhaust shared control-class capacity (endpointClassCounts[endpointControl] == 8)
		// using separate participants so data-class capacity remains available.
		socket.hold = func(w recordedNativeWrite) bool {
			return bytes.HasPrefix(w.data, []byte("ctrl-fill-"))
		}
		var fillers []*endpointParticipant
		for i := range 2 {
			p, err := sender.endpoint.attach(nextNativeOrdinary.Add(1))
			require.NoError(t, err)
			fillers = append(fillers, p)
			for j := range 4 {
				req := endpointTestRequest(p.id, "ctrl-fill-"+string(rune('0'+i*4+j)))
				require.NoError(t, sender.endpoint.offer(p, nativeProbeLane, req))
			}
		}
		// Attach a second unrelated participant to verify cross-connection data admission.
		other, err := sender.endpoint.attach(nextNativeOrdinary.Add(1))
		require.NoError(t, err)
		t.Cleanup(func() {
			socket.release()
			sender.endpoint.detach(other)
			for _, p := range fillers {
				sender.endpoint.detach(p)
			}
		})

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

		// Queue an old-tuple response AND an ordinary PING on the replacement path while
		// all 8 control slots remain occupied.
		challenge := [8]byte{0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89}
		tc.conn.emission.queuePathResponse(challenge, peerA, localA)
		tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
		tc.conn.scheduleSending()
		synctest.Wait()

		// Both the old-tuple response and replacement-path PING must be admitted directly
		// into the endpoint on lane 0 while control slots are still full, with no probe-lane
		// waiter armed and no cross-participant data-lane starvation.
		require.Empty(t, tc.conn.emission.pendingPathResponses)
		ownedCount := 0
		for i := range sender.records {
			if sender.records[i].state == ordinaryEndpointOwned {
				ownedCount++
			}
		}
		require.Equal(t, 2, ownedCount, "both old-tuple response and replacement-path PING must be endpoint-owned while control slots are full")
		sender.endpoint.do(func(s *endpointState) {
			require.False(t, sender.participant.wait[nativeProbeLane].pending)
			require.Nil(t, s.grant, "no blocked control-lane grant may stall data admission")
		})
		require.NoError(t, sender.endpoint.offer(other, 0, endpointTestRequest(other.id, "other-conn-data")),
			"a second participant must still obtain data-lane admission while control slots are full")

		// Release control-lane fillers: all admitted packets write cleanly.
		socket.release()
		synctest.Wait()

		var gotPingOnB, gotRespOnA, gotOther bool
		for _, w := range socket.snapshot() {
			if bytes.HasPrefix(w.data, []byte("ctrl-fill-")) {
				continue
			}
			if bytes.Equal(w.data, []byte("other-conn-data")) {
				gotOther = true
				continue
			}
			frames, err := decodeSchedulingFrames(w.data, connIDLen)
			require.NoError(t, err)
			for _, f := range frames {
				if _, ok := f.(*wire.PingFrame); ok && w.destination == wantDestB && bytes.Equal(w.oob, localB.OOB()) {
					gotPingOnB = true
				}
				if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == challenge && w.destination == wantDestA && bytes.Equal(w.oob, localA.OOB()) {
					gotRespOnA = true
				}
			}
		}
		require.True(t, gotPingOnB, "ordinary replacement-path PING must emit to (peerB, localB)")
		require.True(t, gotRespOnA, "old-tuple PATH_RESPONSE must emit to (peerA, localA)")
		require.True(t, gotOther, "unrelated participant data must emit cleanly")
	})
}

func TestServerPathResponseNativeMissedLeaseRetainsRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		tc, _, socket, sender := newWildcardServerNativeConnection(t, ctrl, peerB, localB)
		connIDLen := tc.conn.connIDManager.Get().Len()
		wantDestA, ok := nativeDestination(peerA)
		require.True(t, ok)

		// Hold writer and fill all 4 retained slots for this participant so the
		// old-tuple response stages locally on lane 0 with an armed retry waiter.
		socket.hold = func(w recordedNativeWrite) bool {
			return bytes.HasPrefix(w.data, []byte("occupy-"))
		}
		for i := range 4 {
			req := endpointTestRequest(sender.participant.id, "occupy-"+string(rune('0'+i)))
			req.identity.generation = 0
			require.NoError(t, sender.endpoint.offer(sender.participant, 0, req))
		}
		synctest.Wait()

		challenge := [8]byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
		tc.conn.emission.queuePathResponse(challenge, peerA, localA)
		res := tc.conn.emission.send(monotime.Now(), true)
		require.NoError(t, res.err)
		require.True(t, res.progress)
		require.Empty(t, tc.conn.emission.pendingPathResponses)

		// Release writer and drain the 4 occupy-* completions without admitting the staged
		// response yet, so the endpoint issues a lane-0 readiness grant whose lease expires
		// unused. Advancing past endpointLease + 2*endpointRetry lets reclaimGrant run and
		// the endpoint re-grant on the preserved non-zero sequence waiter.
		socket.release()
		synctest.Wait()
		_, err := sender.endpoint.exchange(sender.participant, nil, nil)
		require.NoError(t, err)
		time.Sleep(endpointLease + 2*endpointRetry)
		synctest.Wait()

		sender.endpoint.do(func(*endpointState) {
			require.True(t, sender.participant.wait[0].pending, "missed lease must keep lane-0 staged waiter armed")
			require.False(t, sender.participant.wait[nativeProbeLane].pending)
		})
		require.NoError(t, tc.conn.emission.consumeLocal())
		synctest.Wait()

		var found []*wire.PathResponseFrame
		var foundWrite recordedNativeWrite
		for _, w := range socket.snapshot() {
			if bytes.HasPrefix(w.data, []byte("occupy-")) {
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
		require.Len(t, found, 1, "staged response must still emit after a missed lease")
		require.Equal(t, challenge, found[0].Data)
		require.Equal(t, wantDestA, foundWrite.destination)
		require.Equal(t, localA.OOB(), foundWrite.oob)
	})
}

func validateNativeCandidate(
	t *testing.T,
	tc *testConnection,
	unpacker *MockUnpacker,
	socket *recordingNativeEndpointSocket,
	peer *net.UDPAddr,
	info packetInfo,
	connIDLen int,
	wantProbeCID protocol.ConnectionID,
	pnProbe, pnResp protocol.PacketNumber,
) {
	t.Helper()
	wantDest, ok := nativeDestination(peer)
	require.True(t, ok)
	before := len(socket.snapshot())
	unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
		pnProbe, protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0}, nil,
	)
	enqueueServerShortPacket(tc.conn, peer, info, protocol.MinInitialPacketSize)
	synctest.Wait()

	var serverChallenge *wire.PathChallengeFrame
	for _, w := range socket.snapshot()[before:] {
		if w.destination == wantDest && bytes.Equal(w.oob, info.OOB()) {
			require.Equal(t, wantProbeCID, shortHeaderDestConnID(t, w.data, connIDLen), "native candidate probe must use reserved CID")
			frames, err := decodeSchedulingFrames(w.data, connIDLen)
			require.NoError(t, err)
			for _, f := range frames {
				if pc, ok := f.(*wire.PathChallengeFrame); ok {
					serverChallenge = pc
				}
			}
		}
	}
	require.NotNil(t, serverChallenge, "expected native candidate PATH_CHALLENGE")

	unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
		pnResp, protocol.PacketNumberLen2, protocol.KeyPhaseZero,
		makeShortHeaderPayload(t, &wire.PathResponseFrame{Data: serverChallenge.Data}), nil,
	)
	enqueueServerShortPacket(tc.conn, peer, info, 100)
	synctest.Wait()
}

func TestServerPathResponseNativeCandidateAndPromotedCID(t *testing.T) {
	t.Run("unpromoted response, same-packet promotion response, and ordinary post-promotion traffic", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
			cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
			const connIDLen = 4

			tc, unpacker, socket, sender := newWildcardServerNativeConnection(t, ctrl, peerA, localA)
			configureServerDestConnIDs(t, tc, cidA, cidB)
			wantDestA, ok := nativeDestination(peerA)
			require.True(t, ok)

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

			validateNativeCandidate(t, tc, unpacker, socket, peerA, localB, connIDLen, cidB, 10, 11)
			require.Equal(t, localA, sender.routeInfo())

			// Probing-only challenge on validated unpromoted second-IP candidate.
			unpromotedCh := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: unpromotedCh}), nil,
			)
			enqueueServerShortPacket(tc.conn, peerA, localB, 100)
			synctest.Wait()
			require.Equal(t, localA, sender.routeInfo())

			// Promotion packet carrying PING + PATH_CHALLENGE on (peerA, localB).
			promotedCh := [8]byte{0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01}
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
				makeShortHeaderPayload(t, &wire.PingFrame{}, &wire.PathChallengeFrame{Data: promotedCh}), nil,
			)
			enqueueServerShortPacket(tc.conn, peerA, localB, 100)
			synctest.Wait()
			require.Equal(t, localB, sender.routeInfo())

			// Ordinary packet after promotion.
			beforeOrd := len(socket.snapshot())
			tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
			tc.conn.scheduleSending()
			synctest.Wait()

			responses := socket.findPathResponses(t, connIDLen)
			require.Len(t, responses, 2)
			require.Equal(t, unpromotedCh, responses[0].frame.Data)
			require.Equal(t, wantDestA, responses[0].write.destination)
			require.Equal(t, localB.OOB(), responses[0].write.oob)
			require.Equal(t, cidB, shortHeaderDestConnID(t, responses[0].write.data, connIDLen))

			require.Equal(t, promotedCh, responses[1].frame.Data)
			require.Equal(t, wantDestA, responses[1].write.destination)
			require.Equal(t, localB.OOB(), responses[1].write.oob)
			require.Equal(t, cidB, shortHeaderDestConnID(t, responses[1].write.data, connIDLen))

			writes := socket.snapshot()
			require.Greater(t, len(writes), beforeOrd)
			var sawOrdOnB, sawRetireSeq1 bool
			for _, w := range writes[beforeOrd:] {
				if w.destination == wantDestA && bytes.Equal(w.oob, localB.OOB()) {
					require.Equal(t, cidB, shortHeaderDestConnID(t, w.data, connIDLen))
					sawOrdOnB = true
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
			require.True(t, sawOrdOnB)
			require.True(t, sawRetireSeq1)
		})
	})

	t.Run("separate challenge and promotion packets in same batch", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
			localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
			localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
			cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
			cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
			const connIDLen = 4

			tc, unpacker, socket, sender := newWildcardServerNativeConnection(t, ctrl, peerA, localA)
			configureServerDestConnIDs(t, tc, cidA, cidB)
			wantDestA, ok := nativeDestination(peerA)
			require.True(t, ok)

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

			validateNativeCandidate(t, tc, unpacker, socket, peerA, localB, connIDLen, cidB, 10, 11)

			ch := [8]byte{0xc9, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
			gomock.InOrder(
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: ch}), nil,
				),
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
				),
			)
			enqueueServerShortPacketBatch(tc.conn,
				serverShortPacketSpec{remote: peerA, info: localB, size: 100},
				serverShortPacketSpec{remote: peerA, info: localB, size: 100},
			)
			synctest.Wait()
			require.Equal(t, localB, sender.routeInfo())

			responses := socket.findPathResponses(t, connIDLen)
			require.Len(t, responses, 1)
			require.Equal(t, ch, responses[0].frame.Data)
			require.Equal(t, wantDestA, responses[0].write.destination)
			require.Equal(t, localB.OOB(), responses[0].write.oob)
			require.Equal(t, cidB, shortHeaderDestConnID(t, responses[0].write.data, connIDLen))
		})
	})
}

func TestServerPathResponseNativeSameBatchPromotionPreservesPriorTupleCID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
		cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
		const connIDLen = 4

		tc, unpacker, socket, sender := newWildcardServerNativeConnection(t, ctrl, peerA, localA)
		tc.conn.droppedInitialKeys = true
		configureServerDestConnIDs(t, tc, cidA, cidB)
		wantDestA, ok := nativeDestination(peerA)
		require.True(t, ok)
		wantDestB, ok := nativeDestination(peerB)
		require.True(t, ok)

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

		validateNativeCandidate(t, tc, unpacker, socket, peerB, localB, connIDLen, cidB, 10, 11)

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
		beforeBatch := len(socket.snapshot())
		enqueueServerShortPacketBatch(tc.conn,
			serverShortPacketSpec{remote: peerA, info: localA, size: 100},
			serverShortPacketSpec{remote: peerB, info: localB, size: 100},
		)
		synctest.Wait()

		require.Equal(t, localB, sender.routeInfo())
		tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
		tc.conn.scheduleSending()
		synctest.Wait()

		writes := socket.snapshot()[beforeBatch:]
		respIdx, retireIdx := -1, -1
		for i, w := range writes {
			dcid := shortHeaderDestConnID(t, w.data, connIDLen)
			frames, err := decodeSchedulingFrames(w.data, connIDLen)
			require.NoError(t, err)
			if w.destination == wantDestA && bytes.Equal(w.oob, localA.OOB()) {
				require.Equal(t, cidA, dcid, "prior tuple must never use promoted cidB")
			}
			if w.destination == wantDestB && bytes.Equal(w.oob, localB.OOB()) {
				require.Equal(t, cidB, dcid, "promoted tuple must use cidB")
			}
			for _, f := range frames {
				if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == oldChallenge {
					require.Equal(t, wantDestA, w.destination)
					require.Equal(t, localA.OOB(), w.oob)
					require.Equal(t, cidA, dcid)
					respIdx = i
				}
				if rc, ok := f.(*wire.RetireConnectionIDFrame); ok && rc.SequenceNumber == 1 {
					require.Equal(t, wantDestB, w.destination)
					require.Equal(t, localB.OOB(), w.oob)
					require.Equal(t, cidB, dcid)
					retireIdx = i
				}
			}
		}
		require.NotEqual(t, -1, respIdx)
		require.NotEqual(t, -1, retireIdx)
		require.Less(t, respIdx, retireIdx)
	})
}

func TestServerPathResponseNativeCandidateRetirePriorToExhaustion(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller, func(t *testing.T) {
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
				wantDestA, ok := nativeDestination(peerA)
				require.True(t, ok)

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
				tc.conn.conn = newSendConn(raw, peerA, localA, utils.DefaultLogger)
				tc.remoteAddr = peerA
				require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456}))
				socket := newRecordingNativeEndpointSocket()
				endpoint := startNativeEndpoint(socket, 100*time.Millisecond, nil)
				t.Cleanup(func() {
					socket.release()
					<-endpoint.stop()
				})
				require.NoError(t, tc.conn.useNativeOrdinary(endpoint, wantDestA, localA))
				sender := tc.conn.emission.local.(*nativeOrdinarySender)
				configureServerDestConnIDs(t, tc, cidA, cidB)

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

				validateNativeCandidate(t, tc, unpacker, socket, peerA, localB, connIDLen, cidB, 10, 11)

				// Retire seq 1 and seq 2 with only seq 3 arriving -> active becomes cidC, queue empty.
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

				// Challenge + non-probing promotion attempt on exhausted localB must withhold & defer.
				withheldCh := [8]byte{0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68}
				gomock.InOrder(
					unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
						protocol.PacketNumber(13), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
						makeShortHeaderPayload(t, &wire.PathChallengeFrame{Data: withheldCh}), nil,
					),
					unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
						protocol.PacketNumber(14), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
						makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
					),
				)
				beforeExhausted := len(socket.snapshot())
				enqueueServerShortPacketBatch(tc.conn,
					serverShortPacketSpec{remote: peerA, info: localB, size: 100},
					serverShortPacketSpec{remote: peerA, info: localB, size: 100},
				)
				synctest.Wait()

				require.Equal(t, localA, sender.routeInfo(), "exhausted candidate must not promote on native sender")
				require.Equal(t, cidC, tc.conn.connIDManager.Get())
				for _, w := range socket.snapshot()[beforeExhausted:] {
					require.False(t, bytes.Equal(w.oob, localB.OOB()), "no packet may leave on exhausted localB")
				}

				// Replenish with seq 4 (cidD): withheld response emits with cidD on (peerA, localB),
				// then promotion succeeds with cidD.
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(15), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.NewConnectionIDFrame{
						SequenceNumber:      4,
						RetirePriorTo:       3,
						ConnectionID:        cidD,
						StatelessResetToken: protocol.StatelessResetToken{0xdd, 4},
					}), nil,
				)
				beforeReplenish := len(socket.snapshot())
				enqueueServerShortPacket(tc.conn, peerA, localA, 100)
				synctest.Wait()

				var sawResumed bool
				for _, w := range socket.snapshot()[beforeReplenish:] {
					if bytes.Equal(w.oob, localB.OOB()) {
						require.Equal(t, wantDestA, w.destination)
						require.Equal(t, cidD, shortHeaderDestConnID(t, w.data, connIDLen))
						frames, err := decodeSchedulingFrames(w.data, connIDLen)
						require.NoError(t, err)
						for _, f := range frames {
							if pr, ok := f.(*wire.PathResponseFrame); ok && pr.Data == withheldCh {
								sawResumed = true
							}
						}
					}
				}
				require.True(t, sawResumed)

				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(16), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
					makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
				)
				enqueueServerShortPacket(tc.conn, peerA, localB, 100)
				synctest.Wait()
				require.Equal(t, localB, sender.routeInfo())
				require.Equal(t, cidD, tc.conn.connIDManager.Get())
			})
		})
	}
}

func TestServerClosedLocalConnReplayBoundToPromotedTupleNative(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
		wantDestA := netip.MustParseAddrPort("192.0.2.10:4000")
		localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
		localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
		cidA := protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4})
		cidB := protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})
		const connIDLen = 4

		tc, unpacker, socket, sender := newWildcardServerNativeConnection(t, ctrl, peerA, localA)
		tc.conn.droppedInitialKeys = true
		configureServerDestConnIDs(t, tc, cidA, cidB)

		localCID := tc.conn.connIDGenerator.activeSrcConnIDs[0]
		tr := &Transport{
			responses:  newEndpointResponses(sender.endpoint),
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

		validateNativeCandidate(t, tc, unpacker, socket, peerA, localB, connIDLen, cidB, 10, 11)
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero,
			makeShortHeaderPayload(t, &wire.PingFrame{}), nil,
		)
		enqueueServerShortPacket(tc.conn, peerA, localB, 100)
		synctest.Wait()
		require.Equal(t, localB, sender.routeInfo())
		require.Equal(t, cidB, tc.conn.connIDManager.Get())

		require.NoError(t, tc.conn.CloseWithError(0x42, "promoted native close"))
		synctest.Wait()
		<-errChan

		closedHandler, found := handlers.Get(localCID)
		require.True(t, found, "expected closed local handler registered on native transport")

		// 1. Delayed post-close packet arriving on prior tuple (peerA, localA):
		// replay must NEVER leave on (peerA, localA) carrying promoted cidB.
		beforePriorTrigger := len(socket.snapshot())
		closedHandler.handlePacket(receivedPacket{
			remoteAddr: peerA,
			info:       localA,
			buffer:     getPacketBuffer(),
		})
		synctest.Wait()
		priorReplayWrites := socket.snapshot()[beforePriorTrigger:]
		require.Len(t, priorReplayWrites, 1)
		require.Equal(t, wantDestA, priorReplayWrites[0].destination)
		require.False(t, bytes.Equal(priorReplayWrites[0].oob, localA.OOB()), "prior tuple must never receive promoted-CID close replay")
		require.Equal(t, localB.OOB(), priorReplayWrites[0].oob)
		require.Equal(t, cidB, shortHeaderDestConnID(t, priorReplayWrites[0].data, connIDLen))

		// 2. Same-tuple post-close packet on promoted (peerA, localB): replay works on (peerA, localB) with cidB.
		beforeSameTrigger := len(socket.snapshot())
		closedHandler.handlePacket(receivedPacket{
			remoteAddr: peerA,
			info:       localB,
			buffer:     getPacketBuffer(),
		})
		synctest.Wait()
		sameReplayWrites := socket.snapshot()[beforeSameTrigger:]
		require.Len(t, sameReplayWrites, 1)
		require.Equal(t, wantDestA, sameReplayWrites[0].destination)
		require.Equal(t, localB.OOB(), sameReplayWrites[0].oob)
		require.Equal(t, cidB, shortHeaderDestConnID(t, sameReplayWrites[0].data, connIDLen))
	})
}
