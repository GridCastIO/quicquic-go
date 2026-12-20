package quic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/handshake"
	"github.com/GridCastIO/quicquic-go/internal/mocks"
	mockackhandler "github.com/GridCastIO/quicquic-go/internal/mocks/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/testdata"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
	"github.com/GridCastIO/quicquic-go/quicvarint"
	"github.com/GridCastIO/quicquic-go/testutils/events"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type testConnectionOpt func(*Conn)

// testConfigTrace lets a test give a connection's owners a recorder at construction.
func testConfigTrace(config *Config, isClient bool) qlogwriter.Trace {
	if config == nil || config.Tracer == nil {
		return nil
	}
	return config.Tracer(context.Background(), isClient, ConnectionID{})
}

func connectionOptCryptoSetup(cs *mocks.MockCryptoSetup) testConnectionOpt {
	return func(conn *Conn) { conn.cryptoStreamHandler = cs }
}

func connectionOptConnFlowController(cfc *connectionFlowController) testConnectionOpt {
	return func(conn *Conn) { conn.connFlowController = cfc }
}

func connectionOptTracer(r qlogwriter.Recorder) testConnectionOpt {
	return func(conn *Conn) { conn.qlogger = r }
}

func connectionOptSentPacketHandler(sph ackhandler.SentPacketHandler) testConnectionOpt {
	return func(conn *Conn) { conn.sentPacketHandler = sph }
}

func connectionOptUnpacker(u unpacker) testConnectionOpt {
	return func(conn *Conn) { conn.unpacker = u }
}

func connectionOptSender(s sender) testConnectionOpt {
	return func(conn *Conn) { conn.emission.queue = s }
}

func connectionOptHandshakeConfirmed() testConnectionOpt {
	return func(conn *Conn) {
		conn.handshakeComplete = true
		conn.handshakeConfirmed = true
		conn.receivedPacketsConfirmed = true
	}
}

func connectionOptRTT(rtt time.Duration) testConnectionOpt {
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(rtt, 0)
	return func(conn *Conn) {
		conn.rttStats = rttStats
		conn.rttObservation.observe(rttStats)
	}
}

func connectionOptRetrySrcConnID(rcid protocol.ConnectionID) testConnectionOpt {
	return func(conn *Conn) { conn.retrySrcConnID = &rcid }
}

type testConnection struct {
	conn       *Conn
	connRunner *MockConnRunner
	sendConn   *MockSendConn
	destConnID protocol.ConnectionID
	srcConnID  protocol.ConnectionID
	remoteAddr *net.UDPAddr
}

func (tc *testConnection) receivedPacketHandler() *ackhandler.ReceivedPacketHandler {
	return &tc.conn.receivedPacketHandler
}

// useLifecyclePacketPacker keeps packet construction, frame sources and recovery
// real while making protection transparent for these handshake event fixtures.
func useLifecyclePacketPacker(t *testing.T, ctrl *gomock.Controller, tc *testConnection) {
	t.Helper()
	c := tc.conn
	sealing := NewMockSealingManager(ctrl)
	sealer := newMockShortHeaderSealer(ctrl)
	sealing.EXPECT().GetInitialSealer().DoAndReturn(func() (handshake.LongHeaderSealer, error) {
		if c.droppedInitialKeys {
			return nil, handshake.ErrKeysDropped
		}
		return newTestLongHeaderSealer(), nil
	}).AnyTimes()
	sealing.EXPECT().GetHandshakeSealer().DoAndReturn(func() (handshake.LongHeaderSealer, error) {
		if c.handshakeConfirmed {
			return nil, handshake.ErrKeysDropped
		}
		return newTestLongHeaderSealer(), nil
	}).AnyTimes()
	sealing.EXPECT().Get1RTTSealer().DoAndReturn(func() (handshake.ShortHeaderSealer, error) {
		if !c.handshakeComplete {
			return nil, handshake.ErrKeysNotYetAvailable
		}
		return sealer, nil
	}).AnyTimes()
	sealing.EXPECT().Get0RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
	c.emission.packer = newPacketPacker(tc.srcConnID, c.connIDManager, c.cryptoStreamManager, c.sentPacketHandler, c.retransmissionQueue, sealing, c.framer, &c.receivedPacketHandler, c.datagramQueue, c.perspective)
}

func newServerTestConnection(
	t *testing.T,
	mockCtrl *gomock.Controller,
	config *Config,
	gso bool,
	opts ...testConnectionOpt,
) *testConnection {
	if mockCtrl == nil {
		mockCtrl = gomock.NewController(t)
	}
	remoteAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 4321}
	localAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	connRunner := NewMockConnRunner(mockCtrl)
	sendConn := NewMockSendConn(mockCtrl)
	sendConn.EXPECT().capabilities().Return(connCapabilities{GSO: gso}).AnyTimes()
	sendConn.EXPECT().RemoteAddr().Return(remoteAddr).AnyTimes()
	sendConn.EXPECT().LocalAddr().Return(localAddr).AnyTimes()
	b := make([]byte, 12)
	rand.Read(b)
	origDestConnID := protocol.ParseConnectionID(b[:6])
	srcConnID := protocol.ParseConnectionID(b[6:12])
	ctx, cancel := context.WithCancelCause(context.Background())
	if config == nil {
		config = &Config{DisablePathMTUDiscovery: true}
	}
	wc := newConnection(
		ctx,
		cancel,
		sendConn,
		connRunner,
		origDestConnID,
		nil,
		protocol.ConnectionID{},
		protocol.ConnectionID{},
		srcConnID,
		&protocol.DefaultConnectionIDGenerator{},
		newStatelessResetter(nil),
		populateConfig(config),
		&tls.Config{},
		handshake.NewTokenGenerator(handshake.TokenProtectorKey{}),
		false,
		1337*time.Millisecond,
		testConfigTrace(config, false),
		utils.DefaultLogger,
		protocol.Version1,
		0,
	)
	require.Nil(t, wc.testHooks)
	conn := wc.Conn
	for _, opt := range opts {
		opt(conn)
	}
	return &testConnection{
		conn:       conn,
		connRunner: connRunner,
		sendConn:   sendConn,
		destConnID: origDestConnID,
		srcConnID:  srcConnID,
		remoteAddr: remoteAddr,
	}
}

func newClientTestConnection(
	t *testing.T,
	mockCtrl *gomock.Controller,
	config *Config,
	enable0RTT bool,
	opts ...testConnectionOpt,
) *testConnection {
	return buildClientTestConnection(t, mockCtrl, config, enable0RTT, nil, opts...)
}

// newRecreatedClientTestConnection builds the connection that Transport.doDial
// creates after Version Negotiation closed the previous one with recreate.
func newRecreatedClientTestConnection(t *testing.T, config *Config, recreate errCloseForRecreating) *testConnection {
	return buildClientTestConnection(t, nil, config, false, &recreate)
}

func buildClientTestConnection(
	t *testing.T,
	mockCtrl *gomock.Controller,
	config *Config,
	enable0RTT bool,
	recreate *errCloseForRecreating,
	opts ...testConnectionOpt,
) *testConnection {
	if mockCtrl == nil {
		mockCtrl = gomock.NewController(t)
	}
	remoteAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 4321}
	localAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	connRunner := NewMockConnRunner(mockCtrl)
	sendConn := NewMockSendConn(mockCtrl)
	sendConn.EXPECT().capabilities().Return(connCapabilities{}).AnyTimes()
	sendConn.EXPECT().RemoteAddr().Return(remoteAddr).AnyTimes()
	sendConn.EXPECT().LocalAddr().Return(localAddr).AnyTimes()
	b := make([]byte, 12)
	rand.Read(b)
	// A Retry is addressed to the client source ID, distinct from the original destination in this fixture.
	if bytes.Equal(b[:6], b[6:]) {
		b[6] ^= 1
	}
	destConnID := protocol.ParseConnectionID(b[:6])
	srcConnID := protocol.ParseConnectionID(b[6:12])
	if config == nil {
		config = &Config{DisablePathMTUDiscovery: true}
	}
	pn, negotiated, lowered, version := protocol.PacketNumber(0), false, false, protocol.Version1
	if recreate != nil {
		pn, negotiated, lowered, version = recreate.nextPacketNumber, true, recreate.initialPacketSizeLowered, recreate.nextVersion
	}
	conn := newClientConnection(
		context.Background(),
		sendConn,
		connRunner,
		destConnID,
		srcConnID,
		&protocol.DefaultConnectionIDGenerator{},
		newStatelessResetter(nil),
		populateConfig(config),
		&tls.Config{ServerName: "quic-go.net"},
		pn,
		enable0RTT,
		negotiated,
		lowered,
		testConfigTrace(config, true),
		utils.DefaultLogger,
		version,
		0,
	)
	require.Nil(t, conn.testHooks)
	for _, opt := range opts {
		opt(conn.Conn)
	}
	return &testConnection{
		conn:       conn.Conn,
		connRunner: connRunner,
		sendConn:   sendConn,
		destConnID: destConnID,
		srcConnID:  srcConnID,
	}
}

func TestConnectionHandleStreamRelatedFrames(t *testing.T) {
	const id protocol.StreamID = 5
	connID := protocol.ConnectionID{}

	tests := []struct {
		name  string
		frame wire.Frame
	}{
		{name: "RESET_STREAM", frame: &wire.ResetStreamFrame{StreamID: id, ErrorCode: 42, FinalSize: 1337}},
		{name: "STOP_SENDING", frame: &wire.StopSendingFrame{StreamID: id, ErrorCode: 42}},
		{name: "MAX_STREAM_DATA", frame: &wire.MaxStreamDataFrame{StreamID: id, MaximumStreamData: 1337}},
		{name: "STREAM_DATA_BLOCKED", frame: &wire.StreamDataBlockedFrame{StreamID: id, MaximumStreamData: 42}},
		{name: "STREAM_FRAME", frame: &wire.StreamFrame{StreamID: id, Data: []byte{1, 2, 3, 4, 5, 6, 7, 8}, Offset: 1337}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tc := newServerTestConnection(t, gomock.NewController(t), nil, false)
			data, err := test.frame.Append(nil, protocol.Version1)
			require.NoError(t, err)
			_, _, _, err = tc.conn.handleFrames(data, connID, protocol.Encryption1RTT, nil, monotime.Now())
			require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
		})
	}
}

func TestConnectionHandleConnectionFlowControlFrames(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	connFC := newConnectionFlowController(0, 0, nil, utils.NewRTTStats(), utils.DefaultLogger)
	require.Zero(t, connFC.SendWindowSize())
	tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptConnFlowController(connFC))
	now := monotime.Now()
	connID := protocol.ConnectionID{}
	// MAX_DATA frame
	_, err := tc.conn.handleFrame(&wire.MaxDataFrame{MaximumData: 1337}, protocol.Encryption1RTT, connID, now)
	require.NoError(t, err)
	require.Equal(t, protocol.ByteCount(1337), connFC.SendWindowSize())
	// DATA_BLOCKED frame
	_, err = tc.conn.handleFrame(&wire.DataBlockedFrame{MaximumData: 1337}, protocol.Encryption1RTT, connID, now)
	require.NoError(t, err)
}

func TestConnectionRetireConnectionID(t *testing.T) {
	t.Run("emits RETIRE_CONNECTION_ID on wire, clears on ACK, and retransmits on loss", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			mockCtrl := gomock.NewController(t)
			tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptHandshakeConfirmed())
			useSchedulingPacketPacker(t, mockCtrl, tc, nil)
			tc.conn.droppedInitialKeys = true
			tc.conn.sentFirstPacket = true
			tc.conn.connIDManager.SetHandshakeComplete()
			tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).Times(34)
			tc.connRunner.EXPECT().RemoveResetToken(gomock.Any()).Times(33)

			originQueue := tc.conn.emission.queue.(*sendQueue).queue
			var carrier protocol.PacketNumber
			drainRetireSeqs := func(dcid protocol.ConnectionID) []uint64 {
				t.Helper()
				var seqs []uint64
				for len(originQueue) > 0 {
					entry := <-originQueue
					data := append([]byte(nil), entry.buf.Data...)
					entry.release()
					require.Equal(t, dcid, protocol.ParseConnectionID(data[1:1+dcid.Len()]))
					frames, err := decodeSchedulingFrames(data, dcid.Len())
					require.NoError(t, err)
					for _, f := range frames {
						if r, ok := f.(*wire.RetireConnectionIDFrame); ok {
							_, carrier, _, _, err = wire.ParseShortHeader(data, dcid.Len())
							require.NoError(t, err)
							seqs = append(seqs, r.SequenceNumber)
						}
					}
				}
				return seqs
			}

			newCID1 := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
			now := monotime.Now()
			_, err := tc.conn.handleFrame(&wire.NewConnectionIDFrame{
				SequenceNumber: 1,
				RetirePriorTo:  1,
				ConnectionID:   newCID1,
			}, protocol.Encryption1RTT, tc.destConnID, now)
			require.NoError(t, err)
			require.True(t, tc.conn.framer.HasData())

			res := tc.conn.triggerSending(now)
			require.NoError(t, res.err)
			require.True(t, res.progress)
			require.Equal(t, []uint64{0}, drainRetireSeqs(newCID1))
			require.False(t, tc.conn.framer.HasData())
			require.Len(t, tc.conn.connIDManager.retireInFlight, 1)
			require.EqualValues(t, 0, tc.conn.connIDManager.retireInFlight[0].seq)

			// Acknowledge the emitted packet and confirm retireInFlight is cleared.
			_, err = tc.conn.sentPacketHandler.ReceivedAck(
				&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}},
				protocol.Encryption1RTT,
				now,
			)
			require.NoError(t, err)
			require.Empty(t, tc.conn.connIDManager.retireInFlight)

			// Retire seq 1, emit RETIRE_CONNECTION_ID(1), then trigger packet loss via PTO and verify wire retransmission.
			newCID2 := protocol.ParseConnectionID([]byte{5, 6, 7, 8})
			_, err = tc.conn.handleFrame(&wire.NewConnectionIDFrame{
				SequenceNumber: 2,
				RetirePriorTo:  2,
				ConnectionID:   newCID2,
			}, protocol.Encryption1RTT, newCID1, now)
			require.NoError(t, err)

			res = tc.conn.triggerSending(now)
			require.NoError(t, res.err)
			require.True(t, res.progress)
			require.Equal(t, []uint64{1}, drainRetireSeqs(newCID2))
			require.Len(t, tc.conn.connIDManager.retireInFlight, 1)
			require.EqualValues(t, 1, tc.conn.connIDManager.retireInFlight[0].seq)

			original := carrier
			// Trigger PTO timeout to mark the probe packet for retransmission via OnLost,
			// verifying RETIRE_CONNECTION_ID(1) is re-emitted on the wire.
			lossTime := tc.conn.sentPacketHandler.GetLossDetectionTimeout()
			require.False(t, lossTime.IsZero())
			time.Sleep(lossTime.Sub(now) + time.Millisecond)
			now = monotime.Now()
			_, err = tc.conn.sentPacketHandler.OnLossDetectionTimeout(now)
			require.NoError(t, err)
			res = tc.conn.triggerSending(now)
			require.NoError(t, res.err)
			require.True(t, res.progress)
			retransmitted := drainRetireSeqs(newCID2)
			require.NotEmpty(t, retransmitted)
			for _, seq := range retransmitted {
				require.EqualValues(t, 1, seq)
			}
			require.Greater(t, carrier, original)
			// Leave only the retransmission in flight and queue 31 more retirements.
			add := func(seq uint64) error {
				_, err := tc.conn.handleFrame(&wire.NewConnectionIDFrame{
					SequenceNumber: seq, RetirePriorTo: seq,
					ConnectionID:        protocol.ParseConnectionID([]byte{9, 8, 7, byte(seq)}),
					StatelessResetToken: protocol.StatelessResetToken{byte(seq)},
				}, protocol.Encryption1RTT, tc.destConnID, now)
				return err
			}
			for seq := uint64(3); seq <= 33; seq++ {
				require.NoError(t, add(seq))
			}
			_, err = tc.conn.sentPacketHandler.ReceivedAck(&wire.AckFrame{
				AckRanges: []wire.AckRange{{Smallest: original, Largest: original}},
			}, protocol.Encryption1RTT, now)
			require.NoError(t, err)
			require.NoError(t, add(34))
			require.True(t, tc.conn.sentPacketHandler.QueueProbePacket(protocol.Encryption1RTT))
			remaining := sendAndAckRetireFrames(tc.conn.connIDManager)
			require.Len(t, remaining, 32)
			for i, frame := range remaining {
				require.Equal(t, &wire.RetireConnectionIDFrame{SequenceNumber: uint64(i + 2)}, frame)
			}
		})
	})

	t.Run("undecryptable packet with NEW_CONNECTION_ID wakes run loop", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			mockCtrl := gomock.NewController(t)
			cs := mocks.NewMockCryptoSetup(mockCtrl)
			u := NewMockUnpacker(mockCtrl)
			tc := newClientTestConnection(
				t,
				mockCtrl,
				&Config{DisablePathMTUDiscovery: true},
				false,
				connectionOptHandshakeConfirmed(),
				connectionOptCryptoSetup(cs),
				connectionOptUnpacker(u),
			)
			useSchedulingPacketPacker(t, mockCtrl, tc, nil)
			tc.conn.droppedInitialKeys = true
			tc.conn.sentFirstPacket = true
			tc.conn.connIDManager.SetHandshakeComplete()

			newCID := protocol.ParseConnectionID([]byte{9, 8, 7, 6})
			pingPayload, err := (&wire.PingFrame{}).Append(nil, protocol.Version1)
			require.NoError(t, err)
			ncidPayload, err := (&wire.NewConnectionIDFrame{
				SequenceNumber: 1,
				RetirePriorTo:  1,
				ConnectionID:   newCID,
			}).Append(nil, protocol.Version1)
			require.NoError(t, err)

			makePacket := func(pn protocol.PacketNumber) receivedPacket {
				hdr, err := wire.AppendShortHeader(nil, tc.srcConnID, pn, protocol.PacketNumberLen1, protocol.KeyPhaseZero)
				require.NoError(t, err)
				buf := getPacketBuffer()
				buf.Data = append(buf.Data[:0], hdr...)
				buf.Data = append(buf.Data, byte(pn))
				return receivedPacket{
					rcvTime:    monotime.Now(),
					remoteAddr: tc.conn.RemoteAddr(),
					buffer:     buf,
					data:       buf.Data,
				}
			}
			// Two ack-eliciting buffered packets trigger immediate ackQueued with ackAlarm == 0,
			// so no ACK timer or loss timer is armed when undecryptablePacketsToProcess hits continue.
			tc.conn.undecryptablePacketsToProcess = []receivedPacketWithChecksum{
				{receivedPacket: makePacket(1)},
				{receivedPacket: makePacket(2)},
			}

			var writtenMu sync.Mutex
			var written [][]byte
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func(b []byte, _ uint16, _ protocol.ECN) error {
					writtenMu.Lock()
					written = append(written, append([]byte(nil), b...))
					writtenMu.Unlock()
					return nil
				},
			).AnyTimes()

			cs.EXPECT().StartHandshake(gomock.Any())
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent})
			cs.EXPECT().Close()
			tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any())
			tc.connRunner.EXPECT().Remove(gomock.Any())
			tc.connRunner.EXPECT().RemoveResetToken(gomock.Any())
			var drainedStartupSignal atomic.Bool
			gomock.InOrder(
				u.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).DoAndReturn(
					func(protocol.PathID, monotime.Time, []byte) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error) {
						// Drain the client-startup scheduleSending() signal placed by run() before runLoop,
						// so only the post-undecryptable wakeup can schedule sending.
						select {
						case <-tc.conn.sendingScheduled:
							drainedStartupSignal.Store(true)
						default:
						}
						return protocol.PacketNumber(1), protocol.PacketNumberLen1, protocol.KeyPhaseZero, pingPayload, nil
					},
				),
				u.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(2), protocol.PacketNumberLen1, protocol.KeyPhaseZero, ncidPayload, nil,
				),
			)

			runDone := make(chan error, 1)
			go func() {
				runDone <- tc.conn.run()
			}()
			defer func() {
				tc.conn.destroy(nil)
				<-runDone
			}()
			synctest.Wait()
			require.True(t, drainedStartupSignal.Load(), "expected client startup signal to be drained before NEW_CONNECTION_ID")

			writtenMu.Lock()
			packets := append([][]byte(nil), written...)
			writtenMu.Unlock()

			var sawRetire bool
			for _, data := range packets {
				if len(data) >= 1+newCID.Len() && protocol.ParseConnectionID(data[1:1+newCID.Len()]) == newCID {
					frames, err := decodeSchedulingFrames(data, newCID.Len())
					require.NoError(t, err)
					for _, f := range frames {
						if r, ok := f.(*wire.RetireConnectionIDFrame); ok && r.SequenceNumber == 0 {
							sawRetire = true
						}
					}
				}
			}
			require.True(t, sawRetire, "RETIRE_CONNECTION_ID(0) must be emitted immediately after undecryptablePacketsToProcess")
		})
	})
}

func TestConnectionServerInvalidFrames(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tc := newServerTestConnection(t, mockCtrl, nil, false)

	for _, test := range []struct {
		Name  string
		Frame wire.Frame
	}{
		{Name: "NEW_TOKEN", Frame: &wire.NewTokenFrame{Token: []byte("foobar")}},
		{Name: "HANDSHAKE_DONE", Frame: &wire.HandshakeDoneFrame{}},
		{Name: "PATH_RESPONSE", Frame: &wire.PathResponseFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}},
	} {
		t.Run(test.Name, func(t *testing.T) {
			_, err := tc.conn.handleFrame(test.Frame, protocol.Encryption1RTT, protocol.ConnectionID{}, monotime.Now())
			require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
		})
	}
}

func TestConnectionClose(t *testing.T) {
	t.Run("transport error", func(t *testing.T) {
		expectedErr := &qerr.TransportError{
			ErrorCode:    1337,
			FrameType:    42,
			ErrorMessage: "foobar",
		}
		testConnectionClose(t, false, expectedErr)
	})
	t.Run("application error", func(t *testing.T) {
		expectedErr := &qerr.ApplicationError{
			ErrorCode:    1337,
			ErrorMessage: "foobar",
		}
		testConnectionClose(t, true, expectedErr)
	})
}

func testConnectionClose(t *testing.T, useApplicationClose bool, expectedErr error) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptTracer(&eventRecorder))
		errChan := make(chan error, 1)
		dgrams := tc.conn.datagramQueue
		dgrams.sendPayloadCache = []*[maxReusableDatagramPayloadSize]byte{new([maxReusableDatagramPayloadSize]byte)}
		admitted := &wire.DatagramFrame{DataLenPresent: true, Data: []byte("already admitted")}
		require.NoError(t, dgrams.Add(admitted))
		for range maxDatagramSendQueueLen - 1 {
			require.NoError(t, dgrams.Add(&wire.DatagramFrame{}))
		}
		blockedDatagram := make(chan error, 1)
		go func() { blockedDatagram <- dgrams.Add(&wire.DatagramFrame{}) }()
		synctest.Wait()

		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		useLifecyclePacketPacker(t, mockCtrl, tc)
		tc.conn.handshakeComplete = true
		tc.conn.handshakeConfirmed = true
		tc.conn.droppedInitialKeys = true
		queued := getPacketBuffer()
		queued.Data = append(queued.Data, "queued before close"...)
		tc.conn.emission.queue.Send(queued, 0, protocol.ECNNon, sendMetadata{})
		queuedWrite := tc.sendConn.EXPECT().Write([]byte("queued before close"), uint16(0), protocol.ECNNon)
		var closePacket []byte
		var closeConnIDLen int
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).After(queuedWrite.Call).DoAndReturn(func(data []byte, _ uint16, _ protocol.ECN) error {
			closePacket = bytes.Clone(data)
			// This callback still runs on the connection goroutine.
			closeConnIDLen = tc.conn.connIDManager.Get().Len()
			return nil
		})
		tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()

		defer func() {
			tc.conn.destroy(nil)
			synctest.Wait()
		}()

		tc.conn.closeLocal(expectedErr)
		go func() { errChan <- tc.conn.run() }()

		synctest.Wait()

		// Join the connection and drained send worker before any fatal validation.
		select {
		case err := <-errChan:
			require.ErrorIs(t, err, expectedErr)
		default:
			t.Fatal("connection was not closed")
		}
		select {
		case err := <-blockedDatagram:
			require.ErrorIs(t, err, expectedErr)
		default:
			t.Fatal("terminal close did not wake the blocked DATAGRAM sender")
		}
		require.Nil(t, dgrams.sendPayloadCache, "terminal close releases the idle backing")
		require.Equal(t, maxDatagramSendQueueLen, dgrams.sendQueue.Len())
		require.Same(t, admitted, dgrams.Peek())
		payload, err := schedulingPacketPayload(closePacket, closeConnIDLen)
		require.NoError(t, err)
		parser := wire.NewFrameParser(true, false, false)
		typ, n, err := parser.ParseType(payload, protocol.Encryption1RTT)
		require.NoError(t, err)
		frame, _, err := parser.ParseLessCommonFrame(typ, payload[n:], protocol.Version1)
		require.NoError(t, err)
		closeFrame, ok := frame.(*wire.ConnectionCloseFrame)
		require.True(t, ok, "expected CONNECTION_CLOSE, got %T", frame)
		require.Equal(t, useApplicationClose, closeFrame.IsApplicationError)
		require.EqualValues(t, 1337, closeFrame.ErrorCode)
		require.Equal(t, "foobar", closeFrame.ReasonPhrase)
		if !useApplicationClose {
			require.EqualValues(t, 42, closeFrame.FrameType)
		}

		var want qlog.ConnectionClosed
		if useApplicationClose {
			code := expectedErr.(*qerr.ApplicationError).ErrorCode
			want = qlog.ConnectionClosed{
				Initiator:        qlog.InitiatorLocal,
				ApplicationError: &code,
				Reason:           expectedErr.(*qerr.ApplicationError).ErrorMessage,
			}
		} else {
			code := expectedErr.(*qerr.TransportError).ErrorCode
			want = qlog.ConnectionClosed{
				Initiator:       qlog.InitiatorLocal,
				ConnectionError: &code,
				Reason:          expectedErr.(*qerr.TransportError).ErrorMessage,
			}
		}
		require.Equal(t,
			[]qlogwriter.Event{want},
			eventRecorder.Events(qlog.ConnectionClosed{}),
		)
		eventRecorder.Clear()

		// further calls to CloseWithError don't do anything
		tc.conn.CloseWithError(42, "another error")
		require.Empty(t, eventRecorder.Events(qlog.ConnectionClosed{}))
	})
}

func TestConnectionStatelessReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptTracer(&eventRecorder))
		errChan := make(chan error, 1)
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()

		go func() { errChan <- tc.conn.run() }()
		tc.conn.destroy(&StatelessResetError{})

		synctest.Wait()

		require.Equal(t,
			[]qlogwriter.Event{qlog.ConnectionClosed{Initiator: qlog.InitiatorLocal, Trigger: qlog.ConnectionCloseTriggerStatelessReset}},
			eventRecorder.Events(qlog.ConnectionClosed{}),
		)
	})
}

func TestConnectionCloseReleasesOrdinaryRecoveryAndDrainsHeldStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		tc := newServerTestConnection(t, mockCtrl, nil, false)
		tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()

		// Use the real ordinary sentPacketHandler so teardown must release its records.
		sph := ackhandler.NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger)
		tc.conn.sentPacketHandler = sph

		// Create two opened outgoing bidirectional streams: one whose send half has an
		// outstanding STREAM frame (abandoned after close) and one with a RESET_STREAM
		// frame, plus complete buffered receive data on the caller-held stream.
		params := &wire.TransportParameters{
			MaxBidiStreamNum:               10,
			InitialMaxStreamDataBidiRemote: 1024,
			InitialMaxData:                 4096,
		}
		tc.conn.peerParams = params
		tc.conn.connFlowController.UpdateSendWindow(params.InitialMaxData)
		tc.conn.streamsMap.HandleTransportParameters(params)
		heldStr, err := tc.conn.OpenStream()
		require.NoError(t, err)
		resetStr, err := tc.conn.OpenStream()
		require.NoError(t, err)

		var released1, released2 int
		require.NoError(t, heldStr.receiveStr.frameQueue.Push([]byte("hello "), 0, func() { released1++ }))
		require.NoError(t, heldStr.receiveStr.frameQueue.Push([]byte("world"), 6, func() { released2++ }))
		require.NoError(t, heldStr.receiveStr.handleStreamFrame(&wire.StreamFrame{Offset: 11, Fin: true}, monotime.Now()))

		now := monotime.Now()
		sph.DropPackets(protocol.EncryptionInitial, now)
		sph.DropPackets(protocol.EncryptionHandshake, now)
		_, err = heldStr.Write([]byte("req"))
		require.NoError(t, err)
		sf, _, _ := heldStr.sendStr.popStreamFrame(1200, protocol.Version1)
		require.NotNil(t, sf.Frame)
		require.NotNil(t, sf.Handler)

		resetStr.CancelWrite(7)
		rf, ok, _ := resetStr.sendStr.getControlFrame(now)
		require.True(t, ok)
		require.NotNil(t, rf.Handler)

		sph.SentPacket(
			now,
			1,
			protocol.InvalidPacketNumber,
			[]ackhandler.StreamFrame{sf},
			[]ackhandler.Frame{rf},
			protocol.Encryption1RTT,
			protocol.ECNNon,
			1200,
			false,
			false,
		)
		// Read-only check that the registered packet is outstanding before Conn.run exits
		// (calling QueueProbePacket before run would consume the packet).
		require.False(t, sph.GetLossDetectionTimeout().IsZero())

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()
		remoteClose := &qerr.ApplicationError{ErrorCode: 0x100, Remote: true}
		tc.conn.setCloseError(&closeError{err: remoteClose})
		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, remoteClose)
		default:
			t.Fatal("connection run loop did not exit")
		}

		// Recovery no longer retains outstanding packets/handlers while tc.conn stays live.
		require.True(t, sph.GetLossDetectionTimeout().IsZero())
		require.False(t, sph.QueueProbePacket(protocol.Encryption1RTT))
		require.Zero(t, released1)
		require.Zero(t, released2)

		// The application-held stream still drains its complete receive half to sticky EOF,
		// firing each frame callback exactly once.
		got, err := io.ReadAll(heldStr)
		require.NoError(t, err)
		require.Equal(t, "hello world", string(got))
		require.Equal(t, 1, released1)
		require.Equal(t, 1, released2)

		n, err := heldStr.Read(make([]byte, 4))
		require.Zero(t, n)
		require.ErrorIs(t, err, io.EOF)
	})
}

func getLongHeaderPacket(t *testing.T, remoteAddr net.Addr, extHdr *wire.ExtendedHeader, data []byte) receivedPacket {
	t.Helper()
	b, err := extHdr.Append(nil, protocol.Version1)
	require.NoError(t, err)
	return receivedPacket{
		remoteAddr: remoteAddr,
		data:       append(b, data...),
		buffer:     getPacketBuffer(),
		rcvTime:    monotime.Now(),
	}
}

func getShortHeaderPacket(t *testing.T, remoteAddr net.Addr, connID protocol.ConnectionID, pn protocol.PacketNumber, data []byte) receivedPacket {
	t.Helper()
	b, err := wire.AppendShortHeader(nil, connID, pn, protocol.PacketNumberLen2, protocol.KeyPhaseOne)
	require.NoError(t, err)
	return receivedPacket{
		remoteAddr: remoteAddr,
		data:       append(b, data...),
		buffer:     getPacketBuffer(),
		rcvTime:    monotime.Now(),
	}
}

func TestConnectionServerInvalidPackets(t *testing.T) {
	t.Run("Retry", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptTracer(&eventRecorder))

		p := getLongHeaderPacket(t,
			tc.remoteAddr,
			&wire.ExtendedHeader{Header: wire.Header{
				Type:             protocol.PacketTypeRetry,
				DestConnectionID: tc.conn.origDestConnID,
				SrcConnectionID:  tc.srcConnID,
				Version:          tc.conn.version,
				Token:            []byte("foobar"),
			}},
			make([]byte, 16), /* Retry integrity tag */
		)
		wasProcessed, err := tc.conn.handleOnePacket(p, 0)
		require.NoError(t, err)
		require.False(t, wasProcessed)
		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketDropped{
					Header: qlog.PacketHeader{
						PacketType:       qlog.PacketTypeRetry,
						SrcConnectionID:  tc.srcConnID,
						DestConnectionID: tc.conn.origDestConnID,
						Version:          tc.conn.version,
					},
					Raw:     qlog.RawInfo{Length: int(p.Size())},
					Trigger: qlog.PacketDropUnexpectedPacket,
				},
			},
			eventRecorder.Events(qlog.PacketDropped{}),
		)
	})

	t.Run("version negotiation", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptTracer(&eventRecorder))

		b := wire.ComposeVersionNegotiation(
			protocol.ArbitraryLenConnectionID(tc.srcConnID.Bytes()),
			protocol.ArbitraryLenConnectionID(tc.conn.origDestConnID.Bytes()),
			[]Version{Version1},
		)
		wasProcessed, err := tc.conn.handleOnePacket(receivedPacket{data: b, buffer: getPacketBuffer()}, 0)
		require.NoError(t, err)
		require.False(t, wasProcessed)
		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketDropped{
					Header:  qlog.PacketHeader{PacketType: qlog.PacketTypeVersionNegotiation},
					Raw:     qlog.RawInfo{Length: len(b)},
					Trigger: qlog.PacketDropUnexpectedPacket,
				},
			},
			eventRecorder.Events(qlog.PacketDropped{}),
		)
	})

	t.Run("unsupported version", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptTracer(&eventRecorder))

		p := getLongHeaderPacket(t,
			tc.remoteAddr,
			&wire.ExtendedHeader{
				Header:          wire.Header{Type: protocol.PacketTypeHandshake, Version: 1234},
				PacketNumberLen: protocol.PacketNumberLen2,
			},
			nil,
		)
		wasProcessed, err := tc.conn.handleOnePacket(p, 42)
		require.NoError(t, err)
		require.False(t, wasProcessed)
		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketDropped{
					Header:                  qlog.PacketHeader{Version: 1234},
					Raw:                     qlog.RawInfo{Length: int(p.Size())},
					DatagramPayloadChecksum: 42,
					Trigger:                 qlog.PacketDropUnsupportedVersion,
				},
			},
			eventRecorder.Events(qlog.PacketDropped{}),
		)
	})

	t.Run("invalid header", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptTracer(&eventRecorder))

		p := getLongHeaderPacket(t,
			tc.remoteAddr,
			&wire.ExtendedHeader{
				Header:          wire.Header{Type: protocol.PacketTypeHandshake, Version: Version1},
				PacketNumberLen: protocol.PacketNumberLen2,
			},
			nil,
		)
		p.data[0] ^= 0x40 // unset the QUIC bit
		wasProcessed, err := tc.conn.handleOnePacket(p, 42)
		require.NoError(t, err)
		require.False(t, wasProcessed)
		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketDropped{
					Header:                  qlog.PacketHeader{},
					Raw:                     qlog.RawInfo{Length: int(p.Size())},
					DatagramPayloadChecksum: 42,
					Trigger:                 qlog.PacketDropHeaderParseError,
				},
			},
			eventRecorder.Events(qlog.PacketDropped{}),
		)
	})
}

func TestConnectionClientDrop0RTT(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	var eventRecorder events.Recorder
	tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptTracer(&eventRecorder))

	p := getLongHeaderPacket(t,
		tc.remoteAddr,
		&wire.ExtendedHeader{
			Header:          wire.Header{Type: protocol.PacketType0RTT, Length: 2, Version: protocol.Version1},
			PacketNumberLen: protocol.PacketNumberLen2,
		},
		nil,
	)
	wasProcessed, err := tc.conn.handleOnePacket(p, 1234)
	require.NoError(t, err)
	require.False(t, wasProcessed)
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:   qlog.PacketType0RTT,
					PacketNumber: protocol.InvalidPacketNumber,
				},
				Raw:                     qlog.RawInfo{Length: int(p.Size())},
				DatagramPayloadChecksum: 1234,
				Trigger:                 qlog.PacketDropUnexpectedPacket,
			},
		},
		eventRecorder.Events(qlog.PacketDropped{}),
	)
}

func TestConnectionUnpacking(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	var eventRecorder events.Recorder
	tc := newServerTestConnection(t,
		mockCtrl,
		nil,
		false,
		connectionOptUnpacker(unpacker),
		connectionOptTracer(&eventRecorder),
	)

	// receive a long header packet
	hdr := &wire.ExtendedHeader{
		Header: wire.Header{
			Type:             protocol.PacketTypeInitial,
			DestConnectionID: tc.srcConnID,
			Version:          protocol.Version1,
			Length:           1,
		},
		PacketNumber:    0x37,
		PacketNumberLen: protocol.PacketNumberLen1,
	}
	unpackedHdr := *hdr
	unpackedHdr.PacketNumber = 0x1337
	packet := getLongHeaderPacket(t, tc.remoteAddr, hdr, nil)
	packet.ecn = protocol.ECNCE
	rcvTime := monotime.Now().Add(-10 * time.Second)
	packet.rcvTime = rcvTime
	unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(&unpackedPacket{
		encryptionLevel: protocol.EncryptionInitial,
		hdr:             &unpackedHdr,
		data:            []byte{0}, // one PADDING frame
	}, nil)

	wasProcessed, err := tc.conn.handleOnePacket(packet, 42)
	require.NoError(t, err)
	require.True(t, wasProcessed)
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.PacketReceived{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketTypeInitial,
					DestConnectionID: tc.srcConnID,
					PacketNumber:     protocol.PacketNumber(0x1337),
					Version:          protocol.Version1,
				},
				Frames:                  []qlog.Frame{},
				ECN:                     qlog.ECNCE,
				Raw:                     qlog.RawInfo{Length: int(packet.Size()), PayloadLength: 1},
				DatagramPayloadChecksum: 42,
			},
		},
		eventRecorder.Events(qlog.PacketReceived{}, qlog.PacketDropped{}),
	)
	eventRecorder.Clear()

	// receive a duplicate of this packet
	packet = getLongHeaderPacket(t, tc.remoteAddr, hdr, nil)
	unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(&unpackedPacket{
		encryptionLevel: protocol.EncryptionInitial,
		hdr:             &unpackedHdr,
		data:            []byte{0}, // one PADDING frame
	}, nil)
	wasProcessed, err = tc.conn.handleOnePacket(packet, 43)
	require.NoError(t, err)
	require.False(t, wasProcessed)
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketTypeInitial,
					DestConnectionID: tc.srcConnID,
					PacketNumber:     protocol.PacketNumber(0x1337),
					Version:          protocol.Version1,
				},
				Raw:                     qlog.RawInfo{Length: int(packet.Size()), PayloadLength: 1},
				DatagramPayloadChecksum: 43,
				Trigger:                 qlog.PacketDropDuplicate,
			},
		},
		eventRecorder.Events(qlog.PacketReceived{}, qlog.PacketDropped{}),
	)
	eventRecorder.Clear()

	// receive a short header packet
	packet = getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, 0x37, nil)
	packet.ecn = protocol.ECT1
	packet.rcvTime = rcvTime
	unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
		protocol.PacketNumber(0x1337), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0} /* PADDING */, nil,
	)
	wasProcessed, err = tc.conn.handleOnePacket(packet, 0)
	require.NoError(t, err)
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.PacketReceived{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketType1RTT,
					DestConnectionID: tc.srcConnID,
					PacketNumber:     protocol.PacketNumber(0x1337),
					KeyPhaseBit:      protocol.KeyPhaseZero,
				},
				Raw:    qlog.RawInfo{Length: int(packet.Size())},
				Frames: []qlog.Frame{},
				ECN:    qlog.ECT1,
			},
		},
		eventRecorder.Events(qlog.PacketReceived{}, qlog.PacketDropped{}),
	)
	require.True(t, wasProcessed)
}

func TestConnectionUnpackCoalescedPacket(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	var eventRecorder events.Recorder
	tc := newServerTestConnection(t,
		mockCtrl,
		nil,
		false,
		connectionOptUnpacker(unpacker),
		connectionOptTracer(&eventRecorder),
	)
	hdr1 := &wire.ExtendedHeader{
		Header: wire.Header{
			Type:             protocol.PacketTypeInitial,
			DestConnectionID: tc.srcConnID,
			Version:          protocol.Version1,
			Length:           1,
		},
		PacketNumber:    37,
		PacketNumberLen: protocol.PacketNumberLen1,
	}
	hdr2 := &wire.ExtendedHeader{
		Header: wire.Header{
			Type:             protocol.PacketTypeHandshake,
			DestConnectionID: tc.srcConnID,
			Version:          protocol.Version1,
			Length:           1,
		},
		PacketNumber:    38,
		PacketNumberLen: protocol.PacketNumberLen1,
	}
	// add a packet with a different source connection ID
	incorrectSrcConnID := protocol.ParseConnectionID([]byte{0xa, 0xb, 0xc})
	hdr3 := &wire.ExtendedHeader{
		Header: wire.Header{
			Type:             protocol.PacketTypeHandshake,
			DestConnectionID: incorrectSrcConnID,
			Version:          protocol.Version1,
			Length:           1,
		},
		PacketNumber:    0x42,
		PacketNumberLen: protocol.PacketNumberLen1,
	}
	unpackedHdr1 := *hdr1
	unpackedHdr1.PacketNumber = 1337
	unpackedHdr2 := *hdr2
	unpackedHdr2.PacketNumber = 1338

	packet := getLongHeaderPacket(t, tc.remoteAddr, hdr1, nil)
	firstPacketLen := packet.Size()
	packet2 := getLongHeaderPacket(t, tc.remoteAddr, hdr2, nil)
	packet3 := getLongHeaderPacket(t, tc.remoteAddr, hdr3, nil)
	packet.data = append(packet.data, packet2.data...)
	packet.data = append(packet.data, packet3.data...)
	packet.ecn = protocol.ECT1
	rcvTime := monotime.Now()
	packet.rcvTime = rcvTime

	unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(&unpackedPacket{
		encryptionLevel: protocol.EncryptionInitial,
		hdr:             &unpackedHdr1,
		data:            []byte{0}, // one PADDING frame
	}, nil)
	unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(&unpackedPacket{
		encryptionLevel: protocol.EncryptionHandshake,
		hdr:             &unpackedHdr2,
		data:            []byte{1}, // one PING frame
	}, nil)
	wasProcessed, err := tc.conn.handleOnePacket(packet, 42)
	require.NoError(t, err)
	require.True(t, wasProcessed)

	require.Equal(t,
		[]qlogwriter.Event{
			qlog.PacketReceived{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketTypeInitial,
					DestConnectionID: tc.srcConnID,
					PacketNumber:     protocol.PacketNumber(1337),
					Version:          protocol.Version1,
				},
				Raw:                     qlog.RawInfo{Length: int(firstPacketLen), PayloadLength: 1},
				DatagramPayloadChecksum: 42,
				Frames:                  []qlog.Frame{},
				ECN:                     qlog.ECT1,
			},
			qlog.PacketReceived{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketTypeHandshake,
					DestConnectionID: tc.srcConnID,
					PacketNumber:     protocol.PacketNumber(1338),
					Version:          protocol.Version1,
				},
				Raw:                     qlog.RawInfo{Length: int(packet2.Size()), PayloadLength: 1},
				DatagramPayloadChecksum: 42,
				Frames:                  []qlog.Frame{{Frame: &wire.PingFrame{}}},
				ECN:                     qlog.ECT1,
			},
			qlog.PacketDropped{
				Header:                  qlog.PacketHeader{DestConnectionID: incorrectSrcConnID},
				Raw:                     qlog.RawInfo{Length: int(packet3.Size())},
				DatagramPayloadChecksum: 42,
				Trigger:                 qlog.PacketDropUnknownConnectionID,
			},
		},
		eventRecorder.Events(qlog.PacketReceived{}, qlog.PacketDropped{}),
	)
}

func TestConnectionUnpackFailuresFatal(t *testing.T) {
	t.Run("other errors", func(t *testing.T) {
		require.ErrorIs(t,
			testConnectionUnpackFailureFatal(t, &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError}),
			&qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError},
		)
	})

	t.Run("AEAD integrity limit", func(t *testing.T) {
		require.ErrorIs(t,
			testConnectionUnpackFailureFatal(t, &qerr.TransportError{ErrorCode: qerr.AEADLimitReached}),
			&qerr.TransportError{ErrorCode: qerr.AEADLimitReached},
		)
	})

	t.Run("invalid reserved bits", func(t *testing.T) {
		require.ErrorIs(t,
			testConnectionUnpackFailureFatal(t, wire.ErrInvalidReservedBits),
			&qerr.TransportError{ErrorCode: qerr.ProtocolViolation},
		)
	})
}

func TestConnectionLongHeaderAEADLimitReached(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	cs := mocks.NewMockCryptoSetup(mockCtrl)
	tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptCryptoSetup(cs))
	tc.conn.unpacker = newPacketUnpacker(cs, tc.srcConnID.Len())
	cs.EXPECT().StartHandshake(gomock.Any()).Return(nil)
	cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}).AnyTimes()
	cs.EXPECT().Close().AnyTimes()

	payload := make([]byte, 64)
	header := &wire.ExtendedHeader{
		Header: wire.Header{
			Type:             protocol.PacketTypeHandshake,
			Version:          protocol.Version1,
			DestConnectionID: tc.srcConnID,
			Length:           protocol.ByteCount(3 + len(payload)),
		},
		PacketNumber:    2,
		PacketNumberLen: 3,
	}
	opener := mocks.NewMockLongHeaderOpener(mockCtrl)
	cs.EXPECT().GetHandshakeOpener().Return(opener, nil)
	opener.EXPECT().DecryptHeader(gomock.Any(), gomock.Any(), gomock.Any())
	opener.EXPECT().DecodePacketNumber(protocol.PacketNumber(2), protocol.PacketNumberLen3).Return(2)
	opener.EXPECT().Open(gomock.Any(), gomock.Any(), protocol.PacketNumber(2), gomock.Any()).Return(nil, &qerr.TransportError{ErrorCode: qerr.AEADLimitReached})
	tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any())
	useLifecyclePacketPacker(t, mockCtrl, tc)
	errChan := make(chan error, 1)
	go func() { errChan <- tc.conn.run() }()
	tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any())
	tc.conn.handlePacket(getLongHeaderPacket(t, tc.remoteAddr, header, payload))
	select {
	case err := <-errChan:
		require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.AEADLimitReached})
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func testConnectionUnpackFailureFatal(t *testing.T, unpackErr error) error {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	tc := newServerTestConnection(t,
		mockCtrl,
		nil,
		false,
		connectionOptUnpacker(unpacker),
	)

	tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any())
	unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(protocol.PacketNumber(0), protocol.PacketNumberLen(0), protocol.KeyPhaseBit(0), nil, unpackErr)
	useLifecyclePacketPacker(t, mockCtrl, tc)
	errChan := make(chan error, 1)
	go func() { errChan <- tc.conn.run() }()

	tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any())
	tc.conn.handlePacket(getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, 0x42, nil))

	select {
	case err := <-errChan:
		require.Error(t, err)
		return err
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
	return nil
}

func TestConnectionUnpackFailureDropped(t *testing.T) {
	t.Run("keys dropped", func(t *testing.T) {
		testConnectionUnpackFailureDropped(t, handshake.ErrKeysDropped, qlog.PacketDropKeyUnavailable)
	})

	t.Run("decryption failed", func(t *testing.T) {
		testConnectionUnpackFailureDropped(t, handshake.ErrDecryptionFailed, qlog.PacketDropPayloadDecryptError)
	})

	t.Run("header parse error", func(t *testing.T) {
		testConnectionUnpackFailureDropped(t, &headerParseError{err: assert.AnError}, qlog.PacketDropHeaderParseError)
	})
}

func testConnectionUnpackFailureDropped(t *testing.T, unpackErr error, packetDropReason qlog.PacketDropReason) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		unpacker := NewMockUnpacker(mockCtrl)
		var eventRecorder events.Recorder
		tc := newServerTestConnection(t,
			mockCtrl,
			nil,
			false,
			connectionOptUnpacker(unpacker),
			connectionOptTracer(&eventRecorder),
		)

		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(protocol.PacketNumber(0), protocol.PacketNumberLen(0), protocol.KeyPhaseBit(0), nil, unpackErr)
		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		packet := getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, 0x42, nil)
		tc.conn.handlePacket(packet)
		synctest.Wait()

		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketDropped{
					Header: qlog.PacketHeader{
						PacketType:       qlog.PacketType1RTT,
						DestConnectionID: tc.srcConnID,
						PacketNumber:     protocol.InvalidPacketNumber,
					},
					Raw:     qlog.RawInfo{Length: int(packet.Size())},
					Trigger: packetDropReason,
				},
			},
			eventRecorder.Events(qlog.PacketDropped{}),
		)

		// test teardown
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		tc.conn.destroy(nil)

		synctest.Wait()

		select {
		case <-errChan:
		default:
			t.Fatal("timeout")
		}
	})
}

func TestConnectionMaxUnprocessedPackets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptTracer(&eventRecorder))

		for range protocol.MaxConnUnprocessedPackets {
			// nothing here should block
			tc.conn.handlePacket(lifetimePacket(t, tc, []byte("foobar")))
		}
		tc.conn.handlePacket(lifetimePacket(t, tc, []byte("foobar")))
		t.Cleanup(func() {
			for !tc.conn.receivedPackets.Empty() {
				tc.conn.receivedPackets.PopFront().buffer.Release()
			}
		})

		synctest.Wait()

		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketDropped{
					Raw:     qlog.RawInfo{Length: 6},
					Trigger: qlog.PacketDropDOSPrevention,
				},
			},
			eventRecorder.Events(qlog.PacketDropped{}),
		)
	})
}

func TestConnectionRemoteClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		unpacker := NewMockUnpacker(mockCtrl)
		tc := newServerTestConnection(t,
			mockCtrl,
			nil,
			false,
			connectionOptTracer(&eventRecorder),
			connectionOptUnpacker(unpacker),
		)
		ccf, err := (&wire.ConnectionCloseFrame{
			ErrorCode:    uint64(qerr.StreamLimitError),
			ReasonPhrase: "foobar",
		}).Append(nil, protocol.Version1)
		require.NoError(t, err)
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseBit(0), ccf, nil)

		tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any())

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		p := getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, 1, []byte("encrypted"))
		tc.conn.handlePacket(receivedPacket{data: p.data, buffer: p.buffer, rcvTime: monotime.Now()})

		synctest.Wait()

		expectedErr := &qerr.TransportError{ErrorCode: qerr.StreamLimitError, ErrorMessage: "foobar", Remote: true}
		select {
		case err := <-errChan:
			require.ErrorIs(t, err, expectedErr)
		default:
			t.Fatal("timeout")
		}

		code := expectedErr.ErrorCode
		require.Equal(t,
			[]qlogwriter.Event{
				qlog.ConnectionClosed{
					Initiator:       qlog.InitiatorRemote,
					ConnectionError: &code,
					Reason:          expectedErr.ErrorMessage,
				},
			},
			eventRecorder.Events(qlog.ConnectionClosed{}),
		)
	})
}

func TestConnectionIdleTimeoutDuringHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 7 * time.Second
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newServerTestConnection(t,
			mockCtrl,
			&Config{HandshakeIdleTimeout: timeout},
			false,
			connectionOptTracer(&eventRecorder),
		)
		useLifecyclePacketPacker(t, mockCtrl, tc)
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		start := monotime.Now()
		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, &IdleTimeoutError{})
			require.Equal(t, timeout, monotime.Since(start))
		case <-time.After(timeout + time.Nanosecond):
			t.Fatal("timeout")
		}

		require.Equal(t,
			[]qlogwriter.Event{
				qlog.ConnectionClosed{
					Initiator: qlog.InitiatorLocal,
					Trigger:   qlog.ConnectionCloseTriggerIdleTimeout,
				},
			},
			eventRecorder.Events(qlog.ConnectionClosed{}),
		)
	})
}

// startConnWithBlockedWrite parks the compatibility worker inside its first
// write. The caller releases it after inspecting application and teardown state.
func startConnWithBlockedWrite(t *testing.T, tc *testConnection) (*packetBuffer, <-chan error, func()) {
	t.Helper()
	writeStarted := make(chan struct{})
	holdWrite := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(holdWrite) })

	payload := []byte("in-flight data")
	tc.sendConn.EXPECT().Write(payload, uint16(0), protocol.ECNNon).DoAndReturn(func(b []byte, _ uint16, _ protocol.ECN) error {
		close(writeStarted)
		<-holdWrite
		assert.Equal(t, payload, b)
		return nil
	})
	buffer := getPacketWithContents(payload)
	tc.conn.emission.queue.Send(buffer, 0, protocol.ECNNon, sendMetadata{})
	runErr := make(chan error, 1)
	go func() { runErr <- tc.conn.run() }()
	<-writeStarted
	return buffer, runErr, unblock
}

func TestConnectionDeadlineWithBlockedWriter(t *testing.T) {
	for _, test := range []struct {
		name        string
		established bool
		claimed     bool
		want        error
	}{
		{"idle-claimed", true, true, &IdleTimeoutError{}},
		{"idle-queued", true, false, &IdleTimeoutError{}},
		{"handshake", false, false, &HandshakeTimeoutError{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const timeout = time.Second
				ctrl := gomock.NewController(t)
				tc := newServerTestConnection(t, ctrl, &Config{
					EnableDatagrams: true, HandshakeIdleTimeout: 4 * timeout,
					MaxIdleTimeout: timeout, DisablePathMTUDiscovery: true,
				}, false, connectionOptRTT(time.Millisecond))
				c := tc.conn
				c.installReceivePhase(true)
				if test.established {
					connectionOptHandshakeConfirmed()(c)
					require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
						MaxIdleTimeout: timeout, MaxBidiStreamNum: 1,
					}))
				} else {
					// Absolute handshake expiry in one second, ahead of handshake idle expiry.
					c.creationTime = monotime.Now().Add(-7 * timeout)
				}
				useLifecyclePacketPacker(t, ctrl, tc)

				var releases []bool
				claims := 0
				reservation, ok := newSetupReservation(time.Now().Add(time.Hour), func() bool { return true }, func() { claims++ }, func(transferred bool) { releases = append(releases, transferred) }, true)
				require.True(t, ok && reservation.bind(c))
				if test.established {
					require.True(t, c.completeSetup())
					if test.claimed {
						c.claimSetup()
						require.Equal(t, 1, claims)
					}
				}
				removed := make(map[protocol.ConnectionID]int)
				tc.connRunner.EXPECT().Remove(gomock.Any()).Do(func(id protocol.ConnectionID) { removed[id]++ }).AnyTimes()

				// Sample terminal state at the publication boundary itself. A later
				// synctest.Wait would also let an incorrectly late notification finish.
				cancel := c.ctxCancel
				c.ctxCancel = func(cause error) {
					incoming := c.streamsMap.incomingBidiStreams
					incoming.mutex.RLock()
					streamErr := incoming.closeErr
					incoming.mutex.RUnlock()
					assert.ErrorIs(t, streamErr, test.want)
					select {
					case <-c.datagramQueue.closed:
						assert.ErrorIs(t, c.datagramQueue.closeErr, test.want)
					default:
						t.Error("datagram receive still open at context cancellation")
					}
					cancel(cause)
				}

				buffer, runErr, unblock := startConnWithBlockedWrite(t, tc)
				defer unblock()

				var waits []<-chan error
				park := func(call func() error) {
					result := make(chan error, 1)
					go func() { result <- call() }()
					waits = append(waits, result)
				}
				park(func() error { _, err := c.AcceptStream(context.Background()); return err })
				park(func() error { _, err := c.ReceiveDatagram(context.Background()); return err })
				if test.established {
					stream, err := c.OpenStream()
					require.NoError(t, err)
					park(func() error { _, err := stream.Read(make([]byte, 1)); return err })
					// The peer has given the stream zero send credit.
					park(func() error { _, err := stream.Write(make([]byte, 2*protocol.MaxPacketBufferSize)); return err })
				}
				synctest.Wait()
				for _, result := range waits {
					require.Empty(t, result)
				}

				time.Sleep(timeout)
				synctest.Wait()
				require.ErrorIs(t, context.Cause(c.Context()), test.want)
				select {
				case <-c.PathMTUSettledV1():
				default:
					t.Fatal("connection ended with path MTU discovery still pending")
				}
				phaseErr := make(chan error, 1)
				go func() { _, err := c.OpenReceivePhaseV1(context.Background()); phaseErr <- err }()
				synctest.Wait()
				require.Len(t, phaseErr, 1)
				require.ErrorIs(t, <-phaseErr, test.want)
				for _, result := range waits {
					require.Len(t, result, 1)
					require.ErrorIs(t, <-result, test.want)
				}

				if test.established {
					c.claimSetup()
					if !test.claimed {
						require.Zero(t, claims, "a timed-out queued connection cannot claim capacity")
					}
					require.ErrorIs(t, c.TransferSetupReservationV1(), errSetupReservationEnded)
				}
				// A later destroy joins physical teardown even though the public context is done.
				destroyed := make(chan struct{}, 1)
				go func() { c.destroy(errors.New("later shutdown")); destroyed <- struct{}{} }()
				synctest.Wait()
				require.Empty(t, destroyed)
				require.Empty(t, runErr)
				require.Empty(t, removed)
				require.Empty(t, releases)
				require.Positive(t, buffer.refCount)

				unblock()
				require.ErrorIs(t, <-runErr, test.want)
				<-destroyed
				require.Equal(t, 1, removed[tc.srcConnID])
				require.Equal(t, []bool{false}, releases)
			})
		})
	}
}

func TestListenerCloseJoinsTimedOutHandshake(t *testing.T) {
	for _, mode := range []string{"Listen", "ListenEarly"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, socket, closeNetwork := newSimnetLink(t, time.Millisecond)
				defer closeNetwork()
				tr := &Transport{Conn: socket}
				defer tr.Close()
				var server *baseServer
				var closeListener func() error
				if mode == "ListenEarly" {
					ln, err := tr.ListenEarly(testdata.GetTLSConfig(), nil)
					require.NoError(t, err)
					server, closeListener = ln.baseServer, ln.Close
				} else {
					ln, err := tr.Listen(testdata.GetTLSConfig(), nil)
					require.NoError(t, err)
					server, closeListener = ln.baseServer, ln.Close
				}

				// Attach a pending handshake to the same wait group used on admission.
				ctrl := gomock.NewController(t)
				tc := newServerTestConnection(t, ctrl, &Config{HandshakeIdleTimeout: 4 * time.Second}, false)
				tc.conn.creationTime = monotime.Now().Add(-7 * time.Second)
				useLifecyclePacketPacker(t, ctrl, tc)
				require.True(t, server.tr.Add(tc.srcConnID, tc.conn))
				tc.connRunner.EXPECT().Remove(gomock.Any()).Do(server.tr.Remove).AnyTimes()
				var releases int
				r, ok := newSetupReservation(time.Now().Add(time.Hour), func() bool { return true }, func() {}, func(bool) { releases++ }, true)
				require.True(t, ok && r.bind(tc.conn))
				server.handshakingCount.Go(func() { server.handleNewConn(&wrappedConn{Conn: tc.conn}) })
				_, stopped, release := startConnWithBlockedWrite(t, tc)
				defer release()

				<-tc.conn.Context().Done()
				require.ErrorIs(t, context.Cause(tc.conn.Context()), &HandshakeTimeoutError{})
				synctest.Wait()
				closed := make(chan error, 1)
				go func() { closed <- closeListener() }()
				synctest.Wait()
				require.Empty(t, closed, "listener shutdown must join the pending handshake")
				_, found := server.tr.Get(tc.srcConnID)
				require.True(t, found)
				require.Zero(t, releases)

				release()
				require.NoError(t, <-closed)
				_, found = server.tr.Get(tc.srcConnID)
				require.False(t, found)
				require.Equal(t, 1, releases)
				require.ErrorIs(t, <-stopped, &HandshakeTimeoutError{})
			})
		})
	}
}

func TestConnectionHandshakeIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newServerTestConnection(t,
			mockCtrl,
			&Config{HandshakeIdleTimeout: 7 * time.Second},
			false,
			connectionOptTracer(&eventRecorder),
			func(c *Conn) { c.creationTime = monotime.Now().Add(-20 * time.Second) },
		)
		useLifecyclePacketPacker(t, mockCtrl, tc)
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, &HandshakeTimeoutError{})
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}

		require.Equal(t,
			[]qlogwriter.Event{
				qlog.ConnectionClosed{
					Initiator: qlog.InitiatorLocal,
					Trigger:   qlog.ConnectionCloseTriggerIdleTimeout,
				},
			},
			eventRecorder.Events(qlog.ConnectionClosed{}),
		)
	})
}

func TestConnectionTransportParameters(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	var eventRecorder events.Recorder
	connFC := newConnectionFlowController(0, 0, nil, utils.NewRTTStats(), utils.DefaultLogger)
	require.Zero(t, connFC.SendWindowSize())
	tc := newServerTestConnection(t,
		mockCtrl,
		nil,
		false,
		connectionOptTracer(&eventRecorder),
		connectionOptConnFlowController(connFC),
	)
	_, err := tc.conn.OpenStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})
	_, err = tc.conn.OpenUniStream()
	require.ErrorIs(t, err, &StreamLimitReachedError{})
	params := &wire.TransportParameters{
		MaxIdleTimeout:                90 * time.Second,
		InitialMaxStreamDataBidiLocal: 0x5000,
		InitialMaxData:                1337,
		ActiveConnectionIDLimit:       3,
		// marshaling always sets it to this value
		MaxUDPPayloadSize:               protocol.MaxPacketBufferSize,
		OriginalDestinationConnectionID: tc.destConnID,
		MaxBidiStreamNum:                1,
		MaxUniStreamNum:                 1,
		VersionInformation: wire.VersionInformation{
			ChosenVersion:     protocol.Version1,
			AvailableVersions: []protocol.Version{protocol.Version1},
		},
	}
	require.NoError(t, tc.conn.handleTransportParameters(params))
	require.Equal(t, protocol.ByteCount(1337), connFC.SendWindowSize())
	_, err = tc.conn.OpenStream()
	require.NoError(t, err)
	_, err = tc.conn.OpenUniStream()
	require.NoError(t, err)

	require.Equal(t,
		[]qlogwriter.Event{
			qlog.ParametersSet{
				Initiator:                     qlog.InitiatorRemote,
				MaxIdleTimeout:                90 * time.Second,
				InitialMaxStreamDataBidiLocal: 0x5000,
				InitialMaxData:                1337,
				ActiveConnectionIDLimit:       3,
				// marshaling always sets it to this value
				MaxUDPPayloadSize:               protocol.MaxPacketBufferSize,
				OriginalDestinationConnectionID: tc.destConnID,
				InitialMaxStreamsBidi:           1,
				InitialMaxStreamsUni:            1,
				VersionInformation: &qlog.VersionInformationParameter{
					ChosenVersion:     protocol.Version1,
					AvailableVersions: []qlog.Version{protocol.Version1},
				},
			},
		},
		eventRecorder.Events(qlog.ParametersSet{}),
	)
}

func TestConnectionHandleMaxStreamsFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		connFC := newConnectionFlowController(0, 0, nil, utils.NewRTTStats(), utils.DefaultLogger)
		tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptConnFlowController(connFC))
		tc.conn.handleTransportParameters(&wire.TransportParameters{})

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		uniStreamChan := make(chan error)
		go func() {
			_, err := tc.conn.OpenUniStreamSync(ctx)
			uniStreamChan <- err
		}()
		bidiStreamChan := make(chan error)
		go func() {
			_, err := tc.conn.OpenStreamSync(ctx)
			bidiStreamChan <- err
		}()

		synctest.Wait()
		select {
		case <-uniStreamChan:
			t.Fatal("uni stream should be blocked")
		case <-bidiStreamChan:
			t.Fatal("bidi stream should be blocked")
		default:
		}

		// MAX_STREAMS frame for bidirectional stream
		_, err := tc.conn.handleFrame(
			&wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: 10},
			protocol.Encryption1RTT,
			protocol.ConnectionID{},
			monotime.Now(),
		)
		require.NoError(t, err)

		synctest.Wait()

		select {
		case <-uniStreamChan:
			t.Fatal("uni stream should be blocked")
		default:
		}
		select {
		case err := <-bidiStreamChan:
			require.NoError(t, err)
		default:
			t.Fatal("bidi stream should be unblocked")
		}

		// MAX_STREAMS frame for bidirectional stream
		_, err = tc.conn.handleFrame(
			&wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 10},
			protocol.Encryption1RTT,
			protocol.ConnectionID{},
			monotime.Now(),
		)
		require.NoError(t, err)

		synctest.Wait()
		select {
		case err := <-uniStreamChan:
			require.NoError(t, err)
		default:
			t.Fatal("timeout")
		}
	})
}

func TestConnectionTransportParameterValidationFailureServer(t *testing.T) {
	tc := newServerTestConnection(t, nil, nil, false)
	err := tc.conn.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID: protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
	})
	assert.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.TransportParameterError})
	assert.ErrorContains(t, err, "expected initial_source_connection_id to equal")
}

func TestConnectionTransportParameterValidationFailureClient(t *testing.T) {
	t.Run("initial_source_connection_id", func(t *testing.T) {
		tc := newClientTestConnection(t, nil, nil, false)
		err := tc.conn.handleTransportParameters(&wire.TransportParameters{
			InitialSourceConnectionID: protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		})
		assert.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.TransportParameterError})
		assert.ErrorContains(t, err, "expected initial_source_connection_id to equal")
	})

	t.Run("original_destination_connection_id", func(t *testing.T) {
		tc := newClientTestConnection(t, nil, nil, false)
		err := tc.conn.handleTransportParameters(&wire.TransportParameters{
			InitialSourceConnectionID:       tc.destConnID,
			OriginalDestinationConnectionID: protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		})
		assert.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.TransportParameterError})
		assert.ErrorContains(t, err, "expected original_destination_connection_id to equal")
	})

	t.Run("retry_source_connection_id if no retry", func(t *testing.T) {
		tc := newClientTestConnection(t, nil, nil, false)
		rcid := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
		params := &wire.TransportParameters{
			InitialSourceConnectionID:       tc.destConnID,
			OriginalDestinationConnectionID: tc.destConnID,
			RetrySourceConnectionID:         &rcid,
		}
		err := tc.conn.handleTransportParameters(params)
		assert.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.TransportParameterError})
		assert.ErrorContains(t, err, "received retry_source_connection_id, although no Retry was performed")
	})

	t.Run("retry_source_connection_id missing", func(t *testing.T) {
		tc := newClientTestConnection(t,
			nil,
			nil,
			false,
			connectionOptRetrySrcConnID(protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef})),
		)
		params := &wire.TransportParameters{
			InitialSourceConnectionID:       tc.destConnID,
			OriginalDestinationConnectionID: tc.destConnID,
		}
		err := tc.conn.handleTransportParameters(params)
		assert.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.TransportParameterError})
		assert.ErrorContains(t, err, "missing retry_source_connection_id")
	})

	t.Run("retry_source_connection_id incorrect", func(t *testing.T) {
		tc := newClientTestConnection(t,
			nil,
			nil,
			false,
			connectionOptRetrySrcConnID(protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef})),
		)
		wrongCID := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
		params := &wire.TransportParameters{
			InitialSourceConnectionID:       tc.destConnID,
			OriginalDestinationConnectionID: tc.destConnID,
			RetrySourceConnectionID:         &wrongCID,
		}
		err := tc.conn.handleTransportParameters(params)
		assert.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.TransportParameterError})
		assert.ErrorContains(t, err, "expected retry_source_connection_id to equal")
	})
}

func TestConnectionVersionInformationSent(t *testing.T) {
	t.Run("server advertises listener versions", func(t *testing.T) {
		var recorder events.Recorder
		_ = newServerTestConnection(t,
			nil,
			&Config{
				Versions:                []Version{Version2, Version1},
				DisablePathMTUDiscovery: true,
				Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
					return &events.Trace{Recorder: &recorder}
				},
			},
			false,
		)
		logged := recorder.Events(qlog.ParametersSet{})
		require.Len(t, logged, 1)
		require.Equal(t, &qlog.VersionInformationParameter{
			ChosenVersion:     Version1,
			AvailableVersions: []Version{Version2, Version1},
		}, logged[0].(qlog.ParametersSet).VersionInformation)
	})

	t.Run("client advertises only its chosen version", func(t *testing.T) {
		var recorder events.Recorder
		_ = newClientTestConnection(t,
			nil,
			&Config{
				Versions:                []Version{Version1, Version2},
				DisablePathMTUDiscovery: true,
				Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
					return &events.Trace{Recorder: &recorder}
				},
			},
			false,
		)
		logged := recorder.Events(qlog.ParametersSet{})
		require.Len(t, logged, 1)
		require.Equal(t, &qlog.VersionInformationParameter{
			ChosenVersion:     Version1,
			AvailableVersions: []Version{Version1},
		}, logged[0].(qlog.ParametersSet).VersionInformation)
	})
}

func TestConnectionVersionInformationServer(t *testing.T) {
	vnErr := &TransportError{ErrorCode: VersionNegotiationErrorErrorCode}
	t.Run("absent", func(t *testing.T) {
		tc := newServerTestConnection(t, nil, nil, false)
		require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{}))
	})
	t.Run("matching", func(t *testing.T) {
		tc := newServerTestConnection(t, nil, nil, false)
		require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
			VersionInformation: wire.VersionInformation{
				ChosenVersion:     protocol.Version1,
				AvailableVersions: []protocol.Version{protocol.Version1},
			},
		}))
	})
	t.Run("chosen version mismatch", func(t *testing.T) {
		tc := newServerTestConnection(t, nil, nil, false)
		err := tc.conn.handleTransportParameters(&wire.TransportParameters{
			VersionInformation: wire.VersionInformation{ChosenVersion: protocol.Version2},
		})
		require.ErrorIs(t, err, vnErr)
	})
}

func TestConnectionVersionInformationClient(t *testing.T) {
	v1 := protocol.Version1
	v2 := protocol.Version2
	vnErr := &TransportError{ErrorCode: VersionNegotiationErrorErrorCode}

	t.Run("after version negotiation", func(t *testing.T) {
		// the client offered v1 and switched to v2 after Version Negotiation
		handle := func(chosen protocol.Version, available []protocol.Version) error {
			tc := newClientTestConnection(t,
				nil,
				&Config{Versions: []Version{v1, v2}, DisablePathMTUDiscovery: true},
				false,
				func(c *Conn) {
					c.version = v2
					c.versionNegotiated = true
				},
			)
			return tc.conn.handleTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       tc.destConnID,
				OriginalDestinationConnectionID: tc.destConnID,
				VersionInformation: wire.VersionInformation{
					ChosenVersion:     chosen,
					AvailableVersions: available,
				},
			})
		}
		require.NoError(t, handle(0, nil)) // older servers don't send version_information
		backing := []protocol.Version{v2, 0xdeadbeef}
		require.NoError(t, handle(v2, backing[:1]))
		require.Equal(t, protocol.Version(0xdeadbeef), backing[1], "must not mutate available_versions backing array")
		require.ErrorIs(t, handle(v1, []protocol.Version{v2}), vnErr)     // chosen version mismatch
		require.ErrorIs(t, handle(v2, nil), vnErr)                        // no available versions
		require.ErrorIs(t, handle(v2, []protocol.Version{v1, v2}), vnErr) // downgrade: the client would have selected v1
	})

	t.Run("without version negotiation", func(t *testing.T) {
		handle := func(chosen protocol.Version, available []protocol.Version) error {
			tc := newClientTestConnection(t,
				nil,
				&Config{Versions: []Version{v1, v2}, DisablePathMTUDiscovery: true},
				false,
			)
			return tc.conn.handleTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       tc.destConnID,
				OriginalDestinationConnectionID: tc.destConnID,
				VersionInformation: wire.VersionInformation{
					ChosenVersion:     chosen,
					AvailableVersions: available,
				},
			})
		}
		require.NoError(t, handle(v1, nil))
		require.NoError(t, handle(v1, []protocol.Version{v2, v1}))
		require.ErrorIs(t, handle(v2, []protocol.Version{v2}), vnErr) // chosen version mismatch
	})

	t.Run("large available_versions downgrade close packs within initial packet size", func(t *testing.T) {
		available := make([]protocol.Version, 0, 142)
		available = append(available, v1, v2)
		for i := range 140 {
			available = append(available, protocol.Version(0x10000+i))
		}
		mockCtrl := gomock.NewController(t)
		tc := newClientTestConnection(t,
			mockCtrl,
			&Config{Versions: []Version{v1, v2}, DisablePathMTUDiscovery: true},
			false,
			func(c *Conn) {
				c.version = v2
				c.versionNegotiated = true
			},
		)
		raw := (&wire.TransportParameters{
			ActiveConnectionIDLimit:         protocol.DefaultActiveConnectionIDLimit,
			InitialSourceConnectionID:       tc.destConnID,
			OriginalDestinationConnectionID: tc.destConnID,
			VersionInformation: wire.VersionInformation{
				ChosenVersion:     v2,
				AvailableVersions: available,
			},
		}).Marshal(protocol.PerspectiveServer)
		var parsed wire.TransportParameters
		require.NoError(t, parsed.Unmarshal(raw, protocol.PerspectiveServer))

		err := tc.conn.handleTransportParameters(&parsed)
		transportErr, ok := errors.AsType[*qerr.TransportError](err)
		require.True(t, ok)
		require.Equal(t, qerr.VersionNegotiationErrorErrorCode, transportErr.ErrorCode)

		tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
		tp.sealingManager.EXPECT().GetInitialSealer().Return(newTestLongHeaderSealer(), nil)
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newTestLongHeaderSealer(), nil)
		tp.sealingManager.EXPECT().Get0RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(1))
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(2), protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionHandshake).Return(protocol.PacketNumber(2))

		p, err := tp.packer.PackConnectionClose(transportErr, protocol.InitialPacketSize, v2)
		require.NoError(t, err)
		require.LessOrEqual(t, p.buffer.Len(), protocol.ByteCount(protocol.InitialPacketSize))
		require.Len(t, p.longHdrPackets, 2)
		for _, pkt := range p.longHdrPackets {
			require.Len(t, pkt.frames, 1)
			ccf, ok := pkt.frames[0].Frame.(*wire.ConnectionCloseFrame)
			require.True(t, ok)
			require.False(t, ccf.IsApplicationError)
			require.Equal(t, uint64(qerr.VersionNegotiationErrorErrorCode), ccf.ErrorCode)
		}
	})
}

func TestConnectionHandshakeServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		cs := mocks.NewMockCryptoSetup(mockCtrl)
		unpacker := NewMockUnpacker(mockCtrl)
		tc := newServerTestConnection(
			t,
			mockCtrl,
			nil,
			false,
			connectionOptCryptoSetup(cs),
			connectionOptUnpacker(unpacker),
		)

		useLifecyclePacketPacker(t, mockCtrl, tc)
		var output [][]byte
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(data []byte, _ uint16, _ protocol.ECN) error {
			output = append(output, bytes.Clone(data))
			return nil
		}).AnyTimes()

		// the state transition is driven by processing of a CRYPTO frame
		hdr := &wire.ExtendedHeader{
			Header:          wire.Header{Type: protocol.PacketTypeHandshake, Version: protocol.Version1},
			PacketNumberLen: protocol.PacketNumberLen2,
		}
		data, err := (&wire.CryptoFrame{Data: []byte("foobar")}).Append(nil, protocol.Version1)
		require.NoError(t, err)

		cs.EXPECT().DiscardInitialKeys().Times(2)
		gomock.InOrder(
			cs.EXPECT().StartHandshake(gomock.Any()),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}),
			unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(
				&unpackedPacket{hdr: hdr, encryptionLevel: protocol.EncryptionHandshake, data: data}, nil,
			),
			cs.EXPECT().HandleMessage([]byte("foobar"), protocol.EncryptionHandshake),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventHandshakeComplete}),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}),
			cs.EXPECT().SetHandshakeConfirmed(),
			cs.EXPECT().GetSessionTicket().Return([]byte("session ticket"), nil),
		)

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()
		p := getLongHeaderPacket(t, tc.remoteAddr, hdr, nil)
		tc.conn.handlePacket(receivedPacket{data: p.data, buffer: p.buffer, rcvTime: monotime.Now()})

		select {
		case <-tc.conn.HandshakeComplete():
		case <-tc.conn.Context().Done():
			t.Fatal("connection context done")
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}

		var foundSessionTicket, foundHandshakeDone, foundNewToken bool
		synctest.Wait()
		require.True(t, tc.conn.handshakeConfirmed)
		require.NotEmpty(t, output)
		parser := wire.NewFrameParser(false, false, false)
		for _, packet := range output {
			_, packet = parsePacket(t, packet)
			if len(packet) == 0 {
				continue
			}
			n, _, _, _, err := wire.ParseShortHeader(packet, tc.conn.connIDManager.Get().Len())
			require.NoError(t, err)
			payload := packet[n : len(packet)-7] // transparent sealer's authentication tag
			for len(payload) > 0 {
				typ, n, err := parser.ParseType(payload, protocol.Encryption1RTT)
				require.NoError(t, err)
				payload = payload[n:]
				if typ == 0 {
					continue
				}
				frame, n, err := parser.ParseLessCommonFrame(typ, payload, protocol.Version1)
				require.NoError(t, err)
				payload = payload[n:]
				switch f := frame.(type) {
				case *wire.CryptoFrame:
					assert.Equal(t, []byte("session ticket"), f.Data)
					foundSessionTicket = true
				case *wire.HandshakeDoneFrame:
					foundHandshakeDone = true
				case *wire.NewTokenFrame:
					assert.NotEmpty(t, f.Token)
					foundNewToken = true
				}
			}
		}
		assert.True(t, foundSessionTicket)
		assert.True(t, foundHandshakeDone)
		assert.True(t, foundNewToken)

		// test teardown
		cs.EXPECT().Close()
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		tc.conn.destroy(nil)
		select {
		case err := <-errChan:
			require.NoError(t, err)
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}
	})
}

func TestConnectionPostHandshakeCryptoAscendingOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		cs := mocks.NewMockCryptoSetup(mockCtrl)
		unpacker := NewMockUnpacker(mockCtrl)
		tc := newServerTestConnection(
			t,
			mockCtrl,
			nil,
			false,
			connectionOptCryptoSetup(cs),
			connectionOptUnpacker(unpacker),
		)

		useLifecyclePacketPacker(t, mockCtrl, tc)
		var (
			outputMu sync.Mutex
			output   [][]byte
		)
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(data []byte, _ uint16, _ protocol.ECN) error {
			outputMu.Lock()
			output = append(output, bytes.Clone(data))
			outputMu.Unlock()
			return nil
		}).AnyTimes()

		ticket := make([]byte, 24*1024)
		for i := range ticket {
			ticket[i] = byte(i*17 + 3)
		}
		followUp := make([]byte, 3500)
		for i := range followUp {
			followUp[i] = byte(i*29 + 5)
		}

		hdr := &wire.ExtendedHeader{
			Header:          wire.Header{Type: protocol.PacketTypeHandshake, Version: protocol.Version1},
			PacketNumberLen: protocol.PacketNumberLen2,
		}
		handshakeCrypto, err := (&wire.CryptoFrame{Data: []byte("foobar")}).Append(nil, protocol.Version1)
		require.NoError(t, err)

		cs.EXPECT().DiscardInitialKeys().Times(2)
		cs.EXPECT().Set1RTTAcked(gomock.Any(), gomock.Any()).AnyTimes()
		gomock.InOrder(
			cs.EXPECT().StartHandshake(gomock.Any()),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}),
			unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(
				&unpackedPacket{hdr: hdr, encryptionLevel: protocol.EncryptionHandshake, data: handshakeCrypto}, nil,
			),
			cs.EXPECT().HandleMessage([]byte("foobar"), protocol.EncryptionHandshake),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventHandshakeComplete}),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}),
			cs.EXPECT().SetHandshakeConfirmed(),
			cs.EXPECT().GetSessionTicket().Return(ticket, nil),
		)

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()
		defer func() {
			cs.EXPECT().Close().AnyTimes()
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			select {
			case err := <-errChan:
				require.NoError(t, err)
			case <-time.After(time.Second):
				t.Fatal("timeout")
			}
		}()

		p := getLongHeaderPacket(t, tc.remoteAddr, hdr, nil)
		tc.conn.handlePacket(receivedPacket{data: p.data, buffer: p.buffer, rcvTime: monotime.Now()})

		select {
		case <-tc.conn.HandshakeComplete():
		case <-tc.conn.Context().Done():
			t.Fatal("connection context done")
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}

		connIDLen := tc.conn.connIDManager.Get().Len()
		var (
			parsedIdx        int
			expectedOffset   protocol.ByteCount
			reconstructed    []byte
			firstPktHadDone  bool
			firstPktHadToken bool
			emittedPNs       []protocol.PacketNumber
			firstShortSeen   bool
		)

		drainPackets := func() {
			t.Helper()
			synctest.Wait()
			outputMu.Lock()
			pkts := output[parsedIdx:]
			parsedIdx = len(output)
			outputMu.Unlock()
			for _, raw := range pkts {
				_, short := parsePacket(t, raw)
				if len(short) == 0 {
					continue
				}
				hdrLen, pn, _, _, err := wire.ParseShortHeader(short, connIDLen)
				require.NoError(t, err)
				emittedPNs = append(emittedPNs, pn)
				wireFrames := parseSerializedPayloadFrames(t, short[hdrLen:len(short)-7], protocol.Encryption1RTT)
				for _, wf := range wireFrames {
					switch f := wf.(type) {
					case *wire.CryptoFrame:
						require.Equal(t, expectedOffset, f.Offset, "emitted 1-RTT CRYPTO frames must have strictly ascending contiguous offsets")
						require.LessOrEqual(t, f.Length(protocol.Version1), protocol.ByteCount(protocol.MaxPostHandshakeCryptoFrameSize))
						expectedOffset += protocol.ByteCount(len(f.Data))
						reconstructed = append(reconstructed, f.Data...)
					case *wire.HandshakeDoneFrame:
						if !firstShortSeen {
							firstPktHadDone = true
						}
					case *wire.NewTokenFrame:
						if !firstShortSeen {
							firstPktHadToken = true
						}
					}
				}
				firstShortSeen = true
			}
		}

		// Build descending ACK ranges covering only observed packet numbers so
		// intentional packet-number skips are never acknowledged.
		coalesceAckRanges := func(pns []protocol.PacketNumber) []wire.AckRange {
			var ranges []wire.AckRange
			for i := len(pns) - 1; i >= 0; i-- {
				hi := pns[i]
				lo := hi
				for i > 0 && pns[i-1] == lo-1 {
					i--
					lo = pns[i]
				}
				ranges = append(ranges, wire.AckRange{Smallest: lo, Largest: hi})
			}
			return ranges
		}

		var nextAckPN protocol.PacketNumber
		ackEmitted := func() {
			t.Helper()
			if len(emittedPNs) == 0 {
				return
			}
			pn := nextAckPN
			nextAckPN++
			ackPayload, err := (&wire.AckFrame{
				AckRanges: coalesceAckRanges(emittedPNs),
			}).Append(nil, protocol.Version1)
			require.NoError(t, err)
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				pn, protocol.PacketNumberLen2, protocol.KeyPhaseZero, ackPayload, nil,
			)
			shortRaw, err := wire.AppendShortHeader(nil, tc.srcConnID, pn, protocol.PacketNumberLen2, protocol.KeyPhaseZero)
			require.NoError(t, err)
			buf := getPacketBuffer()
			buf.Data = append(buf.Data, shortRaw...)
			buf.Data = append(buf.Data, make([]byte, 16)...)
			tc.conn.handlePacket(receivedPacket{remoteAddr: tc.remoteAddr, data: buf.Data, buffer: buf, rcvTime: monotime.Now()})
		}

		// Drain the entire 24 KiB ticket across congestion and pacing flights with no application traffic.
		for range 10 {
			drainPackets()
			if len(reconstructed) == len(ticket) {
				break
			}
			time.Sleep(10 * time.Millisecond)
			ackEmitted()
		}
		require.True(t, firstPktHadDone, "HANDSHAKE_DONE must be sent in the first 1-RTT packet")
		require.True(t, firstPktHadToken, "NEW_TOKEN must be sent in the first 1-RTT packet")
		require.Equal(t, ticket, reconstructed)

		// Wait for the final ACK to be processed before writing follow-up 1-RTT CRYPTO data
		// so the write cannot race with Conn.run checking HasData(Encryption1RTT).
		time.Sleep(10 * time.Millisecond)
		ackEmitted()
		synctest.Wait()
		require.NoError(t, tc.conn.cryptoStreamManager.Write(protocol.Encryption1RTT, followUp))
		tc.conn.scheduleSending()
		for range 10 {
			drainPackets()
			if len(reconstructed) == len(ticket)+len(followUp) {
				break
			}
			time.Sleep(10 * time.Millisecond)
			ackEmitted()
		}
		require.Equal(t, append(bytes.Clone(ticket), followUp...), reconstructed)
	})
}

func TestConnectionFinishesCryptoStreamWhenReadKeysBecomeAvailable(t *testing.T) {
	for _, test := range []struct {
		event    handshake.EventKind
		previous protocol.EncryptionLevel
	}{
		{handshake.EventReceivedHandshakeReadKeys, protocol.EncryptionInitial},
		{handshake.EventReceived1RTTReadKeys, protocol.EncryptionHandshake},
	} {
		t.Run(test.event.String(), func(t *testing.T) {
			mockCtrl := gomock.NewController(t)
			cs := mocks.NewMockCryptoSetup(mockCtrl)
			tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptCryptoSetup(cs))
			require.NoError(t, tc.conn.cryptoStreamManager.HandleCryptoFrame(
				&wire.CryptoFrame{Offset: 1, Data: []byte("foo")},
				test.previous,
			))

			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: test.event})
			err := tc.conn.handleHandshakeEvents(monotime.Now())
			require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
			require.ErrorContains(t, err, "encryption level changed, but crypto stream has more data to read")
		})
	}
}

func TestConnectionHandshakeClient(t *testing.T) {
	t.Run("without preferred address", func(t *testing.T) {
		testConnectionHandshakeClient(t, false)
	})
	t.Run("with preferred address", func(t *testing.T) {
		testConnectionHandshakeClient(t, true)
	})
}

func testConnectionHandshakeClient(t *testing.T, usePreferredAddress bool) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		cs := mocks.NewMockCryptoSetup(mockCtrl)
		unpacker := NewMockUnpacker(mockCtrl)
		tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptCryptoSetup(cs), connectionOptUnpacker(unpacker))
		useLifecyclePacketPacker(t, mockCtrl, tc)
		tc.conn.cryptoStreamManager.handshakeStream.Write([]byte("client handshake flight"))
		written := make(chan []byte, 1)
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(data []byte, _ uint16, _ protocol.ECN) error {
			select {
			case written <- bytes.Clone(data):
			default:
			}
			return nil
		}).AnyTimes()

		// the state transition is driven by processing of a CRYPTO frame
		hdr := &wire.ExtendedHeader{
			Header:          wire.Header{Type: protocol.PacketTypeHandshake, Version: protocol.Version1},
			PacketNumberLen: protocol.PacketNumberLen2,
		}
		data, err := (&wire.CryptoFrame{Data: []byte("foobar")}).Append(nil, protocol.Version1)
		require.NoError(t, err)

		tp := &wire.TransportParameters{
			OriginalDestinationConnectionID: tc.destConnID,
			MaxIdleTimeout:                  time.Hour,
		}
		preferredAddressConnID := protocol.ParseConnectionID([]byte{10, 8, 6, 4})
		preferredAddressResetToken := protocol.StatelessResetToken{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
		if usePreferredAddress {
			tp.PreferredAddress = &wire.PreferredAddress{
				IPv4:                netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 42),
				IPv6:                netip.AddrPortFrom(netip.AddrFrom16([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}), 13),
				ConnectionID:        preferredAddressConnID,
				StatelessResetToken: preferredAddressResetToken,
			}
		}

		gomock.InOrder(
			cs.EXPECT().StartHandshake(gomock.Any()),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}),
			// initial keys are dropped when the first handshake packet is sent
			cs.EXPECT().DiscardInitialKeys(),
			// no more data to send
			unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(
				&unpackedPacket{hdr: hdr, encryptionLevel: protocol.EncryptionHandshake, data: data}, nil,
			),
			cs.EXPECT().HandleMessage([]byte("foobar"), protocol.EncryptionHandshake),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventReceivedTransportParameters, TransportParameters: tp}),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventHandshakeComplete}),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}),
		)

		if usePreferredAddress {
			tc.connRunner.EXPECT().AddResetToken(preferredAddressResetToken, gomock.Any())
		}
		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		select {
		case packet := <-written:
			hdrs, _ := parsePacket(t, packet)
			require.Len(t, hdrs, 1)
			require.Equal(t, protocol.PacketTypeHandshake, hdrs[0].Type)
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}

		p := getLongHeaderPacket(t, tc.remoteAddr, hdr, nil)
		tc.conn.handlePacket(receivedPacket{data: p.data, buffer: p.buffer, rcvTime: monotime.Now()})

		select {
		case <-tc.conn.HandshakeComplete():
		case <-tc.conn.Context().Done():
			t.Fatal("connection context done")
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}

		synctest.Wait()
		require.True(t, mockCtrl.Satisfied())
		require.True(t, tc.conn.droppedInitialKeys)
		require.False(t, tc.conn.handshakeConfirmed)
		// the handshake isn't confirmed until we receive a HANDSHAKE_DONE frame from the server

		data, err = (&wire.HandshakeDoneFrame{}).Append(nil, protocol.Version1)
		require.NoError(t, err)
		gomock.InOrder(
			unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(
				&unpackedPacket{hdr: hdr, encryptionLevel: protocol.Encryption1RTT, data: data}, nil,
			),
			cs.EXPECT().DiscardInitialKeys(),
			cs.EXPECT().SetHandshakeConfirmed(),
		)
		p = getLongHeaderPacket(t, tc.remoteAddr, hdr, nil)
		tc.conn.handlePacket(receivedPacket{data: p.data, buffer: p.buffer, rcvTime: monotime.Now()})

		synctest.Wait()
		require.True(t, tc.conn.handshakeConfirmed)

		nextConnID := tc.conn.connIDManager.Get()
		if usePreferredAddress {
			require.Equal(t, preferredAddressConnID, nextConnID)
		}

		// test teardown
		cs.EXPECT().Close()
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		if usePreferredAddress {
			tc.connRunner.EXPECT().RemoveResetToken(preferredAddressResetToken)
		}
		tc.conn.destroy(nil)
		select {
		case err := <-errChan:
			require.NoError(t, err)
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}
	})
}

func TestConnection0RTTTransportParameters(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	cs := mocks.NewMockCryptoSetup(mockCtrl)
	unpacker := NewMockUnpacker(mockCtrl)
	tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptCryptoSetup(cs), connectionOptUnpacker(unpacker))
	useLifecyclePacketPacker(t, mockCtrl, tc)
	tc.conn.cryptoStreamManager.handshakeStream.Write([]byte("client handshake flight"))
	written := make(chan []byte, 1)
	tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(data []byte, _ uint16, _ protocol.ECN) error {
		select {
		case written <- bytes.Clone(data):
		default:
		}
		return nil
	}).AnyTimes()

	// the state transition is driven by processing of a CRYPTO frame
	hdr := &wire.ExtendedHeader{
		Header:          wire.Header{Type: protocol.PacketTypeHandshake, Version: protocol.Version1},
		PacketNumberLen: protocol.PacketNumberLen2,
	}
	data, err := (&wire.CryptoFrame{Data: []byte("foobar")}).Append(nil, protocol.Version1)
	require.NoError(t, err)

	restored := &wire.TransportParameters{
		ActiveConnectionIDLimit:        3,
		InitialMaxData:                 0x5000,
		InitialMaxStreamDataBidiLocal:  0x5000,
		InitialMaxStreamDataBidiRemote: 1000,
		InitialMaxStreamDataUni:        1000,
		MaxBidiStreamNum:               500,
		MaxUniStreamNum:                500,
	}
	new := *restored
	new.MaxBidiStreamNum-- // the server is not allowed to reduce the limit
	new.OriginalDestinationConnectionID = tc.destConnID

	gomock.InOrder(
		cs.EXPECT().StartHandshake(gomock.Any()),
		cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventRestoredTransportParameters, TransportParameters: restored}),
		cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}),
		// initial keys are dropped when the first handshake packet is sent
		cs.EXPECT().DiscardInitialKeys(),
		// no more data to send
		unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(
			&unpackedPacket{hdr: hdr, encryptionLevel: protocol.EncryptionHandshake, data: data}, nil,
		),
		cs.EXPECT().HandleMessage([]byte("foobar"), protocol.EncryptionHandshake),
		cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventReceivedTransportParameters, TransportParameters: &new}),
		cs.EXPECT().ConnectionState().Return(handshake.ConnectionState{Used0RTT: true}),
		// cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}),
		cs.EXPECT().Close(),
	)
	tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any())

	errChan := make(chan error, 1)
	go func() { errChan <- tc.conn.run() }()

	select {
	case packet := <-written:
		hdrs, _ := parsePacket(t, packet)
		require.Len(t, hdrs, 1)
		require.Equal(t, protocol.PacketTypeHandshake, hdrs[0].Type)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	p := getLongHeaderPacket(t, tc.remoteAddr, hdr, nil)
	tc.conn.handlePacket(receivedPacket{data: p.data, buffer: p.buffer, rcvTime: monotime.Now()})

	select {
	case err := <-errChan:
		require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
		require.ErrorContains(t, err, "server sent reduced limits after accepting 0-RTT data")
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestConnectionReceivePrioritization(t *testing.T) {
	for _, handshakeComplete := range []bool{true, false} {
		t.Run(fmt.Sprintf("handshake complete: %t", handshakeComplete), func(t *testing.T) {
			events := testConnectionReceivePrioritization(t, handshakeComplete, 5)
			require.Equal(t, []string{"unpack", "unpack", "unpack", "unpack", "unpack", "send"}, events)
		})
	}
}

func testConnectionReceivePrioritization(t *testing.T, handshakeComplete bool, numPackets int) []string {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	sender := NewMockSender(mockCtrl)
	opts := []testConnectionOpt{connectionOptUnpacker(unpacker), connectionOptSender(sender)}
	if handshakeComplete {
		opts = append(opts, connectionOptHandshakeConfirmed())
	}
	tc := newServerTestConnection(t, mockCtrl, nil, false, opts...)

	useSchedulingPacketPacker(t, mockCtrl, tc, nil)
	started := make(chan struct{})
	sender.EXPECT().Run().DoAndReturn(func() error { close(started); return nil })
	sender.EXPECT().WouldBlock().AnyTimes()
	var events []string
	var counter int
	done := make(chan struct{})
	unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ protocol.PathID, rcvTime monotime.Time, data []byte) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error) {
			counter++
			events = append(events, "unpack")
			return protocol.PacketNumber(counter), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0, 1} /* PADDING, PING */, nil
		},
	).Times(numPackets)
	if handshakeComplete {
		tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
	} else {
		tc.conn.retransmissionQueue.addInitial(&wire.PingFrame{})
	}
	var sent []byte
	var connIDLen int
	sender.EXPECT().Send(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Do(func(b *packetBuffer, _ uint16, _ protocol.ECN, _ sendMetadata) {
		defer b.Release()
		sent = bytes.Clone(b.Data)
		connIDLen = tc.conn.connIDManager.Get().Len()
		events = append(events, "send")
		close(done)
	})

	for i := range numPackets {
		tc.conn.handlePacket(getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, protocol.PacketNumber(i), []byte("foobar")))
	}

	tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
	errChan := make(chan error, 1)
	defer func() {
		sender.EXPECT().Close()
		tc.conn.destroy(nil)
		select {
		case err := <-errChan:
			assert.NoError(t, err)
		case <-time.After(time.Second):
			t.Error("connection did not stop")
		}
		// The connection can finish before its worker starts on a single P.
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Error("sender did not start")
		}
	}()
	go func() { errChan <- tc.conn.run() }()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	if handshakeComplete {
		frames, err := decodeSchedulingFrames(sent, connIDLen)
		require.NoError(t, err, "receive-prioritization send")
		require.Contains(t, frames, &wire.PingFrame{})
	} else {
		headers, _ := parsePacket(t, sent)
		require.Len(t, headers, 1, "receive-prioritization Initial send")
		require.Equal(t, protocol.PacketTypeInitial, headers[0].Type)
	}
	return events
}

func TestConnectionPacketBuffering(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		unpacker := NewMockUnpacker(mockCtrl)
		cs := mocks.NewMockCryptoSetup(mockCtrl)
		var eventRecorder events.Recorder
		tc := newServerTestConnection(t,
			mockCtrl,
			nil,
			false,
			connectionOptUnpacker(unpacker),
			connectionOptCryptoSetup(cs),
			connectionOptTracer(&eventRecorder),
		)

		useLifecyclePacketPacker(t, mockCtrl, tc)
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()

		cs.EXPECT().DiscardInitialKeys()

		hdr1 := wire.ExtendedHeader{
			Header: wire.Header{
				Type:             protocol.PacketTypeHandshake,
				DestConnectionID: tc.srcConnID,
				SrcConnectionID:  tc.destConnID,
				Length:           8,
				Version:          protocol.Version1,
			},
			PacketNumberLen: protocol.PacketNumberLen1,
			PacketNumber:    1,
		}
		hdr2 := hdr1
		hdr2.PacketNumber = 2
		cs.EXPECT().StartHandshake(gomock.Any())
		cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent})
		unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(nil, handshake.ErrKeysNotYetAvailable).Times(2)

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		hdrs := make(map[string]*wire.ExtendedHeader)

		packet1 := getLongHeaderPacket(t, tc.remoteAddr, &hdr1, []byte("packet1"))
		datagramPayloadChecksum1 := qlog.CalculateDatagramPayloadChecksum(packet1.data)
		hdrs["packet1"] = &hdr1
		tc.conn.handlePacket(packet1)
		packet2 := getLongHeaderPacket(t, tc.remoteAddr, &hdr2, []byte("packet2"))
		datagramPayloadChecksum2 := qlog.CalculateDatagramPayloadChecksum(packet2.data)
		hdrs["packet2"] = &hdr2
		tc.conn.handlePacket(packet2)
		synctest.Wait()

		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketBuffered{
					Header: qlog.PacketHeader{
						PacketType:   qlog.PacketTypeHandshake,
						PacketNumber: protocol.InvalidPacketNumber,
					},
					Raw:                     qlog.RawInfo{Length: int(packet1.Size())},
					DatagramPayloadChecksum: datagramPayloadChecksum1,
				},
				qlog.PacketBuffered{
					Header: qlog.PacketHeader{
						PacketType:   qlog.PacketTypeHandshake,
						PacketNumber: protocol.InvalidPacketNumber,
					},
					Raw:                     qlog.RawInfo{Length: int(packet2.Size())},
					DatagramPayloadChecksum: datagramPayloadChecksum2,
				},
			},
			eventRecorder.Events(qlog.PacketBuffered{}),
		)

		eventRecorder.Clear()

		// Now send another packet.
		// In reality, this packet would contain a CRYPTO frame that advances the TLS handshake
		// such that new keys become available.
		var packets []string
		hdr3 := hdr1
		hdr3.PacketNumber = 3
		hdrs["packet3"] = &hdr3
		cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventReceived1RTTReadKeys})
		cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent})

		gomock.InOrder(
			// packet 3 contains a CRYPTO frame and triggers the keys to become available
			unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).DoAndReturn(
				func(hdr *wire.Header, data []byte) (*unpackedPacket, error) {
					id := string(data[len(data)-7:])
					packets = append(packets, id)
					cf := &wire.CryptoFrame{Data: []byte("foobar")}
					b, _ := cf.Append(nil, protocol.Version1)
					extHdr, ok := hdrs[id]
					if !ok {
						panic(fmt.Sprintf("unknown header: %v", id))
					}
					return &unpackedPacket{hdr: extHdr, encryptionLevel: protocol.EncryptionHandshake, data: b}, nil
				},
			),
			cs.EXPECT().HandleMessage(gomock.Any(), gomock.Any()),
			unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).DoAndReturn(
				func(hdr *wire.Header, data []byte) (*unpackedPacket, error) {
					id := string(data[len(data)-7:])
					extHdr, ok := hdrs[id]
					if !ok {
						panic(fmt.Sprintf("unknown header: %v", id))
					}
					packets = append(packets, id)
					return &unpackedPacket{hdr: extHdr, encryptionLevel: protocol.EncryptionHandshake, data: []byte{0} /* PADDING */}, nil
				},
			).Times(2),
		)

		packet3 := getLongHeaderPacket(t, tc.remoteAddr, &hdr3, []byte("packet3"))
		datagramPayloadChecksum3 := qlog.CalculateDatagramPayloadChecksum(packet3.data)
		tc.conn.handlePacket(packet3)

		synctest.Wait()

		// packet3 triggered the keys to become available
		// packet1 and packet2 are processed from the buffer in order
		require.Equal(t, []string{"packet3", "packet1", "packet2"}, packets)

		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketReceived{
					Header: qlog.PacketHeader{
						PacketType:       qlog.PacketTypeHandshake,
						DestConnectionID: tc.srcConnID,
						SrcConnectionID:  tc.destConnID,
						PacketNumber:     3,
						Version:          protocol.Version1,
					},
					Raw:                     qlog.RawInfo{Length: int(packet3.Size()), PayloadLength: 8},
					DatagramPayloadChecksum: datagramPayloadChecksum3,
					Frames:                  []qlog.Frame{{Frame: &qlog.CryptoFrame{Length: 6}}},
				},
				qlog.PacketReceived{
					Header: qlog.PacketHeader{
						PacketType:       qlog.PacketTypeHandshake,
						DestConnectionID: tc.srcConnID,
						SrcConnectionID:  tc.destConnID,
						PacketNumber:     1,
						Version:          protocol.Version1,
					},
					Raw:                     qlog.RawInfo{Length: int(packet1.Size()), PayloadLength: 8},
					DatagramPayloadChecksum: datagramPayloadChecksum1,
					Frames:                  []qlog.Frame{},
				},
				qlog.PacketReceived{
					Header: qlog.PacketHeader{
						PacketType:       qlog.PacketTypeHandshake,
						DestConnectionID: tc.srcConnID,
						SrcConnectionID:  tc.destConnID,
						PacketNumber:     2,
						Version:          protocol.Version1,
					},
					Raw:                     qlog.RawInfo{Length: int(packet1.Size()), PayloadLength: 8},
					DatagramPayloadChecksum: datagramPayloadChecksum2,
					Frames:                  []qlog.Frame{},
				},
			},
			eventRecorder.Events(qlog.PacketReceived{}, qlog.PacketBuffered{}),
		)

		// test teardown
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		cs.EXPECT().Close()
		tc.conn.destroy(nil)

		synctest.Wait()

		select {
		case err := <-errChan:
			require.NoError(t, err)
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}
	})
}

func TestConnectionPacketPacing(t *testing.T) {
	for _, test := range []struct {
		name              string
		wakeWhilePaced    bool
		exitAfterFirstTwo bool
	}{
		{name: "concurrent wakeup"},
		{name: "wakeup while paced", wakeWhilePaced: true},
		{name: "early exit while paced", wakeWhilePaced: true, exitAfterFirstTwo: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mockCtrl := gomock.NewController(t)
				sph := mockackhandler.NewMockSentPacketHandler(mockCtrl)
				sender := NewMockSender(mockCtrl)
				tc := newServerTestConnection(t,
					mockCtrl,
					nil,
					false,
					connectionOptSender(sender),
					connectionOptHandshakeConfirmed(),
				)
				useSchedulingPacketPacker(t, mockCtrl, tc, sph)
				sender.EXPECT().Run()
				sender.EXPECT().Close()
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()

				const step = 50 * time.Millisecond
				var sent int
				var deadline monotime.Time
				var stopped bool
				sph.EXPECT().GetLossDetectionTimeout().Return(monotime.Now().Add(time.Hour)).AnyTimes()
				// Recovery is consulted again on non-timer wakeups. Its allowance
				// must depend on the clock, not the number of SendMode calls.
				sph.EXPECT().SendMode(gomock.Any()).DoAndReturn(func(now monotime.Time) ackhandler.SendMode {
					switch {
					case sent < 2:
						return ackhandler.SendAny
					case now.Before(deadline):
						return ackhandler.SendPacingLimited
					case sent == 2:
						return ackhandler.SendAny
					default:
						stopped = true
						return ackhandler.SendNone
					}
				}).MinTimes(1)
				sph.EXPECT().TimeUntilSend().DoAndReturn(func() monotime.Time { return deadline }).MinTimes(1)
				sph.EXPECT().ECNMode(gomock.Any()).AnyTimes()
				for i := range 3 {
					require.NoError(t, tc.conn.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("packet" + strconv.Itoa(i+1))}))
				}
				sender.EXPECT().WouldBlock().AnyTimes()

				type sentPacket struct {
					time monotime.Time
					data []byte
				}
				sendChan := make(chan sentPacket, 10)
				// Assert counts on the test goroutine: a fatal mock rejection here
				// would abort run before it can perform connection teardown.
				sender.EXPECT().Send(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Do(func(b *packetBuffer, _ uint16, _ protocol.ECN, _ sendMetadata) {
					sent++
					if sent == 2 || sent == 3 {
						deadline = monotime.Now().Add(step)
					}
					sendChan <- sentPacket{time: monotime.Now(), data: bytes.Clone(b.Data)}
					b.Release()
				}).AnyTimes()

				errChan := make(chan error, 1)
				// A deferred teardown runs before synctest checks for surviving
				// goroutines, including when require aborts this callback.
				defer func() {
					tc.conn.destroy(nil)
					synctest.Wait()
					select {
					case err := <-errChan:
						require.NoError(t, err)
					default:
						t.Error("connection run loop did not return")
					}
				}()
				go func() { errChan <- tc.conn.run() }()
				if test.wakeWhilePaced {
					// Add already scheduled sending. Force the connection to consume
					// that wakeup before scheduling another at the same fake time.
					synctest.Wait()
					require.Len(t, sendChan, 2)
				}
				tc.conn.scheduleSending()
				synctest.Wait()
				require.Len(t, sendChan, 2)
				if test.exitAfterFirstTwo {
					return // exercise teardown with a live pacing timer and queued data
				}

				var times []monotime.Time
				for i := range 3 {
					select {
					case b := <-sendChan:
						require.Equal(t, []byte("packet"+strconv.Itoa(i+1)), schedulingDatagram(t, tc, b.data))
						times = append(times, b.time)
					case <-time.After(time.Hour):
						t.Fatal("should have sent a packet")
					}
				}
				require.Equal(t, times[0], times[1])
				require.Equal(t, times[1].Add(step), times[2])
				time.Sleep(step) // consume the final pacing wakeup, then stop
				synctest.Wait()
				require.True(t, stopped)
				require.Equal(t, 3, sent)
				require.Empty(t, sendChan)
			})
		})
	}
}

func TestConnectionIdleTimeout(t *testing.T) {
	t.Run("peer timeout below minimum", func(t *testing.T) {
		testConnectionIdleTimeout(t, time.Minute, 500*time.Millisecond, protocol.MinRemoteIdleTimeout)
	})
	t.Run("peer timeout disabled", func(t *testing.T) {
		testConnectionIdleTimeout(t, time.Minute, 0, time.Minute)
	})
	t.Run("peer timeout above minimum", func(t *testing.T) {
		testConnectionIdleTimeout(t, time.Minute, 10*time.Second, 10*time.Second)
	})
	t.Run("local timeout below minimum", func(t *testing.T) {
		testConnectionIdleTimeout(t, 2*time.Second, 500*time.Millisecond, 2*time.Second)
	})
}

func TestConnectionIdleTimeoutDeadlineSaturation(t *testing.T) {
	const maxWireIdleTimeout = (math.MaxInt64 / time.Millisecond) * time.Millisecond
	encodePeerMaxIdleTimeout := func(t *testing.T, ms uint64) *wire.TransportParameters {
		t.Helper()
		b := quicvarint.Append(nil, 0x1) // max_idle_timeout
		b = quicvarint.Append(b, uint64(quicvarint.Len(ms)))
		b = quicvarint.Append(b, ms)
		b = quicvarint.Append(b, 0xf) // initial_source_connection_id (empty)
		b = quicvarint.Append(b, 0)
		var tp wire.TransportParameters
		require.NoError(t, tp.Unmarshal(b, protocol.PerspectiveClient))
		return &tp
	}

	for _, tcCase := range []struct {
		name            string
		wireMS          uint64
		wantIdleTimeout time.Duration
	}{
		{name: "explicit zero", wireMS: 0, wantIdleTimeout: time.Duration(math.MaxInt64)},
		{name: "quicvarint max", wireMS: quicvarint.Max, wantIdleTimeout: maxWireIdleTimeout},
	} {
		t.Run(tcCase.name, func(t *testing.T) {
			mockCtrl := gomock.NewController(t)
			tc := newServerTestConnection(t,
				mockCtrl,
				&Config{MaxIdleTimeout: time.Duration(math.MaxInt64)},
				false,
				connectionOptHandshakeConfirmed(),
				connectionOptRTT(time.Millisecond),
			)
			params := encodePeerMaxIdleTimeout(t, tcCase.wireMS)
			require.NoError(t, tc.conn.handleTransportParameters(params))
			require.Equal(t, tcCase.wantIdleTimeout, tc.conn.idleTimeout)

			start := monotime.Time(time.Hour)
			tc.conn.lastPacketReceivedTime = start
			idleDeadline := tc.conn.nextIdleTimeoutTime()
			require.Equal(t, monotime.Time(math.MaxInt64), idleDeadline)
			require.True(t, idleDeadline.After(start))

			// Use a real positive monotonic timestamp outside synctest so overflow would wrap negative.
			now := monotime.Now()
			require.Greater(t, int64(now), int64(0))
			tc.conn.connIDManager.Close()
			tc.conn.syncActiveCIDUnavailableDeadline()
			cidDeadline := tc.conn.activeCIDUnavailableTime()
			require.Equal(t, monotime.Time(math.MaxInt64), cidDeadline)
			require.True(t, cidDeadline.After(now))
		})
	}
}

func testConnectionIdleTimeout(t *testing.T, localTimeout, peerTimeout, expectedTimeout time.Duration) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		sph := mockackhandler.NewMockSentPacketHandler(mockCtrl)
		tc := newServerTestConnection(t,
			mockCtrl,
			&Config{MaxIdleTimeout: localTimeout},
			false,
			connectionOptTracer(&eventRecorder),
			connectionOptHandshakeConfirmed(),
			connectionOptRTT(time.Millisecond),
		)
		useSchedulingPacketPacker(t, mockCtrl, tc, sph)
		// the idle timeout is set when the transport parameters are received
		require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
			MaxIdleTimeout: peerTimeout,
		}))
		loggedParams := eventRecorder.Events(qlog.ParametersSet{})
		require.Len(t, loggedParams, 1)
		require.Equal(t, peerTimeout, loggedParams[0].(qlog.ParametersSet).MaxIdleTimeout)

		sph.EXPECT().GetLossDetectionTimeout().AnyTimes()
		sph.EXPECT().SendMode(gomock.Any()).Return(ackhandler.SendAny).AnyTimes()
		sph.EXPECT().ECNMode(gomock.Any()).AnyTimes()
		// This fixture never rotates its destination ID. Snapshot before run owns it.
		connIDLen := tc.conn.connIDManager.Get().Len()
		var sent []byte
		var lastSendTime monotime.Time
		tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, _ uint16, _ protocol.ECN) error {
			sent = bytes.Clone(b)
			lastSendTime = monotime.Now()
			return nil
		})
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()

		errChan := make(chan error, 1)
		joined := false
		defer func() {
			if joined {
				return
			}
			tc.conn.destroy(nil)
			synctest.Wait()
			select {
			case <-errChan:
			case <-time.After(time.Hour):
				t.Error("connection did not stop")
			}
		}()
		go func() { errChan <- tc.conn.run() }()
		tc.conn.scheduleSending()

		synctest.Wait()

		select {
		case err := <-errChan:
			joined = true
			require.ErrorIs(t, err, &IdleTimeoutError{})
			require.NotZero(t, lastSendTime)
			require.Equal(t, expectedTimeout, monotime.Since(lastSendTime))
			frames, err := decodeSchedulingFrames(sent, connIDLen)
			require.NoError(t, err, "idle-timeout send")
			require.Contains(t, frames, &wire.PingFrame{})
		case <-time.After(time.Hour):
			t.Fatal("should have timed out")
		}
	})
}

func TestConnectionKeepAlive(t *testing.T) {
	t.Run("enabled", func(t *testing.T) {
		testConnectionKeepAlive(t, true, true)
	})

	t.Run("disabled", func(t *testing.T) {
		testConnectionKeepAlive(t, false, false)
	})
}

func testConnectionKeepAlive(t *testing.T, enable, expectKeepAlive bool) {
	synctest.Test(t, func(t *testing.T) {
		var keepAlivePeriod time.Duration
		if enable {
			keepAlivePeriod = time.Minute
		}

		mockCtrl := gomock.NewController(t)
		unpacker := NewMockUnpacker(mockCtrl)
		tc := newServerTestConnection(t,
			mockCtrl,
			&Config{MaxIdleTimeout: time.Minute, KeepAlivePeriod: keepAlivePeriod},
			false,
			connectionOptUnpacker(unpacker),
			connectionOptHandshakeConfirmed(),
			connectionOptRTT(time.Millisecond),
		)
		useSchedulingPacketPacker(t, mockCtrl, tc, nil)
		// the idle timeout is set when the transport parameters are received
		const idleTimeout = 10 * time.Second
		require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
			MaxIdleTimeout: idleTimeout,
		}))

		// Receive a packet. This starts the keep-alive timer.
		buf := getPacketBuffer()
		var err error
		buf.Data, err = wire.AppendShortHeader(buf.Data, tc.srcConnID, 1, protocol.PacketNumberLen1, protocol.KeyPhaseZero)
		require.NoError(t, err)
		buf.Data = append(buf.Data, []byte("packet")...)

		// No destination-ID changes are configured in this scenario.
		connIDLen := tc.conn.connIDManager.Get().Len()
		var sent []byte
		errChan := make(chan error, 1)
		defer func() {
			if expectKeepAlive {
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				tc.conn.destroy(nil)
			}
			synctest.Wait()
			select {
			case err := <-errChan:
				if expectKeepAlive {
					assert.NoError(t, err)
				} else {
					assert.ErrorIs(t, err, &IdleTimeoutError{})
				}
			case <-time.After(time.Hour):
				t.Error("connection did not stop")
			}
		}()
		go func() { errChan <- tc.conn.run() }()

		var unpackTime, packTime monotime.Time
		done := make(chan struct{})
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ protocol.PathID, t monotime.Time, bytes []byte) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error) {
				unpackTime = monotime.Now()
				return protocol.PacketNumber(1), protocol.PacketNumberLen1, protocol.KeyPhaseZero, []byte{0} /* PADDING */, nil
			},
		)
		switch expectKeepAlive {
		case true:
			// record the time of the keep-alive is sent
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, _ uint16, _ protocol.ECN) error {
				sent = bytes.Clone(b)
				packTime = monotime.Now()
				close(done)
				return nil
			})
			tc.conn.handlePacket(receivedPacket{data: buf.Data, buffer: buf, rcvTime: monotime.Now(), remoteAddr: tc.remoteAddr})
			select {
			case <-done:
				// the keep-alive packet should be sent after half the idle timeout
				require.Equal(t, unpackTime.Add(idleTimeout/2), packTime)
				frames, err := decodeSchedulingFrames(sent, connIDLen)
				require.NoError(t, err, "keep-alive send")
				require.Contains(t, frames, &wire.PingFrame{})
			case <-time.After(idleTimeout):
				t.Fatal("timeout")
			}
		case false: // if keep-alives are disabled, the connection will run into an idle timeout
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.handlePacket(receivedPacket{data: buf.Data, buffer: buf, rcvTime: monotime.Now(), remoteAddr: tc.remoteAddr})
		}
	})
}

func TestConnectionACKTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		sph := mockackhandler.NewMockSentPacketHandler(ctrl)
		sender := NewMockSender(ctrl)
		tc := newServerTestConnection(t, ctrl, &Config{MaxIdleTimeout: time.Second}, false,
			connectionOptHandshakeConfirmed(), connectionOptSender(sender))
		useSchedulingPacketPacker(t, ctrl, tc, sph)
		const alarmTimeout = 500 * time.Millisecond
		sph.EXPECT().GetLossDetectionTimeout().AnyTimes()
		sph.EXPECT().SendMode(gomock.Any()).Return(ackhandler.SendAny).AnyTimes()
		sph.EXPECT().ECNMode(gomock.Any()).AnyTimes()
		sender.EXPECT().Run()
		sender.EXPECT().WouldBlock().AnyTimes()
		var times []monotime.Time
		var acknowledgments []protocol.PacketNumber
		done := make(chan struct{}, 2)
		sender.EXPECT().Send(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Do(func(b *packetBuffer, _ uint16, _ protocol.ECN, _ sendMetadata) {
			defer b.Release()
			for _, f := range schedulingFrames(t, tc, b.Data) {
				if ack, ok := f.(*wire.AckFrame); ok {
					acknowledgments = append(acknowledgments, ack.LargestAcked())
				}
			}
			times = append(times, monotime.Now())
			done <- struct{}{}
		}).Times(2)
		rph := tc.receivedPacketHandler()
		require.NoError(t, rph.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, monotime.Now().Add(time.Hour), true))
		tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()
		tc.conn.scheduleSending()
		<-done
		synctest.Wait()
		require.Len(t, times, 1)
		// The real first packet consumed ACK state. A new receive sets the next
		// delayed ACK alarm; no frame producer or packer callback implements it.
		require.NoError(t, rph.ReceivedPacket(2, protocol.ECNNon, protocol.Encryption1RTT, monotime.Now().Add(alarmTimeout-protocol.MaxAckDelay), true))
		tc.conn.scheduleSending()
		<-done
		synctest.Wait()
		require.Len(t, times, 2)
		require.Equal(t, times[0].Add(alarmTimeout), times[1])
		require.Equal(t, []protocol.PacketNumber{1, 2}, acknowledgments)
		sender.EXPECT().Close()
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		tc.conn.destroy(nil)
		synctest.Wait()
		require.NoError(t, <-errChan)
	})
}

// Send a GSO batch, until we have no more data to send.
func TestConnectionGSOBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc, sph := newGSOBatchTestConnection(t)
		sph.EXPECT().ECNMode(gomock.Any()).Return(protocol.ECT1).AnyTimes()

		maxPacketSize := tc.conn.maxPacketSize()
		payloadSize := gsoDatagramPayloadSize(tc)
		want := queueGSODatagrams(t, tc, payloadSize, payloadSize, payloadSize, payloadSize)

		// The connection ID is fixed for this fixture; capture it before startup.
		connIDLen := tc.conn.connIDManager.Get().Len()
		var writes []schedulingWriteObservation
		tc.sendConn.EXPECT().Write(gomock.Any(), uint16(maxPacketSize), gomock.Any()).DoAndReturn(func(b []byte, segment uint16, ecn protocol.ECN) error {
			writes = append(writes, schedulingWriteObservation{data: bytes.Clone(b), segment: segment, ecn: ecn})
			return nil
		}).Times(1)

		errChan := make(chan error, 1)
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		defer func() {
			tc.conn.destroy(nil)
			synctest.Wait()
		}()

		go func() { errChan <- tc.conn.run() }()
		tc.conn.scheduleSending()

		synctest.Wait()

		// Drain all writes and stop both producers before validating snapshots.
		tc.conn.destroy(nil)

		synctest.Wait()

		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("connection did not stop")
		}
		require.Len(t, writes, 1)
		require.Equal(t, uint16(maxPacketSize), writes[0].segment)
		require.Equal(t, protocol.ECT1, writes[0].ecn)
		require.Len(t, writes[0].data, int(maxPacketSize)*4)
		require.Equal(t, want, schedulingGSODatagrams(t, connIDLen, writes[0].data, writes[0].segment))
	})
}

// Send a GSO batch, until a packet smaller than the maximum size is packed
func TestConnectionGSOBatchPacketSize(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc, sph := newGSOBatchTestConnection(t)
		sph.EXPECT().ECNMode(gomock.Any()).Return(protocol.ECT1).AnyTimes()

		maxPacketSize := tc.conn.maxPacketSize()
		payloadSize := gsoDatagramPayloadSize(tc)
		want := queueGSODatagrams(t, tc, payloadSize, payloadSize, payloadSize, payloadSize-1)
		require.NoError(t, tc.conn.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("foobar")}))
		// The connection ID is fixed for this fixture; capture it before startup.
		connIDLen := tc.conn.connIDManager.Get().Len()
		var writes []schedulingWriteObservation
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, segment uint16, ecn protocol.ECN) error {
			writes = append(writes, schedulingWriteObservation{data: bytes.Clone(b), segment: segment, ecn: ecn})
			return nil
		}).Times(2)

		errChan := make(chan error, 1)
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		defer func() {
			tc.conn.destroy(nil)
			synctest.Wait()
		}()

		go func() { errChan <- tc.conn.run() }()
		tc.conn.scheduleSending()

		synctest.Wait()

		// Drain all writes and stop both producers before validating snapshots.
		tc.conn.destroy(nil)

		synctest.Wait()

		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("connection did not stop")
		}
		require.Len(t, writes, 2)
		require.Equal(t, uint16(maxPacketSize), writes[0].segment)
		require.Equal(t, protocol.ECT1, writes[0].ecn)
		require.Len(t, writes[0].data, int(maxPacketSize)*4-1)
		require.Equal(t, want, schedulingGSODatagrams(t, connIDLen, writes[0].data, writes[0].segment))
		require.Zero(t, writes[1].segment, "the lone trailing packet carries no segment size")
		require.Equal(t, protocol.ECT1, writes[1].ecn)
		payload, err := decodeSchedulingDatagram(writes[1].data, connIDLen)
		require.NoError(t, err)
		require.Equal(t, []byte("foobar"), payload)
	})
}

// A GSO emission buffer holding one packet is sent without a segment size,
// like an ordinary send; two or more packets keep the batch's segment size.
func TestConnectionGSOSinglePacket(t *testing.T) {
	// Each queued DATAGRAM is this many bytes shorter than a full packet; each
	// write carries the listed DATAGRAMs.
	t.Run("short datagrams", func(t *testing.T) {
		// With equal-size batching off, each short packet is a lone send
		// (TestGSOEqualSizeBatches covers the default).
		t.Setenv(disableShortGSOSegmentsEnv, "true")
		testConnectionGSOSinglePacket(t, []int{60, 60, 60, 60}, [][]int{{0}, {1}, {2}, {3}})
	})
	t.Run("two packets with a short tail", func(t *testing.T) {
		testConnectionGSOSinglePacket(t, []int{0, 60}, [][]int{{0, 1}})
	})
}

func testConnectionGSOSinglePacket(t *testing.T, shortBy []int, batches [][]int) {
	synctest.Test(t, func(t *testing.T) {
		tc, sph := newGSOBatchTestConnection(t)
		sph.EXPECT().ECNMode(gomock.Any()).Return(protocol.ECT1).AnyTimes()

		maxPacketSize := int(tc.conn.maxPacketSize())
		payloadSize := gsoDatagramPayloadSize(tc)
		var sizes []int
		for _, short := range shortBy {
			sizes = append(sizes, payloadSize-short)
		}
		payloads := queueGSODatagrams(t, tc, sizes...)
		// The connection ID is fixed for this fixture; capture it before startup.
		connIDLen := tc.conn.connIDManager.Get().Len()
		var writes []schedulingWriteObservation
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, segment uint16, ecn protocol.ECN) error {
			writes = append(writes, schedulingWriteObservation{data: bytes.Clone(b), segment: segment, ecn: ecn})
			return nil
		}).Times(len(batches))

		errChan := make(chan error, 1)
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		defer func() {
			tc.conn.destroy(nil)
			synctest.Wait()
		}()

		go func() { errChan <- tc.conn.run() }()
		tc.conn.scheduleSending()

		synctest.Wait()

		// Drain all writes and stop both producers before validating snapshots.
		tc.conn.destroy(nil)

		synctest.Wait()

		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("connection did not stop")
		}
		require.Len(t, writes, len(batches))
		for i, batch := range batches {
			w := writes[i]
			require.Equal(t, protocol.ECT1, w.ecn)
			var want [][]byte
			size := 0
			for _, j := range batch {
				want = append(want, payloads[j])
				size += maxPacketSize - shortBy[j]
			}
			require.Len(t, w.data, size)
			if len(batch) == 1 {
				require.Zero(t, w.segment, "write %d holds one packet", i)
				payload, err := decodeSchedulingDatagram(w.data, connIDLen)
				require.NoError(t, err)
				require.Equal(t, want, [][]byte{payload})
				continue
			}
			require.Equal(t, uint16(maxPacketSize), w.segment, "write %d holds %d packets", i, len(batch))
			require.Equal(t, want, schedulingGSODatagrams(t, connIDLen, w.data, w.segment))
		}
	})
}

func TestConnectionGSOBatchECN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc, sph := newGSOBatchTestConnection(t)
		sph.EXPECT().ECNMode(gomock.Any()).DoAndReturn(func(bool) protocol.ECN {
			pn, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
			if pn >= 3 {
				return protocol.ECNCE
			}
			return protocol.ECT1
		}).AnyTimes()

		maxPacketSize := tc.conn.maxPacketSize()
		payloadSize := gsoDatagramPayloadSize(tc)
		want := queueGSODatagrams(t, tc, payloadSize, payloadSize, payloadSize)
		require.NoError(t, tc.conn.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("foobar")}))
		// The connection ID is fixed for this fixture; capture it before startup.
		connIDLen := tc.conn.connIDManager.Get().Len()
		var writes []schedulingWriteObservation
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, segment uint16, ecn protocol.ECN) error {
			writes = append(writes, schedulingWriteObservation{data: bytes.Clone(b), segment: segment, ecn: ecn})
			return nil
		}).Times(2)

		errChan := make(chan error, 1)
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		defer func() {
			tc.conn.destroy(nil)
			synctest.Wait()
		}()

		go func() { errChan <- tc.conn.run() }()
		tc.conn.scheduleSending()

		synctest.Wait()

		// Drain all writes and stop both producers before validating snapshots.
		tc.conn.destroy(nil)

		synctest.Wait()

		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("connection did not stop")
		}
		require.Len(t, writes, 2)
		require.Equal(t, uint16(maxPacketSize), writes[0].segment)
		require.Equal(t, protocol.ECT1, writes[0].ecn)
		require.Len(t, writes[0].data, int(maxPacketSize)*3)
		require.Equal(t, want, schedulingGSODatagrams(t, connIDLen, writes[0].data, writes[0].segment))
		require.Zero(t, writes[1].segment, "the lone trailing packet carries no segment size")
		require.Equal(t, protocol.ECNCE, writes[1].ecn)
		payload, err := decodeSchedulingDatagram(writes[1].data, connIDLen)
		require.NoError(t, err)
		require.Equal(t, []byte("foobar"), payload)
	})
}

func TestConnectionSendQueue(t *testing.T) {
	t.Run("with GSO", func(t *testing.T) {
		testConnectionSendQueue(t, true)
	})
	t.Run("without GSO", func(t *testing.T) {
		testConnectionSendQueue(t, false)
	})
}

func testConnectionSendQueue(t *testing.T, enableGSO bool) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		sph := mockackhandler.NewMockSentPacketHandler(mockCtrl)
		sender := NewMockSender(mockCtrl)
		tc := newServerTestConnection(t,
			mockCtrl,
			nil,
			enableGSO,
			connectionOptSender(sender),
			connectionOptHandshakeConfirmed(),
		)

		useSchedulingPacketPacker(t, mockCtrl, tc, sph)
		sender.EXPECT().Run().MaxTimes(1)
		full := false
		sender.EXPECT().WouldBlock().DoAndReturn(func() bool { return full }).AnyTimes()
		available := make(chan struct{})
		blocked := make(chan struct{}, 1)
		sender.EXPECT().Available().DoAndReturn(
			func() <-chan struct{} {
				select {
				case blocked <- struct{}{}:
				default:
				}
				return available
			},
		).AnyTimes()
		sph.EXPECT().GetLossDetectionTimeout().AnyTimes()
		sph.EXPECT().SendMode(gomock.Any()).Return(ackhandler.SendAny).AnyTimes()
		sph.EXPECT().ECNMode(gomock.Any()).AnyTimes()
		connIDLen := tc.conn.connIDManager.Get().Len()
		var firstSent, nextSent []byte
		first := &wire.DatagramFrame{DataLenPresent: true, Data: []byte("first")}
		// Longer than first, so it cannot join first's batch as a short segment.
		next := &wire.DatagramFrame{DataLenPresent: true, Data: []byte("next, longer")}
		require.NoError(t, tc.conn.datagramQueue.Add(first))
		require.NoError(t, tc.conn.datagramQueue.Add(next))
		sender.EXPECT().Send(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Do(func(b *packetBuffer, _ uint16, _ protocol.ECN, _ sendMetadata) {
			firstSent = bytes.Clone(b.Data)
			full = true
			b.Release()
		})

		errChan := make(chan error, 1)
		defer func() {
			sender.EXPECT().Close()
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			select {
			case err := <-errChan:
				assert.NoError(t, err)
			default:
				t.Error("connection did not stop")
			}
		}()
		go func() { errChan <- tc.conn.run() }()
		tc.conn.scheduleSending()

		synctest.Wait()
		// A producer wakeup does not make a full queue available.
		tc.conn.scheduleSending()
		synctest.Wait()

		select {
		case <-blocked:
		default:
			t.Fatal("should have blocked")
		}
		require.True(t, mockCtrl.Satisfied())
		require.Same(t, next, tc.conn.datagramQueue.Peek())
		pn, _ := tc.conn.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
		require.EqualValues(t, 1, pn)

		// now make room in the send queue
		full = false
		unblocked := make(chan struct{}, 1)
		sender.EXPECT().Send(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Do(func(b *packetBuffer, _ uint16, _ protocol.ECN, _ sendMetadata) {
			nextSent = bytes.Clone(b.Data)
			b.Release()
			close(unblocked)
		})
		available <- struct{}{}

		synctest.Wait()

		select {
		case <-unblocked:
		default:
			t.Fatal("should have unblocked")
		}

		firstData, err := decodeSchedulingDatagram(firstSent, connIDLen)
		require.NoError(t, err, "first queued send")
		require.Equal(t, first.Data, firstData)
		nextData, err := decodeSchedulingDatagram(nextSent, connIDLen)
		require.NoError(t, err, "next queued send")
		require.Equal(t, next.Data, nextData)
	})
}

func getVersionNegotiationPacket(src, dest protocol.ConnectionID, versions []protocol.Version) receivedPacket {
	b := wire.ComposeVersionNegotiation(
		protocol.ArbitraryLenConnectionID(dest.Bytes()),
		protocol.ArbitraryLenConnectionID(src.Bytes()),
		versions,
	)
	return receivedPacket{
		rcvTime: monotime.Now(),
		data:    b,
		buffer:  getPacketBuffer(),
	}
}

func TestConnectionVersionNegotiation(t *testing.T) {
	for _, sendInitial := range []bool{false, true} {
		t.Run(map[bool]string{false: "before Initial", true: "after Initial"}[sendInitial], func(t *testing.T) {
			testConnectionVersionNegotiation(t, sendInitial)
		})
	}
}

func testConnectionVersionNegotiation(t *testing.T, sendInitial bool) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptTracer(&eventRecorder))

		useLifecyclePacketPacker(t, mockCtrl, tc)
		writes := 0
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func([]byte, uint16, protocol.ECN) error { writes++; return nil }).AnyTimes()
		tc.connRunner.EXPECT().Remove(gomock.Any())

		errChan := make(chan error, 1)
		if sendInitial {
			go func() { errChan <- tc.conn.run() }()
			synctest.Wait()
			require.Positive(t, writes, "send a real Initial before negotiating another version")
		}
		writesBeforeNegotiation := writes
		vnp := getVersionNegotiationPacket(
			tc.destConnID,
			tc.srcConnID,
			[]protocol.Version{1234, protocol.Version2},
		)
		// the version negotiation packet might contained greased versions
		_, _, vnpVersions, err := wire.ParseVersionNegotiationPacket(vnp.data)
		require.NoError(t, err)
		tc.conn.handlePacket(vnp)
		if !sendInitial {
			go func() { errChan <- tc.conn.run() }()
		}

		synctest.Wait()

		require.Equal(t, writesBeforeNegotiation, writes, "version recreation must not emit CONNECTION_CLOSE")
		select {
		case err := <-errChan:
			var rerr *errCloseForRecreating
			require.ErrorAs(t, err, &rerr)
			require.Equal(t, rerr.nextVersion, protocol.Version2)
		default:
			t.Fatal("should have received a Version Negotiation packet")
		}
		require.Equal(t,
			[]qlogwriter.Event{
				qlog.VersionNegotiationReceived{
					Header: qlog.PacketHeaderVersionNegotiation{
						SrcConnectionID:  protocol.ArbitraryLenConnectionID(tc.destConnID.Bytes()),
						DestConnectionID: protocol.ArbitraryLenConnectionID(tc.srcConnID.Bytes()),
					},
					SupportedVersions: vnpVersions,
				},
				qlog.VersionInformation{
					ServerVersions: vnpVersions,
					ClientVersions: []qlog.Version{protocol.Version1, protocol.Version2},
					ChosenVersion:  protocol.Version2,
				},
			},
			eventRecorder.Events(qlog.VersionNegotiationReceived{}, qlog.VersionInformation{}),
		)
	})
}

func TestConnectionVersionNegotiationNoMatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newClientTestConnection(t,
			mockCtrl,
			&Config{Versions: []protocol.Version{protocol.Version1}},
			false,
			connectionOptTracer(&eventRecorder),
		)

		useLifecyclePacketPacker(t, mockCtrl, tc)
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
		tc.connRunner.EXPECT().Remove(gomock.Any())

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		vnp := getVersionNegotiationPacket(
			tc.destConnID,
			tc.srcConnID,
			[]protocol.Version{protocol.Version2},
		)
		_, _, vnpVersions, err := wire.ParseVersionNegotiationPacket(vnp.data)
		require.NoError(t, err)
		tc.conn.handlePacket(vnp)

		synctest.Wait()

		select {
		case err := <-errChan:
			var verr *VersionNegotiationError
			require.ErrorAs(t, err, &verr)
			require.Contains(t, verr.Theirs, protocol.Version2)
			require.Equal(t,
				[]qlogwriter.Event{
					qlog.VersionNegotiationReceived{
						Header: qlog.PacketHeaderVersionNegotiation{
							SrcConnectionID:  protocol.ArbitraryLenConnectionID(tc.destConnID.Bytes()),
							DestConnectionID: protocol.ArbitraryLenConnectionID(tc.srcConnID.Bytes()),
						},
						SupportedVersions: vnpVersions,
					},
					qlog.ConnectionClosed{
						Initiator: qlog.InitiatorLocal,
						Trigger:   qlog.ConnectionCloseTriggerVersionMismatch,
					},
				},
				eventRecorder.Events(qlog.VersionNegotiationReceived{}, qlog.ConnectionClosed{}),
			)
		default:
			t.Fatal("should have received a Version Negotiation packet")
		}
	})
}

func TestConnectionVersionNegotiationInvalidConnectionIDs(t *testing.T) {
	for _, versions := range []struct {
		name string
		list []protocol.Version
	}{
		{name: "supported version", list: []protocol.Version{protocol.Version2}},
		{name: "unsupported version", list: []protocol.Version{42}},
	} {
		for _, invalidID := range []string{"wrong source", "empty source", "oversized source", "wrong destination", "empty destination", "oversized destination", "swapped IDs"} {
			t.Run(versions.name+"/"+invalidID, func(t *testing.T) {
				var eventRecorder events.Recorder
				tc := newClientTestConnection(t, nil, nil, false, connectionOptTracer(&eventRecorder))
				src, dest := tc.destConnID.Bytes(), tc.srcConnID.Bytes()
				trigger := qlog.PacketDropUnexpectedSourceConnectionID
				switch invalidID {
				case "wrong source":
					src[0] ^= 0xff
				case "empty source":
					src = nil
				case "oversized source":
					src = append(src, make([]byte, 21-len(src))...)
				case "wrong destination":
					dest[0] ^= 0xff
					trigger = qlog.PacketDropUnknownConnectionID
				case "empty destination":
					dest = nil
					trigger = qlog.PacketDropUnknownConnectionID
				case "oversized destination":
					dest = append(dest, make([]byte, 21-len(dest))...)
					trigger = qlog.PacketDropUnknownConnectionID
				case "swapped IDs":
					src, dest = dest, src
				}
				p := receivedPacket{
					data:    wire.ComposeVersionNegotiation(dest, src, versions.list),
					buffer:  getPacketBuffer(),
					rcvTime: monotime.Now(),
				}
				processed, err := tc.conn.handleOnePacket(p, 0)
				require.NoError(t, err, "invalid connection IDs must not trigger version recreation")
				require.False(t, processed)
				require.Nil(t, tc.conn.closeErr.Load(), "invalid connection IDs must not close the connection")
				require.False(t, tc.conn.receivedFirstPacket)
				require.False(t, tc.conn.versionNegotiated)
				require.Zero(t, p.buffer.refCount)
				require.Equal(t, []qlogwriter.Event{
					qlog.PacketDropped{
						Header:  qlog.PacketHeader{PacketType: qlog.PacketTypeVersionNegotiation},
						Raw:     qlog.RawInfo{Length: int(p.Size())},
						Trigger: trigger,
					},
				}, eventRecorder.Events(qlog.PacketDropped{}, qlog.VersionNegotiationReceived{}, qlog.VersionInformation{}))

				// A discarded forgery must leave the connection able to negotiate a valid response.
				_, err = tc.conn.handleOnePacket(getVersionNegotiationPacket(tc.destConnID, tc.srcConnID, []protocol.Version{protocol.Version2}), 0)
				var recreate *errCloseForRecreating
				require.ErrorAs(t, err, &recreate)
				require.Equal(t, protocol.Version2, recreate.nextVersion)
			})
		}
	}
}

func TestConnectionVersionNegotiationInvalidPackets(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	var eventRecorder events.Recorder
	tc := newClientTestConnection(t,
		mockCtrl,
		nil,
		false,
		connectionOptTracer(&eventRecorder),
	)

	// offers the current version
	vnp := getVersionNegotiationPacket(
		tc.destConnID,
		tc.srcConnID,
		[]protocol.Version{1234, protocol.Version1},
	)
	wasProcessed, err := tc.conn.handleOnePacket(vnp, 0)
	require.NoError(t, err)
	require.False(t, wasProcessed)
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.PacketDropped{
				Header:  qlog.PacketHeader{PacketType: qlog.PacketTypeVersionNegotiation},
				Raw:     qlog.RawInfo{Length: int(vnp.Size())},
				Trigger: qlog.PacketDropUnexpectedVersion,
			},
		},
		eventRecorder.Events(qlog.PacketDropped{}),
	)
	require.True(t, mockCtrl.Satisfied())
	eventRecorder.Clear()

	// unparseable, since it's missing 2 bytes
	vnp.data = vnp.data[:len(vnp.data)-2]
	vnp.buffer = getPacketBuffer() // the first input was consumed
	wasProcessed, err = tc.conn.handleOnePacket(vnp, 0)
	require.NoError(t, err)
	require.False(t, wasProcessed)
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.PacketDropped{
				Header:  qlog.PacketHeader{PacketType: qlog.PacketTypeVersionNegotiation},
				Raw:     qlog.RawInfo{Length: int(vnp.Size())},
				Trigger: qlog.PacketDropHeaderParseError,
			},
		},
		eventRecorder.Events(qlog.PacketDropped{}),
	)
}

func getRetryPacket(t *testing.T, src, dest, origDest protocol.ConnectionID, token []byte) receivedPacket {
	hdr := wire.Header{
		Type:             protocol.PacketTypeRetry,
		SrcConnectionID:  src,
		DestConnectionID: dest,
		Token:            token,
		Version:          protocol.Version1,
	}
	b, err := (&wire.ExtendedHeader{Header: hdr}).Append(nil, protocol.Version1)
	require.NoError(t, err)
	tag := handshake.GetRetryIntegrityTag(b, origDest, protocol.Version1)
	b = append(b, tag[:]...)
	return receivedPacket{
		rcvTime: monotime.Now(),
		data:    b,
		buffer:  getPacketBuffer(),
	}
}

func TestConnectionRetryDrops(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	var eventRecorder events.Recorder
	unpacker := NewMockUnpacker(mockCtrl)
	tc := newClientTestConnection(t,
		mockCtrl,
		nil,
		false,
		connectionOptTracer(&eventRecorder),
		connectionOptUnpacker(unpacker),
	)

	newConnID := protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef})

	// invalid integrity tag
	retry := getRetryPacket(t, newConnID, tc.srcConnID, tc.destConnID, []byte("foobar"))
	retry.data[len(retry.data)-1]++
	wasProcessed, err := tc.conn.handleOnePacket(retry, 0)
	require.NoError(t, err)
	require.False(t, wasProcessed)
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketTypeRetry,
					SrcConnectionID:  newConnID,
					DestConnectionID: tc.srcConnID,
					Version:          protocol.Version1,
				},
				Raw:     qlog.RawInfo{Length: int(retry.Size())},
				Trigger: qlog.PacketDropPayloadDecryptError,
			},
		},
		eventRecorder.Events(qlog.PacketDropped{}),
	)
	eventRecorder.Clear()

	// receive a retry that doesn't change the connection ID
	retry = getRetryPacket(t, tc.destConnID, tc.srcConnID, tc.destConnID, []byte("foobar"))
	wasProcessed, err = tc.conn.handleOnePacket(retry, 0)
	require.NoError(t, err)
	require.False(t, wasProcessed)
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketTypeRetry,
					SrcConnectionID:  tc.destConnID,
					DestConnectionID: tc.srcConnID,
					Version:          protocol.Version1,
				},
				Raw:     qlog.RawInfo{Length: int(retry.Size())},
				Trigger: qlog.PacketDropUnexpectedPacket,
			},
		},
		eventRecorder.Events(qlog.PacketDropped{}),
	)
}

func TestConnectionRetryAfterReceivedPacket(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	var eventRecorder events.Recorder
	unpacker := NewMockUnpacker(mockCtrl)
	tc := newClientTestConnection(t,
		mockCtrl,
		nil,
		false,
		connectionOptTracer(&eventRecorder),
		connectionOptUnpacker(unpacker),
	)

	// receive a regular packet
	regular := getPacketWithPacketType(t, tc.srcConnID, protocol.PacketTypeInitial, 200)
	unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(
		&unpackedPacket{
			hdr:             &wire.ExtendedHeader{Header: wire.Header{Type: protocol.PacketTypeInitial}},
			encryptionLevel: protocol.EncryptionInitial,
		}, nil,
	)
	wasProcessed, err := tc.conn.handleOnePacket(receivedPacket{
		data:       regular,
		buffer:     getPacketBuffer(),
		rcvTime:    monotime.Now(),
		remoteAddr: tc.remoteAddr,
	}, 0)
	require.NoError(t, err)
	require.True(t, wasProcessed)

	require.Len(t, eventRecorder.Events(qlog.PacketReceived{}), 1)
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.VersionInformation{
				ChosenVersion:  protocol.Version1,
				ClientVersions: tc.conn.config.Versions,
			},
		},
		eventRecorder.Events(qlog.VersionInformation{}),
	)
	eventRecorder.Clear()

	// receive a retry
	retry := getRetryPacket(t, tc.destConnID, tc.srcConnID, tc.destConnID, []byte("foobar"))
	wasProcessed, err = tc.conn.handleOnePacket(retry, 0)
	require.NoError(t, err)
	require.False(t, wasProcessed)

	require.Equal(t,
		[]qlogwriter.Event{
			qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketTypeRetry,
					SrcConnectionID:  tc.conn.origDestConnID,
					DestConnectionID: tc.srcConnID,
					Version:          tc.conn.version,
				},
				Raw:     qlog.RawInfo{Length: int(retry.Size())},
				Trigger: qlog.PacketDropUnexpectedPacket,
			},
		},
		eventRecorder.Events(qlog.PacketDropped{}),
	)
	eventRecorder.Clear()
}

// RFC 9000, section 6.2: a client that has successfully processed a Retry
// must discard Version Negotiation, even one echoing the original Initial's IDs.
func TestConnectionVersionNegotiationAfterRetry(t *testing.T) {
	for _, versions := range []struct {
		name string
		list []protocol.Version
	}{
		{name: "alternate supported version", list: []protocol.Version{protocol.Version2}},
		{name: "no common version", list: []protocol.Version{1234}},
	} {
		t.Run("accepted Retry/"+versions.name, func(t *testing.T) {
			var eventRecorder events.Recorder
			tc := newClientTestConnection(t, nil, nil, false, connectionOptTracer(&eventRecorder))
			retryConnID := protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef})

			processed, err := tc.conn.handleOnePacket(getRetryPacket(t, retryConnID, tc.srcConnID, tc.destConnID, []byte("foobar")), 0)
			require.NoError(t, err)
			require.True(t, processed)
			require.True(t, tc.conn.receivedRetry)
			eventRecorder.Clear()

			p := getVersionNegotiationPacket(tc.destConnID, tc.srcConnID, versions.list)
			processed, err = tc.conn.handleOnePacket(p, 0)
			require.NoError(t, err, "Version Negotiation after Retry must not trigger version recreation")
			require.False(t, processed)
			require.Nil(t, tc.conn.closeErr.Load(), "Version Negotiation after Retry must not close the connection")
			require.False(t, tc.conn.versionNegotiated)
			require.Zero(t, p.buffer.refCount)
			require.Equal(t, []qlogwriter.Event{
				qlog.PacketDropped{
					Header:  qlog.PacketHeader{PacketType: qlog.PacketTypeVersionNegotiation},
					Raw:     qlog.RawInfo{Length: int(p.Size())},
					Trigger: qlog.PacketDropUnexpectedPacket,
				},
			}, eventRecorder.Events(qlog.PacketDropped{}, qlog.VersionNegotiationReceived{}, qlog.VersionInformation{}))

			// The accepted Retry's state survives the discarded packet.
			require.Equal(t, retryConnID, tc.conn.connIDManager.Get())
			require.Equal(t, retryConnID, tc.conn.handshakeDestConnID)
			require.NotNil(t, tc.conn.retrySrcConnID)
			require.Equal(t, retryConnID, *tc.conn.retrySrcConnID)
			require.Equal(t, []byte("foobar"), tc.conn.emission.packer.token)
		})
	}

	// A rejected Retry is not a successfully processed packet and must not
	// suppress a later Version Negotiation.
	for _, rejection := range []string{"invalid integrity tag", "unchanged source connection ID"} {
		t.Run("rejected Retry/"+rejection, func(t *testing.T) {
			tc := newClientTestConnection(t, nil, nil, false)
			var retry receivedPacket
			switch rejection {
			case "invalid integrity tag":
				retry = getRetryPacket(t, protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef}), tc.srcConnID, tc.destConnID, []byte("foobar"))
				retry.data[len(retry.data)-1]++
			case "unchanged source connection ID":
				retry = getRetryPacket(t, tc.destConnID, tc.srcConnID, tc.destConnID, []byte("foobar"))
			}
			processed, err := tc.conn.handleOnePacket(retry, 0)
			require.NoError(t, err)
			require.False(t, processed)
			require.False(t, tc.conn.receivedRetry)

			_, err = tc.conn.handleOnePacket(getVersionNegotiationPacket(tc.destConnID, tc.srcConnID, []protocol.Version{protocol.Version2}), 0)
			var recreate *errCloseForRecreating
			require.ErrorAs(t, err, &recreate)
			require.Equal(t, protocol.Version2, recreate.nextVersion)
		})
	}
}

func TestConnectionConnectionIDChanges(t *testing.T) {
	t.Run("with retry", func(t *testing.T) {
		testConnectionConnectionIDChanges(t, true)
	})
	t.Run("without retry", func(t *testing.T) {
		testConnectionConnectionIDChanges(t, false)
	})
}

func testConnectionConnectionIDChanges(t *testing.T, sendRetry bool) {
	synctest.Test(t, func(t *testing.T) {
		makeInitialPacket := func(t *testing.T, hdr *wire.ExtendedHeader) []byte {
			t.Helper()
			data, err := hdr.Append(nil, protocol.Version1)
			require.NoError(t, err)
			data = append(data, make([]byte, hdr.Length-protocol.ByteCount(hdr.PacketNumberLen))...)
			return data
		}

		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		unpacker := NewMockUnpacker(mockCtrl)
		tc := newClientTestConnection(t,
			mockCtrl,
			nil,
			false,
			connectionOptTracer(&eventRecorder),
			connectionOptUnpacker(unpacker),
		)

		dstConnID := tc.destConnID
		b := make([]byte, 3*10)
		rand.Read(b)
		newConnID := protocol.ParseConnectionID(b[:11])
		newConnID2 := protocol.ParseConnectionID(b[11:20])

		useLifecyclePacketPacker(t, mockCtrl, tc)

		var initialHeaders []*wire.ExtendedHeader
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(data []byte, _ uint16, _ protocol.ECN) error {
				headers, _ := parsePacket(t, bytes.Clone(data))
				for _, hdr := range headers {
					if hdr.Type == protocol.PacketTypeInitial {
						initialHeaders = append(initialHeaders, hdr)
					}
				}
				return nil
			},
		).AnyTimes()

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		require.Equal(t, dstConnID, tc.conn.connIDManager.Get())

		synctest.Wait()
		require.NotEmpty(t, initialHeaders)
		require.Equal(t, dstConnID, initialHeaders[len(initialHeaders)-1].DestConnectionID)
		require.Empty(t, initialHeaders[len(initialHeaders)-1].Token)

		var retryConnID protocol.ConnectionID
		if sendRetry {
			retryConnID = protocol.ParseConnectionID(b[20:30])
			initialHeaders = nil

			retry := getRetryPacket(t, retryConnID, tc.srcConnID, tc.destConnID, []byte("foobar"))
			tc.conn.handlePacket(retry)

			synctest.Wait()
			require.NotEmpty(t, initialHeaders)
			require.Equal(t, retryConnID, initialHeaders[len(initialHeaders)-1].DestConnectionID)
			require.Equal(t, []byte("foobar"), initialHeaders[len(initialHeaders)-1].Token)

			assert.Equal(t,
				[]qlogwriter.Event{
					qlog.PacketReceived{
						Header: qlog.PacketHeader{
							PacketType:       qlog.PacketTypeRetry,
							SrcConnectionID:  retryConnID,
							DestConnectionID: tc.srcConnID,
							Version:          protocol.Version1,
							Token:            &qlog.Token{Raw: []byte("foobar")},
						},
						Raw: qlog.RawInfo{Length: int(retry.Size())},
					},
				},
				eventRecorder.Events(qlog.PacketReceived{}, qlog.PacketDropped{}),
			)
		}
		eventRecorder.Clear()

		// Send the first packet. The server changes the connection ID to newConnID.
		hdr1 := wire.ExtendedHeader{
			Header: wire.Header{
				SrcConnectionID:  newConnID,
				DestConnectionID: tc.srcConnID,
				Type:             protocol.PacketTypeInitial,
				Length:           200,
				Version:          protocol.Version1,
			},
			PacketNumber:    1,
			PacketNumberLen: protocol.PacketNumberLen2,
		}
		hdr2 := hdr1
		hdr2.SrcConnectionID = newConnID2

		unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(
			&unpackedPacket{hdr: &hdr1, encryptionLevel: protocol.EncryptionInitial}, nil,
		)
		eventRecorder.Clear()
		packet1 := getLongHeaderPacket(t, tc.remoteAddr, &hdr1, make([]byte, 198))
		tc.conn.handlePacket(packet1)

		synctest.Wait()

		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketReceived{
					Header: qlog.PacketHeader{
						PacketType:       qlog.PacketTypeInitial,
						SrcConnectionID:  newConnID,
						DestConnectionID: tc.srcConnID,
						PacketNumber:     1,
						Version:          protocol.Version1,
					},
					Raw:                     qlog.RawInfo{Length: int(packet1.Size()), PayloadLength: int(hdr1.Length)},
					DatagramPayloadChecksum: qlog.CalculateDatagramPayloadChecksum(packet1.data),
					Frames:                  []qlog.Frame{},
				},
			},
			eventRecorder.Events(qlog.PacketReceived{}, qlog.PacketDropped{}),
		)
		eventRecorder.Clear()

		// Send the second packet. We refuse to accept it, because the connection ID is changed again.
		packet2 := receivedPacket{data: makeInitialPacket(t, &hdr2), buffer: getPacketBuffer(), rcvTime: monotime.Now(), remoteAddr: tc.remoteAddr}
		tc.conn.handlePacket(packet2)

		synctest.Wait()

		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketDropped{
					Header: qlog.PacketHeader{
						PacketType:   qlog.PacketTypeInitial,
						PacketNumber: protocol.InvalidPacketNumber,
					},
					Raw:                     qlog.RawInfo{Length: int(packet2.Size())},
					DatagramPayloadChecksum: qlog.CalculateDatagramPayloadChecksum(packet2.data),
					Trigger:                 qlog.PacketDropUnknownConnectionID,
				},
			},
			eventRecorder.Events(qlog.PacketDropped{}, qlog.PacketReceived{}),
		)
		// the connection ID should not have changed
		require.Equal(t, newConnID, tc.conn.connIDManager.Get())

		// test teardown
		tc.connRunner.EXPECT().Remove(gomock.Any())
		tc.conn.destroy(nil)

		synctest.Wait()

		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("should have shut down")
		}
	})
}

// When the connection is closed before sending the first packet,
// we don't send a CONNECTION_CLOSE.
// This can happen if there's something wrong the tls.Config, and
// crypto/tls refuses to start the handshake.
func TestConnectionEarlyClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		cryptoSetup := mocks.NewMockCryptoSetup(mockCtrl)
		tc := newClientTestConnection(t,
			mockCtrl,
			nil,
			false,
			connectionOptTracer(&eventRecorder),
			connectionOptCryptoSetup(cryptoSetup),
		)

		tc.conn.sentFirstPacket = false
		cryptoSetup.EXPECT().StartHandshake(gomock.Any()).Do(func(context.Context) error {
			tc.conn.closeLocal(errors.New("early error"))
			return nil
		})
		cryptoSetup.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent})
		cryptoSetup.EXPECT().Close()
		tc.connRunner.EXPECT().Remove(gomock.Any())

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		synctest.Wait()

		select {
		case err := <-errChan:
			require.Error(t, err)
			require.ErrorContains(t, err, "early error")
			code := qerr.InternalError
			require.Equal(t,
				[]qlogwriter.Event{
					qlog.ConnectionClosed{
						Initiator:       qlog.InitiatorLocal,
						ConnectionError: &code,
						Reason:          "early error",
					},
				},
				eventRecorder.Events(qlog.ConnectionClosed{}),
			)
		default:
			t.Fatal("should have shut down")
		}
	})
}

func TestConnectionPathValidation(t *testing.T) {
	for _, test := range pathChangeMTUDiscoveryTests {
		t.Run(test.name, func(t *testing.T) {
			t.Run("NAT rebinding", func(t *testing.T) {
				testConnectionPathValidation(t, true, test.disableDiscovery, test.df)
			})

			t.Run("intentional migration", func(t *testing.T) {
				testConnectionPathValidation(t, false, test.disableDiscovery, test.df)
			})
		})
	}
}

// dfTestSendConn reports the chosen DF capability for the wrapped connection.
type dfTestSendConn struct {
	sendConn
	df bool
}

func (c *dfTestSendConn) capabilities() connCapabilities {
	caps := c.sendConn.capabilities()
	caps.DF = c.df
	return caps
}

func testConnectionPathValidation(t *testing.T, isNATRebinding, disableDiscovery, df bool) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		unpacker := NewMockUnpacker(mockCtrl)
		tc := newServerTestConnection(
			t,
			mockCtrl,
			&Config{DisablePathMTUDiscovery: disableDiscovery},
			false,
			connectionOptUnpacker(unpacker),
			connectionOptHandshakeConfirmed(),
			connectionOptRTT(time.Second),
		)
		tc.conn.conn = &dfTestSendConn{sendConn: tc.conn.conn, df: df}
		useSchedulingPacketPacker(t, mockCtrl, tc, nil)
		// Ordinary writes retain the fixture's fixed destination ID across migration.
		connIDLen := tc.conn.connIDManager.Get().Len()
		var queued [][]byte
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(data []byte, _ uint16, _ protocol.ECN) error {
				queued = append(queued, bytes.Clone(data))
				return nil
			},
		).AnyTimes()
		require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456}))

		newRemoteAddr := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1234}
		require.NotEqual(t, tc.remoteAddr, newRemoteAddr)

		errChan := make(chan error, 1)
		defer func() {
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			select {
			case err := <-errChan:
				assert.NoError(t, err)
			default:
				t.Error("connection did not stop")
				return // The worker may still own the observations.
			}
			// run joins the send worker. Check every write, even after an earlier failure.
			for i, packet := range queued {
				frames, err := decodeSchedulingFrames(packet, connIDLen)
				if !assert.NoError(t, err, "queued path write %d", i) {
					continue
				}
				for _, frame := range frames {
					_, isChallenge := frame.(*wire.PathChallengeFrame)
					assert.False(t, isChallenge, "queued path write %d: probes use the direct destination", i)
				}
			}
		}()
		go func() { errChan <- tc.conn.run() }()

		probeSent := make(chan struct{})
		var probe []byte
		var probeConnID protocol.ConnectionID
		payload := []byte{0} // PADDING frame
		if isNATRebinding {
			payload = []byte{1} // PING frame
		}
		gomock.InOrder(
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
			),
			tc.sendConn.EXPECT().WriteTo(gomock.Any(), newRemoteAddr, packetInfo{}).DoAndReturn(
				func(data []byte, _ net.Addr, _ packetInfo) error {
					probe = bytes.Clone(data)
					// WriteTo runs synchronously on the connection goroutine.
					probeConnID = tc.conn.connIDManager.Get()
					close(probeSent)
					return nil
				},
			),
		)

		tc.conn.handlePacket(receivedPacket{
			data:       make([]byte, 400),
			buffer:     getPacketBuffer(),
			remoteAddr: newRemoteAddr,
			rcvTime:    monotime.Now(),
		})

		synctest.Wait()

		select {
		case <-probeSent:
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}

		pathChallenge, err := decodeSchedulingProbe(probe, probeConnID)
		require.NoError(t, err, "direct path probe")

		// TestEmissionDirectProbe covers temporary-storage release at this handoff.

		// Receive a packed containing a PATH_RESPONSE frame.
		// Only if the first packet received on the path was a probing packet
		// (i.e. we're dealing with a NAT rebinding), this makes us switch to the new path.
		migrated := make(chan struct{})
		data, err := (&wire.PathResponseFrame{Data: pathChallenge.Data}).Append(nil, protocol.Version1)
		require.NoError(t, err)
		calls := []any{
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(11), protocol.PacketNumberLen2, protocol.KeyPhaseZero, data, nil,
			),
		}
		if isNATRebinding {
			calls = append(calls,
				tc.sendConn.EXPECT().ChangeRemoteAddr(newRemoteAddr, gomock.Any()).Do(
					func(net.Addr, packetInfo) { close(migrated) },
				),
			)
		}

		gomock.InOrder(calls...)
		require.Equal(t, tc.remoteAddr, tc.conn.RemoteAddr())
		// the PATH_RESPONSE can be sent on the old path, if the client is just probing the new path
		addr := tc.remoteAddr
		if isNATRebinding {
			addr = newRemoteAddr
		}
		tc.conn.handlePacket(receivedPacket{
			data:       make([]byte, 100),
			buffer:     getPacketBuffer(),
			remoteAddr: addr,
			rcvTime:    monotime.Now(),
		})

		synctest.Wait()

		if !isNATRebinding {
			// If the first packet was a probing packet, we only switch to the new path when we
			// receive a non-probing packet on that path.
			select {
			case <-migrated:
				t.Fatal("didn't expect a migration yet")
			default:
			}

			payload := []byte{1} // PING frame
			payload, err = (&wire.PathResponseFrame{Data: pathChallenge.Data}).Append(payload, protocol.Version1)
			require.NoError(t, err)
			gomock.InOrder(
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(12), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
				),
				tc.sendConn.EXPECT().ChangeRemoteAddr(newRemoteAddr, gomock.Any()).Do(
					func(net.Addr, packetInfo) { close(migrated) },
				),
			)
			tc.conn.handlePacket(receivedPacket{
				data:       make([]byte, 100),
				buffer:     getPacketBuffer(),
				remoteAddr: newRemoteAddr,
				rcvTime:    monotime.Now(),
			})
		}

		synctest.Wait()

		select {
		case <-migrated:
		default:
			t.Fatal("should have migrated")
		}
		// The finder was reset before the rebind that closed migrated.
		require.False(t, tc.conn.mtuDiscoverer.ShouldSendProbe(monotime.Now()), "no probe immediately after the switch")
		require.Equal(t, !disableDiscovery && df, tc.conn.mtuDiscoverer.ShouldSendProbe(monotime.Now().Add(time.Hour)), "MTU probe due")
	})
}

func TestConnectionMigrationServer(t *testing.T) {
	tc := newServerTestConnection(t, nil, nil, false)
	_, err := tc.conn.AddPath(&Transport{})
	require.Error(t, err)
	require.ErrorContains(t, err, "server cannot initiate connection migration")
}

func TestConnectionAddPathConcurrentPathSwitch(t *testing.T) {
	ctrl := gomock.NewController(t)
	c := &Conn{
		conn:       NewMockSendConn(ctrl),
		peerParams: &wire.TransportParameters{},
	}
	c.emission.conn = &c.conn
	oldQueue := NewMockSender(ctrl)
	oldQueue.EXPECT().Close()
	c.emission.queue = oldQueue
	c.pathManagerOutgoing.Store(newPathManagerOutgoing(nil, nil, nil, func() {}, nil))
	target := &Transport{Conn: newUDPConnLocalhost(t)}
	defer target.Close()

	nextConn := NewMockSendConn(ctrl)
	start := make(chan struct{})
	switched := make(chan struct{})
	go func() {
		<-start
		c.emission.replacePath(nextConn, nil)
		close(switched)
	}()
	close(start)
	path, err := c.AddPath(target)
	<-switched
	require.NoError(t, err)
	require.NotNil(t, path)
}

func TestConnectionMigration(t *testing.T) {
	t.Run("disabled", func(t *testing.T) {
		testConnectionMigration(t, false)
	})

	t.Run("enabled", func(t *testing.T) {
		testConnectionMigration(t, true)
	})
}

func testConnectionMigration(t *testing.T, enabled bool) {
	mockCtrl := gomock.NewController(t)
	tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptHandshakeConfirmed())
	useSchedulingPacketPacker(t, mockCtrl, tc, nil)
	require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID:       tc.destConnID,
		OriginalDestinationConnectionID: tc.destConnID,
		DisableActiveMigration:          !enabled,
	}))

	tr := &Transport{
		Conn:               newUDPConnLocalhost(t),
		ConnectionIDLength: tc.srcConnID.Len(),
		StatelessResetKey:  &StatelessResetKey{},
	}
	defer tr.Close()
	path, err := tc.conn.AddPath(tr)
	if !enabled {
		require.Error(t, err)
		require.ErrorContains(t, err, "server disabled connection migration")
		return
	}
	require.NoError(t, err)
	require.NotNil(t, path)

	// Receive probes at a real local destination through the alternate transport.
	conn := newUDPConnLocalhost(t)
	remoteAddr := tc.conn.RemoteAddr().(*net.UDPAddr)
	*remoteAddr = *conn.LocalAddr().(*net.UDPAddr)
	tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any())
	// add a new connection ID, so the path can be probed
	_, err = tc.conn.handleFrame(&wire.NewConnectionIDFrame{
		SequenceNumber: 1,
		ConnectionID:   protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
	}, protocol.EncryptionInitial, tc.destConnID, monotime.Now())
	require.NoError(t, err)
	errChan := make(chan error, 1)
	go func() { errChan <- tc.conn.run() }()

	// Adding the path initialized the transport.
	// We can test this by triggering a stateless reset.
	_, err = conn.WriteTo(append([]byte{0x40}, make([]byte, 100)...), tr.Conn.LocalAddr())
	require.NoError(t, err)
	conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err = conn.ReadFrom(make([]byte, 100))
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	probeDone := make(chan error, 1)
	go func() { probeDone <- path.Probe(ctx) }()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
	data := make([]byte, 1500)
	n, addr, err := conn.ReadFrom(data)
	require.NoError(t, err)
	require.Equal(t, tr.Conn.LocalAddr(), addr)
	data = data[:n]
	require.Equal(t, []byte{1, 2, 3, 4}, data[1:5])
	hdrLen, _, _, _, err := wire.ParseShortHeader(data, 4)
	require.NoError(t, err)
	parser := wire.NewFrameParser(true, false, false)
	payload := data[hdrLen : len(data)-7]
	typ, consumed, err := parser.ParseType(payload, protocol.Encryption1RTT)
	require.NoError(t, err)
	frame, _, err := parser.ParseLessCommonFrame(typ, payload[consumed:], protocol.Version1)
	require.NoError(t, err)
	require.IsType(t, &wire.PathChallengeFrame{}, frame)
	cancel()
	require.ErrorIs(t, <-probeDone, context.Canceled)

	// teardown
	tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
	tc.connRunner.EXPECT().RemoveResetToken(gomock.Any()).MaxTimes(1)
	tc.conn.destroy(nil)
	select {
	case <-errChan:
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

// After a path change, MTU discovery resumes only where handshake confirmation
// would start it: discovery is enabled and the active socket sets DF.
var pathChangeMTUDiscoveryTests = []struct {
	name             string
	disableDiscovery bool
	df               bool
}{
	{name: "discovery disabled", disableDiscovery: true, df: true},
	{name: "DF unavailable"},
	{name: "discovery enabled", df: true},
}

func TestConnectionMigrationMTUDiscovery(t *testing.T) {
	for _, test := range pathChangeMTUDiscoveryTests {
		t.Run(test.name, func(t *testing.T) {
			mockCtrl := gomock.NewController(t)
			sender := NewMockSender(mockCtrl)
			// The original socket reports no DF, so only the new path's socket can permit probing.
			tc := newClientTestConnection(t, mockCtrl,
				&Config{DisablePathMTUDiscovery: test.disableDiscovery},
				false,
				connectionOptSender(sender),
				connectionOptHandshakeConfirmed(),
			)
			require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       tc.destConnID,
				OriginalDestinationConnectionID: tc.destConnID,
				MaxUDPPayloadSize:               1456,
			}))
			tc.conn.applyTransportParameters()

			raw := NewMockRawConn(mockCtrl)
			raw.EXPECT().LocalAddr().Return(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4321}).AnyTimes()
			raw.EXPECT().capabilities().Return(connCapabilities{DF: test.df}).AnyTimes()
			sender.EXPECT().Close()
			now := monotime.Now()
			tc.conn.switchToNewPath(&Transport{conn: raw}, now)
			// Closing joins the new path's send worker.
			defer tc.conn.emission.queue.Close()

			require.False(t, tc.conn.mtuDiscoverer.ShouldSendProbe(now), "no probe immediately after the switch")
			intent := tc.conn.prepareEmission(now.Add(time.Hour))
			require.Equal(t, !test.disableDiscovery && test.df, intent.mtu != nil, "MTU probe selected")
		})
	}
}

// migratedPathSize records the size a path change gives congestion control.
type migratedPathSize struct {
	ackhandler.SentPacketHandler
	size protocol.ByteCount
}

func (h *migratedPathSize) MigratedPath(now monotime.Time, size protocol.ByteCount) {
	h.size = size
	h.SentPacketHandler.MigratedPath(now, size)
}

// A path change restarts at the connection's effective initial size, and datagram
// admission follows it: a datagram that fit the old path is refused, not dropped later.
func TestPathChangeInitialPacketSize(t *testing.T) {
	for _, start := range []struct {
		name     string
		size     uint16
		fallback bool
		want     protocol.ByteCount
	}{
		{"unset", 0, false, protocol.InitialPacketSize},
		{"unset fallback", 0, true, protocol.MinInitialPacketSize},
		{"explicit", 1350, false, 1350},
	} {
		conf := &Config{InitialPacketSize: start.size, EnableDatagrams: true}
		// growPath takes the fallback if required, grows discovery on the old path and returns a
		// payload that fits the grown path but not the start size.
		growPath := func(t *testing.T, c *Conn, now monotime.Time) []byte {
			t.Helper()
			if start.fallback {
				c.handshakeSendFeedback.publish(c.pathGeneration)
				c.applyHandshakeMTUFallback()
			}
			c.peerParams = &wire.TransportParameters{MaxUDPPayloadSize: 1500, MaxDatagramFrameSize: wire.MaxDatagramSize, ActiveConnectionIDLimit: 2}
			c.applyTransportParameters()
			c.handshakeConfirmed = true
			ping, _ := c.mtuDiscoverer.GetPing(now)
			ping.Handler.OnAcked(ping.Frame)
			// As the ACK path does once a probe is acknowledged.
			c.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(c.mtuDiscoverer.CurrentSize())))
			payload := make([]byte, estimateMaxPayloadSize(start.want)+1)
			require.NoError(t, c.SendDatagram(payload), "fits the grown path")
			return payload
		}
		requirePathStart := func(t *testing.T, c *Conn, congestion *migratedPathSize, payload []byte) {
			t.Helper()
			require.Equal(t, start.want, congestion.size, "congestion reset")
			require.Equal(t, start.want, c.maxPacketSize())
			require.EqualValues(t, estimateMaxPayloadSize(start.want), c.maxPayloadSizeEstimate.Load())
			var tooLarge *DatagramTooLargeError
			require.ErrorAs(t, c.SendDatagram(payload), &tooLarge)
			require.EqualValues(t, estimateMaxPayloadSize(start.want), tooLarge.MaxDatagramPayloadSize)
			require.NoError(t, c.SendDatagram(payload[:len(payload)-1]))
		}

		t.Run(start.name+"/client migration", func(t *testing.T) {
			mockCtrl := gomock.NewController(t)
			sender := NewMockSender(mockCtrl)
			c := newClientTestConnection(t, mockCtrl, conf.Clone(), false, connectionOptSender(sender)).conn
			now := monotime.Now()
			payload := growPath(t, c, now)
			congestion := &migratedPathSize{SentPacketHandler: c.sentPacketHandler}
			c.sentPacketHandler = congestion

			raw := NewMockRawConn(mockCtrl)
			raw.EXPECT().LocalAddr().Return(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4321}).AnyTimes()
			raw.EXPECT().capabilities().Return(connCapabilities{}).AnyTimes()
			sender.EXPECT().Close()
			c.switchToNewPath(&Transport{conn: raw}, now)
			// Closing joins the new path's send worker.
			defer c.emission.queue.Close()
			requirePathStart(t, c, congestion, payload)
		})

		t.Run(start.name+"/server path switch", func(t *testing.T) {
			mockCtrl := gomock.NewController(t)
			unpacker := NewMockUnpacker(mockCtrl)
			tc := newServerTestConnection(t, mockCtrl, conf.Clone(), false, connectionOptUnpacker(unpacker))
			c := tc.conn
			now := monotime.Now()
			payload := growPath(t, c, now)
			congestion := &migratedPathSize{SentPacketHandler: c.sentPacketHandler}
			c.sentPacketHandler = congestion

			// Validate the new path, so that its next non-probing packet switches to it.
			newRemoteAddr := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1234}
			c.pathManager = newPathManager(
				func(pathID) (protocol.ConnectionID, bool) {
					return protocol.ParseConnectionID([]byte{1, 2, 3, 4}), true
				},
				func(pathID) {},
				func() time.Duration { return 200 * time.Millisecond },
				utils.DefaultLogger,
			)
			_, frames, _ := handlePathPacket(t, c.pathManager, newRemoteAddr, now, protocol.MinInitialPacketSize, nil, false)
			require.Len(t, frames, 1)
			challenge := frames[0].Frame.(*wire.PathChallengeFrame)
			c.pathManager.HandlePathResponseFrame(&wire.PathResponseFrame{Data: challenge.Data}, now)

			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{1}, nil, // PING
			)
			tc.sendConn.EXPECT().ChangeRemoteAddr(newRemoteAddr, gomock.Any())
			_, err := c.handleShortHeaderPacket(receivedPacket{
				data:       make([]byte, 10),
				buffer:     getPacketBuffer(),
				remoteAddr: newRemoteAddr,
				rcvTime:    now,
			}, false, 0)
			require.NoError(t, err)
			require.EqualValues(t, 1, c.pathGeneration, "switched paths")
			requirePathStart(t, c, congestion, payload)
		})
	}
}

func TestConnectionDatagrams(t *testing.T) {
	t.Run("disabled", func(t *testing.T) {
		testConnectionDatagrams(t, false)
	})
	t.Run("enabled", func(t *testing.T) {
		testConnectionDatagrams(t, true)
	})
}

func testConnectionDatagrams(t *testing.T, enabled bool) {
	tc := newServerTestConnection(t, nil, &Config{EnableDatagrams: enabled}, false)

	data, err := (&wire.DatagramFrame{Data: []byte("foo"), DataLenPresent: true}).Append(nil, protocol.Version1)
	require.NoError(t, err)
	data, err = (&wire.DatagramFrame{Data: []byte("bar")}).Append(data, protocol.Version1)
	require.NoError(t, err)
	_, _, _, err = tc.conn.handleFrames(data, protocol.ConnectionID{}, protocol.Encryption1RTT, nil, monotime.Now())

	if !enabled {
		require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.FrameEncodingError, FrameType: uint64(wire.FrameTypeDatagramWithLength)})
		return
	}

	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	d, err := tc.conn.ReceiveDatagram(ctx)
	require.NoError(t, err)
	require.Equal(t, []byte("foo"), d)
	d, err = tc.conn.ReceiveDatagram(ctx)
	require.NoError(t, err)
	require.Equal(t, []byte("bar"), d)
}

// Code compiled against upstream quic-go finds the discard count by interface
// assertion. It counts full-queue discards and reads the same after close.
func TestConnectionDatagramReceiveDropsV1(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		tc := newServerTestConnection(t, mockCtrl, &Config{EnableDatagrams: true}, false)
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		drops, ok := any(tc.conn).(interface{ DatagramReceiveDropsV1() uint64 })
		require.True(t, ok)
		require.Zero(t, drops.DatagramReceiveDropsV1())

		frame, err := (&wire.DatagramFrame{Data: []byte("x")}).Append(nil, protocol.Version1)
		require.NoError(t, err)
		for range maxDatagramRcvQueueLen + 3 {
			_, _, _, err := tc.conn.handleFrames(frame, protocol.ConnectionID{}, protocol.Encryption1RTT, nil, monotime.Now())
			require.NoError(t, err)
		}
		require.EqualValues(t, 3, drops.DatagramReceiveDropsV1())

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()
		tc.conn.destroy(&StatelessResetError{})
		synctest.Wait()
		select {
		case err := <-errChan:
			require.Error(t, err)
		default:
			t.Fatal("connection was not closed")
		}
		require.EqualValues(t, 3, drops.DatagramReceiveDropsV1())
	})
}

// Payloads withheld before the receive phase opens, and frames rejected as
// protocol violations, never reach the queue and are not counted.
func TestConnectionDatagramReceiveDropsExclusions(t *testing.T) {
	appendDatagram := func(t *testing.T, size int) []byte {
		t.Helper()
		b, err := (&wire.DatagramFrame{Data: make([]byte, size)}).Append(nil, protocol.Version1)
		require.NoError(t, err)
		return b
	}

	t.Run("withheld before the receive phase opens", func(t *testing.T) {
		tc := newServerTestConnection(t, nil, &Config{EnableDatagrams: true}, false)
		tc.conn.installReceivePhase(true)
		frame := appendDatagram(t, 1)
		for range maxDatagramRcvQueueLen + 5 {
			_, _, _, err := tc.conn.handleFrames(frame, protocol.ConnectionID{}, protocol.Encryption1RTT, nil, monotime.Now())
			require.NoError(t, err)
		}
		require.Zero(t, tc.conn.DatagramReceiveDropsV1())
	})

	t.Run("protocol violation", func(t *testing.T) {
		tc := newServerTestConnection(t, nil, &Config{EnableDatagrams: true}, false)
		for range maxDatagramRcvQueueLen {
			_, _, _, err := tc.conn.handleFrames(appendDatagram(t, 1), protocol.ConnectionID{}, protocol.Encryption1RTT, nil, monotime.Now())
			require.NoError(t, err)
		}
		// The queue is full, so only validation keeps this frame from counting.
		_, _, _, err := tc.conn.handleFrames(appendDatagram(t, int(wire.MaxDatagramSize)), protocol.ConnectionID{}, protocol.Encryption1RTT, nil, monotime.Now())
		require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
		require.Zero(t, tc.conn.DatagramReceiveDropsV1())
	})
}

func TestConnectionSkippedStreamFrameMetadata(t *testing.T) {
	tc := newServerTestConnection(t, nil, nil, false)
	// Stream 5 is a locally initiated stream that was never opened.
	data, err := (&wire.StopSendingFrame{StreamID: 5}).Append(nil, protocol.Version1)
	require.NoError(t, err)
	data, err = (&wire.StreamFrame{
		StreamID: 0, Offset: 17, Fin: true,
		Data: make([]byte, protocol.MinStreamFrameBufferSize),
	}).Append(data, protocol.Version1)
	require.NoError(t, err)
	var logged []qlog.Frame
	_, _, _, err = tc.conn.handleFrames(data, protocol.ConnectionID{}, protocol.Encryption1RTT,
		func(frames []qlog.Frame) { logged = frames }, monotime.Now())
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.StreamStateError})
	require.Len(t, logged, 2)
	require.Equal(t, &qlog.StreamFrame{StreamID: 0, Offset: 17, Length: protocol.MinStreamFrameBufferSize, Fin: true}, logged[1].Frame)
}

func TestConnectionZeroRTTOpenStreamConcurrentTransportParameters(t *testing.T) {
	const (
		oldBidiWindow protocol.ByteCount = 1024
		newBidiWindow protocol.ByteCount = 2048
		oldUniWindow  protocol.ByteCount = 4096
		newUniWindow  protocol.ByteCount = 8192
		streamsPerRun                    = 16
	)

	ctrl := gomock.NewController(t)
	cs := mocks.NewMockCryptoSetup(ctrl)
	cs.EXPECT().ConnectionState().Return(handshake.ConnectionState{Used0RTT: true}).AnyTimes()
	tc := newClientTestConnection(t, ctrl, nil, true, connectionOptCryptoSetup(cs))
	tc.connRunner.EXPECT().Add(gomock.Any(), gomock.Any()).Return(true).AnyTimes()
	c := tc.conn

	zeroRTTParams := &wire.TransportParameters{
		InitialSourceConnectionID:       c.handshakeDestConnID,
		OriginalDestinationConnectionID: c.origDestConnID,
		ActiveConnectionIDLimit:         2,
		InitialMaxData:                  1 << 20,
		MaxBidiStreamNum:                1000,
		MaxUniStreamNum:                 1000,
		InitialMaxStreamDataBidiLocal:   oldBidiWindow,
		InitialMaxStreamDataBidiRemote:  oldBidiWindow,
		InitialMaxStreamDataUni:         oldUniWindow,
	}
	oneRTTParams := &wire.TransportParameters{
		InitialSourceConnectionID:       c.handshakeDestConnID,
		OriginalDestinationConnectionID: c.origDestConnID,
		ActiveConnectionIDLimit:         2,
		InitialMaxData:                  1 << 20,
		MaxBidiStreamNum:                1000,
		MaxUniStreamNum:                 1000,
		InitialMaxStreamDataBidiLocal:   newBidiWindow,
		InitialMaxStreamDataBidiRemote:  newBidiWindow,
		InitialMaxStreamDataUni:         newUniWindow,
	}

	c.restoreTransportParameters(zeroRTTParams)

	for range 20 {
		c.restoreTransportParameters(zeroRTTParams)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		bidiWindows := make([]protocol.ByteCount, streamsPerRun)
		bidiErrs := make([]error, streamsPerRun)
		go func() {
			defer wg.Done()
			<-start
			for i := range streamsPerRun {
				str, err := c.OpenStream()
				if err != nil {
					bidiErrs[i] = err
					return
				}
				bidiWindows[i] = str.sendStr.flowController.SendWindowSize()
			}
		}()

		uniWindows := make([]protocol.ByteCount, streamsPerRun)
		uniErrs := make([]error, streamsPerRun)
		go func() {
			defer wg.Done()
			<-start
			for i := range streamsPerRun {
				str, err := c.OpenUniStream()
				if err != nil {
					uniErrs[i] = err
					return
				}
				uniWindows[i] = str.flowController.SendWindowSize()
			}
		}()

		close(start)
		require.NoError(t, c.handleTransportParameters(oneRTTParams))
		wg.Wait()

		for i, err := range bidiErrs {
			require.NoError(t, err, "bidi stream %d", i)
		}
		for i, err := range uniErrs {
			require.NoError(t, err, "uni stream %d", i)
		}
		for _, w := range bidiWindows {
			require.True(t, w == oldBidiWindow || w == newBidiWindow, "unexpected bidi initial send window: %d", w)
		}
		for _, w := range uniWindows {
			require.True(t, w == oldUniWindow || w == newUniWindow, "unexpected uni initial send window: %d", w)
		}
	}
}

func TestConnectionZeroRTTAddPathConcurrentTransportParameters(t *testing.T) {
	ctrl := gomock.NewController(t)
	cs := mocks.NewMockCryptoSetup(ctrl)
	cs.EXPECT().ConnectionState().Return(handshake.ConnectionState{Used0RTT: true}).AnyTimes()
	tc := newClientTestConnection(t, ctrl, nil, true, connectionOptCryptoSetup(cs))
	tc.connRunner.EXPECT().Add(gomock.Any(), gomock.Any()).Return(true).AnyTimes()
	c := tc.conn

	target := &Transport{Conn: newUDPConnLocalhost(t)}
	defer target.Close()

	zeroRTTParams := &wire.TransportParameters{
		InitialSourceConnectionID:       c.handshakeDestConnID,
		OriginalDestinationConnectionID: c.origDestConnID,
		ActiveConnectionIDLimit:         2,
		DisableActiveMigration:          false,
	}
	oneRTTDisabled := &wire.TransportParameters{
		InitialSourceConnectionID:       c.handshakeDestConnID,
		OriginalDestinationConnectionID: c.origDestConnID,
		ActiveConnectionIDLimit:         2,
		DisableActiveMigration:          true,
	}

	for range 20 {
		c.restoreTransportParameters(zeroRTTParams)

		start := make(chan struct{})
		done := make(chan struct{})
		var errs []error
		go func() {
			defer close(done)
			<-start
			for range 8 {
				_, err := c.AddPath(target)
				if err != nil {
					errs = append(errs, err)
				}
			}
		}()

		close(start)
		require.NoError(t, c.handleTransportParameters(oneRTTDisabled))
		<-done

		for _, err := range errs {
			require.EqualError(t, err, "server disabled connection migration")
		}
		_, err := c.AddPath(target)
		require.EqualError(t, err, "server disabled connection migration")
	}
}

func TestConnectionStateQueueBackedPeerDatagramLimit(t *testing.T) {
	t.Run("before_installation_no_raw_fallback_and_lock_free_readback", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		cs := mocks.NewMockCryptoSetup(ctrl)
		cs.EXPECT().ConnectionState().Return(handshake.ConnectionState{}).AnyTimes()
		sendConn := NewMockSendConn(ctrl)
		sendConn.EXPECT().capabilities().Return(connCapabilities{GSO: true}).AnyTimes()

		c := &Conn{
			conn:                sendConn,
			config:              &Config{EnableDatagrams: true, EnableStreamResetPartialDelivery: true},
			cryptoStreamHandler: cs,
			version:             protocol.Version1,
			peerParams: &wire.TransportParameters{
				MaxDatagramFrameSize: wire.MaxDatagramSize,
				EnableResetStreamAt:  true,
			},
		}
		c.emission.conn = &c.conn

		// Without a queue, raw peerParams.MaxDatagramFrameSize does not enable sends or remote capability.
		require.Zero(t, c.peerDatagramLimit())
		require.EqualError(t, c.SendDatagram([]byte{}), errDatagramSupportDisabled.Error())
		state := c.ConnectionState()
		require.False(t, state.SupportsDatagrams.Remote)
		require.True(t, state.SupportsStreamResetPartialDelivery.Remote)
		require.True(t, state.SupportsDatagrams.Local)
		require.True(t, state.SupportsStreamResetPartialDelivery.Local)
		require.True(t, state.GSO)

		// With an uninstalled queue, public preflight and ConnectionState still report disabled
		// while direct low-level queue admission retains its uninstalled fixture behavior.
		c.datagramQueue = newDatagramQueue(func() {}, utils.DefaultLogger)
		require.Zero(t, c.peerDatagramLimit())
		require.False(t, c.ConnectionState().SupportsDatagrams.Remote)
		require.EqualError(t, c.SendDatagram([]byte{}), errDatagramSupportDisabled.Error())
		require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("fixture")}))
		c.datagramQueue.Pop()

		// Once installed on the queue, ConnectionState reads the effective limit without taking sendMx.
		c.setPeerDatagramLimit(wire.MaxDatagramSize)
		c.datagramQueue.sendMx.Lock()
		state = c.ConnectionState()
		c.datagramQueue.sendMx.Unlock()
		require.True(t, state.SupportsDatagrams.Remote)
		require.EqualValues(t, wire.MaxDatagramSize, c.peerDatagramLimit())
	})

	t.Run("concurrent_param_replacement_retains_effective_limit_while_deferred", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		cs := mocks.NewMockCryptoSetup(ctrl)
		cs.EXPECT().ConnectionState().Return(handshake.ConnectionState{Used0RTT: true}).AnyTimes()
		tc := newClientTestConnection(t, ctrl, &Config{EnableDatagrams: true, DisablePathMTUDiscovery: true}, true, connectionOptCryptoSetup(cs))
		tc.connRunner.EXPECT().Add(gomock.Any(), gomock.Any()).Return(true).AnyTimes()
		c := tc.conn

		oldParams := &wire.TransportParameters{
			InitialSourceConnectionID:       c.handshakeDestConnID,
			OriginalDestinationConnectionID: c.origDestConnID,
			ActiveConnectionIDLimit:         2,
			MaxDatagramFrameSize:            512,
		}
		newParams := &wire.TransportParameters{
			InitialSourceConnectionID:       c.handshakeDestConnID,
			OriginalDestinationConnectionID: c.origDestConnID,
			ActiveConnectionIDLimit:         2,
			MaxDatagramFrameSize:            1024,
		}

		for range 20 {
			c.restoreTransportParameters(oldParams)

			start := make(chan struct{})
			done := make(chan struct{})
			limits := make([]protocol.ByteCount, 16)
			remoteDatagrams := make([]bool, 16)
			go func() {
				defer close(done)
				<-start
				for i := range limits {
					limits[i] = c.peerDatagramLimit()
					remoteDatagrams[i] = c.ConnectionState().SupportsDatagrams.Remote
				}
			}()

			close(start)
			require.NoError(t, c.handleTransportParameters(newParams))
			<-done

			for _, limit := range limits {
				require.EqualValues(t, 512, limit, "deferred 0-RTT increase must not expose 1-RTT limit before applyTransportParameters")
			}
			for _, supported := range remoteDatagrams {
				require.True(t, supported, "SupportsDatagrams.Remote must remain true across deferred replacement")
			}

			c.applyTransportParameters()
			require.EqualValues(t, 1024, c.peerDatagramLimit())
			require.True(t, c.ConnectionState().SupportsDatagrams.Remote)
		}
	})
}

func TestConnectionStateDoesNotHoldConnStateMutexAcrossExternalCalls(t *testing.T) {
	t.Run("blocked_crypto_connection_state", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		inCrypto := make(chan struct{})
		releaseCrypto := make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseCrypto) }) }
		t.Cleanup(release)

		var blockCrypto atomic.Bool
		cs := mocks.NewMockCryptoSetup(ctrl)
		cs.EXPECT().ConnectionState().DoAndReturn(func() handshake.ConnectionState {
			if blockCrypto.Load() {
				close(inCrypto)
				<-releaseCrypto
			}
			return handshake.ConnectionState{Used0RTT: true}
		}).AnyTimes()

		tc := newClientTestConnection(t, ctrl, nil, true, connectionOptCryptoSetup(cs))
		tc.connRunner.EXPECT().Add(gomock.Any(), gomock.Any()).Return(true).AnyTimes()
		c := tc.conn
		c.restoreTransportParameters(&wire.TransportParameters{
			InitialSourceConnectionID:       c.handshakeDestConnID,
			OriginalDestinationConnectionID: c.origDestConnID,
			ActiveConnectionIDLimit:         2,
			MaxBidiStreamNum:                10,
			MaxUniStreamNum:                 10,
		})

		target := &Transport{Conn: newUDPConnLocalhost(t)}
		defer target.Close()

		blockCrypto.Store(true)
		stateDone := make(chan ConnectionState, 1)
		go func() {
			stateDone <- c.ConnectionState()
		}()

		select {
		case <-inCrypto:
		case <-time.After(5 * time.Second):
			t.Fatal("ConnectionState did not invoke cryptoStreamHandler.ConnectionState")
		}

		opsDone := make(chan error, 1)
		go func() {
			if _, err := c.OpenStream(); err != nil {
				opsDone <- fmt.Errorf("OpenStream: %w", err)
				return
			}
			if _, err := c.OpenUniStream(); err != nil {
				opsDone <- fmt.Errorf("OpenUniStream: %w", err)
				return
			}
			if _, err := c.AddPath(target); err != nil {
				opsDone <- fmt.Errorf("AddPath: %w", err)
				return
			}
			opsDone <- nil
		}()

		select {
		case err := <-opsDone:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			release()
			t.Fatal("peerTransportParameters callers stalled while ConnectionState was blocked in cryptoStreamHandler.ConnectionState")
		}

		release()
		select {
		case state := <-stateDone:
			require.True(t, state.Used0RTT)
		case <-time.After(5 * time.Second):
			t.Fatal("ConnectionState did not return after releasing cryptoStreamHandler.ConnectionState")
		}
	})

	t.Run("blocked_send_conn_capabilities", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		inCaps := make(chan struct{})
		releaseCaps := make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseCaps) }) }
		t.Cleanup(release)

		cs := mocks.NewMockCryptoSetup(ctrl)
		cs.EXPECT().ConnectionState().Return(handshake.ConnectionState{}).AnyTimes()
		sendConn := NewMockSendConn(ctrl)
		sendConn.EXPECT().capabilities().DoAndReturn(func() connCapabilities {
			close(inCaps)
			<-releaseCaps
			return connCapabilities{GSO: true}
		})

		c := &Conn{
			conn:                sendConn,
			config:              &Config{},
			cryptoStreamHandler: cs,
			peerParams:          &wire.TransportParameters{DisableActiveMigration: true},
		}
		c.emission.conn = &c.conn

		stateDone := make(chan ConnectionState, 1)
		go func() {
			stateDone <- c.ConnectionState()
		}()

		select {
		case <-inCaps:
		case <-time.After(5 * time.Second):
			t.Fatal("ConnectionState did not invoke sendConn.capabilities")
		}

		addPathDone := make(chan error, 1)
		go func() {
			_, err := c.AddPath(&Transport{})
			addPathDone <- err
		}()

		select {
		case err := <-addPathDone:
			require.EqualError(t, err, "server disabled connection migration")
		case <-time.After(2 * time.Second):
			release()
			t.Fatal("AddPath stalled while ConnectionState was blocked in sendConn.capabilities")
		}

		release()
		select {
		case state := <-stateDone:
			require.True(t, state.GSO)
		case <-time.After(5 * time.Second):
			t.Fatal("ConnectionState did not return after releasing sendConn.capabilities")
		}
	})
}

func TestServerActivePathChallengeResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		unpacker := NewMockUnpacker(mockCtrl)
		tc := newServerTestConnection(
			t,
			mockCtrl,
			nil,
			false,
			connectionOptUnpacker(unpacker),
			connectionOptHandshakeConfirmed(),
			connectionOptRTT(time.Second),
		)
		useSchedulingPacketPacker(t, mockCtrl, tc, nil)
		connIDLen := tc.conn.connIDManager.Get().Len()

		var written [][]byte
		writtenChan := make(chan struct{}, 4)
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
		// Active-path PATH_RESPONSE is submitted asynchronously with its receiving tuple.
		tc.sendConn.EXPECT().WriteTo(gomock.Any(), tc.remoteAddr, packetInfo{}).DoAndReturn(
			func(data []byte, _ net.Addr, _ packetInfo) error {
				written = append(written, bytes.Clone(data))
				select {
				case writtenChan <- struct{}{}:
				default:
				}
				return nil
			},
		)

		errChan := make(chan error, 1)
		defer func() {
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.conn.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-errChan)
		}()
		go func() { errChan <- tc.conn.run() }()

		challenge := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
		payload, err := (&wire.PathChallengeFrame{Data: challenge}).Append(nil, protocol.Version1)
		require.NoError(t, err)
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
		)

		tc.conn.handlePacket(receivedPacket{
			data:       make([]byte, 100),
			buffer:     getPacketBuffer(),
			remoteAddr: tc.remoteAddr,
			rcvTime:    monotime.Now(),
		})
		synctest.Wait()

		select {
		case <-writtenChan:
		default:
			t.Fatal("expected PATH_RESPONSE packet on active path")
		}

		var responses []*wire.PathResponseFrame
		for i, pkt := range written {
			frames, err := decodeSchedulingFrames(pkt, connIDLen)
			require.NoError(t, err, "packet %d", i)
			for _, f := range frames {
				if pr, ok := f.(*wire.PathResponseFrame); ok {
					responses = append(responses, pr)
				}
			}
		}
		require.Len(t, responses, 1)
		require.Equal(t, challenge, responses[0].Data)
		require.Nil(t, tc.conn.pathManager, "active-path challenge must not create candidate path state")
	})
}

func TestConnIDIssuanceFailureServerTransportParameters(t *testing.T) {
	ctrl := gomock.NewController(t)
	tc := newServerTestConnection(t, ctrl, nil, false)
	tc.conn.connIDGenerator.generator = &scriptedConnIDGenerator{
		connLen: 4,
		next:    func(int) (protocol.ConnectionID, error) { return protocol.ParseConnectionID([]byte{9, 9, 9, 9}), nil },
	}
	tc.connRunner.EXPECT().Add(gomock.Any(), tc.conn).Return(false).Times(maxConnIDRegistrationAttempts)

	err := tc.conn.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID: tc.conn.handshakeDestConnID,
		ActiveConnectionIDLimit:   3,
	})
	require.ErrorIs(t, err, errConnIDRegistrationFailed)
	select {
	case <-tc.conn.earlyConnReady():
		t.Fatal("earlyConnReadyChan must not close when initial CID issuance fails")
	default:
	}
	require.Zero(t, tc.conn.connIDGenerator.highestSeq)
}

func TestConnIDIssuanceFailureClientHandshakeComplete(t *testing.T) {
	ctrl := gomock.NewController(t)
	cs := mocks.NewMockCryptoSetup(ctrl)
	tc := newClientTestConnection(t, ctrl, nil, false, connectionOptCryptoSetup(cs))
	tc.conn.peerParams = &wire.TransportParameters{ActiveConnectionIDLimit: 3}
	tc.conn.connIDGenerator.generator = &scriptedConnIDGenerator{
		connLen: 4,
		next:    func(int) (protocol.ConnectionID, error) { return protocol.ParseConnectionID([]byte{9, 9, 9, 9}), nil },
	}
	tc.connRunner.EXPECT().Add(gomock.Any(), tc.conn).Return(false).Times(maxConnIDRegistrationAttempts)

	err := tc.conn.handleHandshakeComplete(monotime.Now())
	require.ErrorIs(t, err, errConnIDRegistrationFailed)
	select {
	case <-tc.conn.HandshakeComplete():
		t.Fatal("handshakeCompleteChan must not close when client CID issuance fails")
	default:
	}
	require.Zero(t, tc.conn.connIDGenerator.highestSeq)
}

func activeSrcConnIDSeqs(g *connIDGenerator) map[uint64]bool {
	seqs := make(map[uint64]bool, len(g.activeSrcConnIDs))
	for seq := range g.activeSrcConnIDs {
		seqs[seq] = true
	}
	return seqs
}

// newTestConnIDGenerator builds a connection-ID generator for tc that uses
// route as its runner, with tc.conn's runner callbacks and a fixed stateless
// reset key. It does not add any connection ID to route; callers register
// tc's IDs themselves and assign the result to tc.conn.connIDGenerator.
func newTestConnIDGenerator(
	tc *testConnection,
	route connRunner,
	initialClientDestConnID *protocol.ConnectionID,
	queueControlFrame func(wire.Frame),
	generator ConnectionIDGenerator,
) *connIDGenerator {
	return newConnIDGenerator(
		route,
		tc.srcConnID,
		initialClientDestConnID,
		newStatelessResetter(&StatelessResetKey{1, 2, 3, 4}),
		connectionRunnerCallbacks(route, tc.conn),
		queueControlFrame,
		generator,
	)
}

// recordNewConnectionIDFrames returns a control-frame queue that appends every
// NEW_CONNECTION_ID frame to *dst and then forwards each frame to forward.
func recordNewConnectionIDFrames(dst *[]*wire.NewConnectionIDFrame, forward func(wire.Frame)) func(wire.Frame) {
	return func(f wire.Frame) {
		if ncid, ok := f.(*wire.NewConnectionIDFrame); ok {
			*dst = append(*dst, ncid)
		}
		forward(f)
	}
}

// Client-side coverage for #1787. The stock server always advertises a limit
// of 4, so the measured wire case was 4 → 4 (see
// Test0RTTConnectionIDsReachServer); a server lowering the limit after
// rejecting 0-RTT is only reachable here.
func TestClientConnIDIssuanceFollowsNegotiatedLimitAfter0RTTRejection(t *testing.T) {
	tc := newClientTestConnection(t, gomock.NewController(t), nil, true)
	route := newTestPacketHandlerMap(tc.srcConnID.Len())
	require.True(t, route.Add(tc.srcConnID, tc.conn))
	var advertised []*wire.NewConnectionIDFrame
	queueFrame := recordNewConnectionIDFrames(&advertised, tc.conn.queueControlFrame)
	tc.conn.connIDGenerator = newTestConnIDGenerator(tc, route, nil, queueFrame, &protocol.DefaultConnectionIDGenerator{ConnLen: tc.srcConnID.Len()})

	tc.conn.restoreTransportParameters(&wire.TransportParameters{ActiveConnectionIDLimit: 4})
	require.Equal(t, map[uint64]bool{0: true}, activeSrcConnIDSeqs(tc.conn.connIDGenerator))
	require.Empty(t, advertised)

	tc.conn.dropEncryptionLevel(protocol.Encryption0RTT, monotime.Now())
	require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID:       tc.conn.handshakeDestConnID,
		OriginalDestinationConnectionID: tc.conn.origDestConnID,
		ActiveConnectionIDLimit:         2,
	}))
	require.Equal(t, map[uint64]bool{0: true}, activeSrcConnIDSeqs(tc.conn.connIDGenerator))
	require.NoError(t, tc.conn.handleHandshakeComplete(monotime.Now()))

	require.Equal(t, map[uint64]bool{0: true, 1: true}, activeSrcConnIDSeqs(tc.conn.connIDGenerator))
	require.Len(t, advertised, 1)
	require.Equal(t, uint64(1), advertised[0].SequenceNumber)
	require.Equal(t, tc.conn.connIDGenerator.activeSrcConnIDs[1], advertised[0].ConnectionID)
}

// A client first issues connection IDs when it applies the server's transport
// parameters at handshake completion. A partial registration failure there
// must end the connection and leave no route of this connection behind.
func TestConnIDIssuanceFailureClientHandshakeCompletePartialRegistration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		cs := mocks.NewMockCryptoSetup(ctrl)
		unpacker := NewMockUnpacker(ctrl)
		tc := newClientTestConnection(t, ctrl, nil, true, connectionOptCryptoSetup(cs), connectionOptUnpacker(unpacker))
		useLifecyclePacketPacker(t, ctrl, tc)
		tc.conn.cryptoStreamManager.handshakeStream.Write([]byte("client handshake flight"))
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

		route := newTestPacketHandlerMap(tc.srcConnID.Len())
		incumbent := &mockPacketHandler{}
		firstIssued := protocol.ParseConnectionID([]byte{4, 4, 4, 4, 4, 4})
		colliding := protocol.ParseConnectionID([]byte{5, 5, 5, 5, 5, 5})
		require.True(t, route.Add(tc.srcConnID, tc.conn))
		require.True(t, route.Add(colliding, incumbent))

		tc.conn.connIDGenerator = newTestConnIDGenerator(tc, route, nil, tc.conn.queueControlFrame, &scriptedConnIDGenerator{
			connLen: tc.srcConnID.Len(),
			next: func(call int) (protocol.ConnectionID, error) {
				if call == 1 {
					return firstIssued, nil
				}
				return colliding, nil
			},
		})

		serverSrcConnID := protocol.ParseConnectionID([]byte{7, 7, 7, 7, 7, 7})
		hdr := &wire.ExtendedHeader{
			Header: wire.Header{
				Type:             protocol.PacketTypeHandshake,
				Version:          protocol.Version1,
				SrcConnectionID:  serverSrcConnID,
				DestConnectionID: tc.srcConnID,
			},
			PacketNumberLen: protocol.PacketNumberLen2,
		}
		data, err := (&wire.CryptoFrame{Data: []byte("server flight")}).Append(nil, protocol.Version1)
		require.NoError(t, err)
		serverParams := &wire.TransportParameters{
			InitialSourceConnectionID:       serverSrcConnID,
			OriginalDestinationConnectionID: tc.conn.origDestConnID,
			ActiveConnectionIDLimit:         3,
		}

		cs.EXPECT().ConnectionState().Return(handshake.ConnectionState{}).AnyTimes()
		restored := make(chan struct{})
		gomock.InOrder(
			cs.EXPECT().StartHandshake(gomock.Any()).Return(nil),
			cs.EXPECT().NextEvent().DoAndReturn(func() handshake.Event {
				close(restored)
				return handshake.Event{
					Kind:                handshake.EventRestoredTransportParameters,
					TransportParameters: &wire.TransportParameters{ActiveConnectionIDLimit: 3},
				}
			}),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}),
			cs.EXPECT().DiscardInitialKeys(),
			unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(
				&unpackedPacket{hdr: hdr, encryptionLevel: protocol.EncryptionHandshake, data: data}, nil,
			),
			cs.EXPECT().HandleMessage([]byte("server flight"), protocol.EncryptionHandshake),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventReceivedTransportParameters, TransportParameters: serverParams}),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventDiscard0RTTKeys}),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventHandshakeComplete}),
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}),
			cs.EXPECT().Close(),
		)

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()
		<-restored
		synctest.Wait()
		select {
		case <-tc.conn.earlyConnReady():
		default:
			t.Fatal("restoring transport parameters must make the early connection ready")
		}
		require.Equal(t, map[uint64]bool{0: true}, activeSrcConnIDSeqs(tc.conn.connIDGenerator), "restoration must not issue connection IDs")

		p := getLongHeaderPacket(t, tc.remoteAddr, hdr, nil)
		tc.conn.handlePacket(receivedPacket{data: p.data, buffer: p.buffer, rcvTime: monotime.Now()})

		// Failures while handling a packet close the connection with a local INTERNAL_ERROR.
		for _, err := range []error{<-errChan, context.Cause(tc.conn.Context())} {
			var transportErr *qerr.TransportError
			require.ErrorAs(t, err, &transportErr)
			require.False(t, transportErr.Remote)
			require.Equal(t, qerr.InternalError, transportErr.ErrorCode)
			require.ErrorContains(t, transportErr, errConnIDRegistrationFailed.Error())
		}
		select {
		case <-tc.conn.HandshakeComplete():
			t.Fatal("handshake completion must stay unsignaled when client CID issuance fails")
		default:
		}
		// The sent CONNECTION_CLOSE keeps this connection's IDs on a closed
		// handler until the drain period ends; then teardown removes them.
		for _, id := range []protocol.ConnectionID{tc.srcConnID, firstIssued} {
			h, ok := route.Get(id)
			require.True(t, ok, "%s must route to the closed connection while draining", id)
			require.NotSame(t, tc.conn, h, "%s must no longer route to the connection", id)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		_, ok := route.Get(tc.srcConnID)
		require.False(t, ok, "initial srcConnID must be removed on teardown")
		_, ok = route.Get(firstIssued)
		require.False(t, ok, "the spare that registered must be removed on teardown")
		h, ok := route.Get(colliding)
		require.True(t, ok)
		require.Same(t, incumbent, h, "incumbent route must stay intact")
	})
}

func TestConnIDIssuanceFailureRetireReplenishment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		unpacker := NewMockUnpacker(ctrl)
		tc := newServerTestConnection(
			t,
			ctrl,
			nil,
			false,
			connectionOptUnpacker(unpacker),
			connectionOptHandshakeConfirmed(),
		)
		firstIssued := protocol.ParseConnectionID([]byte{4, 4, 4, 4, 4, 4})
		colliding := protocol.ParseConnectionID([]byte{5, 5, 5, 5, 5, 5})
		tc.conn.connIDGenerator.generator = &scriptedConnIDGenerator{
			connLen: tc.srcConnID.Len(),
			next: func(call int) (protocol.ConnectionID, error) {
				if call == 1 {
					return firstIssued, nil
				}
				return colliding, nil
			},
		}
		tc.connRunner.EXPECT().Add(firstIssued, tc.conn).Return(true)
		require.NoError(t, tc.conn.connIDGenerator.SetMaxActiveConnIDs(2))

		tc.connRunner.EXPECT().Add(colliding, tc.conn).Return(false).Times(maxConnIDRegistrationAttempts)
		tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any())
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()

		payload, err := (&wire.RetireConnectionIDFrame{SequenceNumber: 1}).Append(nil, protocol.Version1)
		require.NoError(t, err)
		unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
		)

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		tc.conn.handlePacket(receivedPacket{
			data:       make([]byte, 100),
			buffer:     getPacketBuffer(),
			remoteAddr: tc.remoteAddr,
			rcvTime:    monotime.Now(),
		})
		synctest.Wait()

		err = <-errChan
		var transportErr *qerr.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, qerr.InternalError, transportErr.ErrorCode)
		require.ErrorContains(t, transportErr, errConnIDRegistrationFailed.Error())
		require.EqualValues(t, 1, tc.conn.connIDGenerator.highestSeq, "failed replacement must not advance sequence")
		require.NotContains(t, tc.conn.connIDGenerator.activeSrcConnIDs, uint64(2))
	})
}

func TestConnIDRetireReplenishmentDuringListenerShutdown(t *testing.T) {
	readErr := errors.New("socket read broken")

	for _, tcCase := range []struct {
		name      string
		closeErr  error
		wantCause error
	}{
		{name: "explicit close", closeErr: nil},
		{name: "read failure", closeErr: readErr, wantCause: readErr},
	} {
		t.Run(tcCase.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				unpacker := NewMockUnpacker(ctrl)
				tc := newServerTestConnection(
					t,
					ctrl,
					nil,
					false,
					connectionOptUnpacker(unpacker),
					connectionOptHandshakeConfirmed(),
				)

				tr := &Transport{
					connIDLen:   tc.srcConnID.Len(),
					handlers:    make(map[protocol.ConnectionID]packetHandlerEntry),
					resetTokens: make(map[protocol.StatelessResetToken]packetHandler),
					logger:      utils.DefaultLogger,
				}
				route := (*packetHandlerMap)(tr)
				require.True(t, route.Add(tc.srcConnID, tc.conn))

				running := make(chan struct{})
				close(running)
				srv := &baseServer{
					errorChan:     make(chan struct{}),
					running:       running,
					stopAccepting: make(chan struct{}),
				}
				srv.handshakingCount.Add(1)
				tr.server = srv

				firstIssued := protocol.ParseConnectionID([]byte{4, 4, 4, 4, 4, 4})
				replacement := protocol.ParseConnectionID([]byte{5, 5, 5, 5, 5, 5})
				gen := &scriptedConnIDGenerator{
					connLen: tc.srcConnID.Len(),
					next: func(call int) (protocol.ConnectionID, error) {
						if call == 1 {
							return firstIssued, nil
						}
						return replacement, nil
					},
				}

				var advertised []*wire.NewConnectionIDFrame
				queueFrame := recordNewConnectionIDFrames(&advertised, tc.conn.queueControlFrame)
				tc.conn.connIDGenerator = newTestConnIDGenerator(tc, route, nil, queueFrame, gen)
				require.NoError(t, tc.conn.connIDGenerator.SetMaxActiveConnIDs(2))
				require.Len(t, advertised, 1)
				require.Equal(t, firstIssued, advertised[0].ConnectionID)
				advertised = advertised[:0]
				callsBeforeRetire := gen.calls

				var writes int
				tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
					func([]byte, uint16, protocol.ECN) error {
						writes++
						return nil
					},
				).AnyTimes()

				payload, err := (&wire.RetireConnectionIDFrame{SequenceNumber: 1}).Append(nil, protocol.Version1)
				require.NoError(t, err)
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
				)

				runErrChan := make(chan error, 1)
				go func() { runErrChan <- tc.conn.run() }()
				synctest.Wait()

				// Start transport shutdown and hold listener shutdown open before endHandlers runs.
				closeDone := make(chan struct{})
				releaseListener := sync.OnceFunc(func() { srv.handshakingCount.Done() })
				defer func() {
					releaseListener()
					<-closeDone
				}()
				go func() {
					defer close(closeDone)
					tr.close(tcCase.closeErr)
				}()
				synctest.Wait()

				select {
				case <-closeDone:
					t.Fatal("transport close must stay blocked while listener shutdown is held open")
				default:
				}

				// Trigger ordinary CID replenishment while transportClosed is set and endHandlers has not run.
				tc.conn.handlePacket(receivedPacket{
					data:       make([]byte, 100),
					buffer:     getPacketBuffer(),
					remoteAddr: tc.remoteAddr,
					rcvTime:    monotime.Now(),
				})
				synctest.Wait()

				runErr := <-runErrChan
				cause := context.Cause(tc.conn.Context())

				var transportErr *qerr.TransportError
				require.False(t, errors.As(cause, &transportErr), "transport shutdown must not be masked as %T (%v)", transportErr, cause)
				require.ErrorIs(t, runErr, ErrTransportClosed)
				require.ErrorIs(t, cause, ErrTransportClosed)
				require.ErrorIs(t, cause, net.ErrClosed)
				if tcCase.wantCause != nil {
					require.ErrorIs(t, cause, tcCase.wantCause)
				}
				require.Equal(t, 1, gen.calls-callsBeforeRetire, "shutdown refusal must abort immediately without retrying")
				require.Zero(t, writes, "immediate transport shutdown teardown must not write CONNECTION_CLOSE")
				require.Empty(t, advertised, "failed replenishment must not advertise replacement CIDs")
				require.EqualValues(t, 1, tc.conn.connIDGenerator.highestSeq, "failed replacement must not advance sequence")
				require.NotContains(t, tc.conn.connIDGenerator.activeSrcConnIDs, uint64(2))

				for _, cid := range []protocol.ConnectionID{tc.srcConnID, firstIssued, replacement} {
					_, ok := route.Get(cid)
					require.False(t, ok, "route %s must not remain registered after immediate teardown", cid)
				}

				releaseListener()
				synctest.Wait()
				<-closeDone
			})
		})
	}

	t.Run("open transport collision control", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			unpacker := NewMockUnpacker(ctrl)
			tc := newServerTestConnection(
				t,
				ctrl,
				nil,
				false,
				connectionOptUnpacker(unpacker),
				connectionOptHandshakeConfirmed(),
			)

			tr := &Transport{
				connIDLen:   tc.srcConnID.Len(),
				handlers:    make(map[protocol.ConnectionID]packetHandlerEntry),
				resetTokens: make(map[protocol.StatelessResetToken]packetHandler),
				logger:      utils.DefaultLogger,
			}
			defer tr.retireClosedStates(false)
			route := (*packetHandlerMap)(tr)
			incumbent := &mockPacketHandler{}
			firstIssued := protocol.ParseConnectionID([]byte{4, 4, 4, 4, 4, 4})
			colliding := protocol.ParseConnectionID([]byte{5, 5, 5, 5, 5, 5})
			require.True(t, route.Add(tc.srcConnID, tc.conn))
			require.True(t, route.Add(colliding, incumbent))

			gen := &scriptedConnIDGenerator{
				connLen: tc.srcConnID.Len(),
				next: func(call int) (protocol.ConnectionID, error) {
					if call == 1 {
						return firstIssued, nil
					}
					return colliding, nil
				},
			}
			var advertised []*wire.NewConnectionIDFrame
			queueFrame := recordNewConnectionIDFrames(&advertised, tc.conn.queueControlFrame)
			tc.conn.connIDGenerator = newTestConnIDGenerator(tc, route, nil, queueFrame, gen)
			require.NoError(t, tc.conn.connIDGenerator.SetMaxActiveConnIDs(2))
			advertised = advertised[:0]
			callsBeforeRetire := gen.calls

			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()

			payload, err := (&wire.RetireConnectionIDFrame{SequenceNumber: 1}).Append(nil, protocol.Version1)
			require.NoError(t, err)
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
			)

			runErrChan := make(chan error, 1)
			go func() { runErrChan <- tc.conn.run() }()
			synctest.Wait()

			tc.conn.handlePacket(receivedPacket{
				data:       make([]byte, 100),
				buffer:     getPacketBuffer(),
				remoteAddr: tc.remoteAddr,
				rcvTime:    monotime.Now(),
			})
			synctest.Wait()

			runErr := <-runErrChan
			cause := context.Cause(tc.conn.Context())

			var transportErr *qerr.TransportError
			require.ErrorAs(t, runErr, &transportErr)
			require.False(t, transportErr.Remote)
			require.Equal(t, qerr.InternalError, transportErr.ErrorCode)
			require.ErrorContains(t, transportErr, errConnIDRegistrationFailed.Error())
			var causeTransportErr *qerr.TransportError
			require.ErrorAs(t, cause, &causeTransportErr)
			require.False(t, causeTransportErr.Remote)
			require.Equal(t, qerr.InternalError, causeTransportErr.ErrorCode)
			require.ErrorContains(t, causeTransportErr, errConnIDRegistrationFailed.Error())
			require.False(t, errors.Is(cause, ErrTransportClosed))
			require.Equal(t, maxConnIDRegistrationAttempts, gen.calls-callsBeforeRetire)
			require.Empty(t, advertised)
			require.EqualValues(t, 1, tc.conn.connIDGenerator.highestSeq)
			require.NotContains(t, tc.conn.connIDGenerator.activeSrcConnIDs, uint64(2))

			h, ok := route.Get(colliding)
			require.True(t, ok)
			require.Same(t, incumbent, h, "incumbent route must remain intact")
		})
	})

	t.Run("read failure wrapping remote application error removes open-runner routes immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			unpacker := NewMockUnpacker(ctrl)
			var eventRecorder events.Recorder
			tc := newServerTestConnection(
				t,
				ctrl,
				nil,
				false,
				connectionOptUnpacker(unpacker),
				connectionOptHandshakeConfirmed(),
				connectionOptTracer(&eventRecorder),
			)

			tr := &Transport{
				connIDLen:   tc.srcConnID.Len(),
				handlers:    make(map[protocol.ConnectionID]packetHandlerEntry),
				resetTokens: make(map[protocol.StatelessResetToken]packetHandler),
				logger:      utils.DefaultLogger,
			}
			route := (*packetHandlerMap)(tr)
			require.True(t, route.Add(tc.srcConnID, tc.conn))

			openTr := &Transport{
				connIDLen:   tc.srcConnID.Len(),
				handlers:    make(map[protocol.ConnectionID]packetHandlerEntry),
				resetTokens: make(map[protocol.StatelessResetToken]packetHandler),
				logger:      utils.DefaultLogger,
			}
			openRoute := (*packetHandlerMap)(openTr)
			defer openTr.retireClosedStates(false)

			running := make(chan struct{})
			close(running)
			srv := &baseServer{
				errorChan:     make(chan struct{}),
				running:       running,
				stopAccepting: make(chan struct{}),
			}
			srv.handshakingCount.Add(1)
			tr.server = srv

			firstIssued := protocol.ParseConnectionID([]byte{4, 4, 4, 4, 4, 4})
			replacement := protocol.ParseConnectionID([]byte{5, 5, 5, 5, 5, 5})
			gen := &scriptedConnIDGenerator{
				connLen: tc.srcConnID.Len(),
				next: func(call int) (protocol.ConnectionID, error) {
					if call == 1 {
						return firstIssued, nil
					}
					return replacement, nil
				},
			}

			var advertised []*wire.NewConnectionIDFrame
			queueFrame := recordNewConnectionIDFrames(&advertised, tc.conn.queueControlFrame)
			tc.conn.connIDGenerator = newTestConnIDGenerator(tc, route, nil, queueFrame, gen)
			require.NoError(t, tc.conn.connIDGenerator.SetMaxActiveConnIDs(2))
			require.NoError(t, tc.conn.connIDGenerator.AddConnRunner(openRoute, connectionRunnerCallbacks(openRoute, tc.conn)))
			advertised = advertised[:0]
			callsBeforeRetire := gen.calls

			var writes int
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func([]byte, uint16, protocol.ECN) error {
					writes++
					return nil
				},
			).AnyTimes()

			payload, err := (&wire.RetireConnectionIDFrame{SequenceNumber: 1}).Append(nil, protocol.Version1)
			require.NoError(t, err)
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
			)

			runErrChan := make(chan error, 1)
			go func() { runErrChan <- tc.conn.run() }()
			synctest.Wait()

			remoteAppErr := &qerr.ApplicationError{
				Remote:       true,
				ErrorCode:    0x42,
				ErrorMessage: "nested peer application error",
			}
			closeDone := make(chan struct{})
			releaseListener := sync.OnceFunc(func() { srv.handshakingCount.Done() })
			defer func() {
				releaseListener()
				<-closeDone
			}()
			go func() {
				defer close(closeDone)
				tr.close(remoteAppErr)
			}()
			synctest.Wait()

			tc.conn.handlePacket(receivedPacket{
				data:       make([]byte, 100),
				buffer:     getPacketBuffer(),
				remoteAddr: tc.remoteAddr,
				rcvTime:    monotime.Now(),
			})
			synctest.Wait()

			runErr := <-runErrChan
			cause := context.Cause(tc.conn.Context())

			require.ErrorIs(t, runErr, ErrTransportClosed)
			require.ErrorIs(t, cause, ErrTransportClosed)
			require.ErrorIs(t, cause, net.ErrClosed)
			require.ErrorIs(t, cause, remoteAppErr)
			require.Equal(t, 1, gen.calls-callsBeforeRetire)
			require.Zero(t, writes, "immediate transport shutdown teardown must not write CONNECTION_CLOSE")
			require.Empty(t, advertised)
			require.EqualValues(t, 1, tc.conn.connIDGenerator.highestSeq)
			require.NotContains(t, tc.conn.connIDGenerator.activeSrcConnIDs, uint64(2))

			for _, r := range []*packetHandlerMap{route, openRoute} {
				for _, cid := range []protocol.ConnectionID{tc.srcConnID, firstIssued, replacement} {
					_, ok := r.Get(cid)
					require.False(t, ok, "route %s must be removed immediately without draining", cid)
				}
			}
			require.Equal(t,
				[]qlogwriter.Event{qlog.ConnectionClosed{Initiator: qlog.InitiatorLocal}},
				eventRecorder.Events(qlog.ConnectionClosed{}),
			)

			releaseListener()
			synctest.Wait()
			<-closeDone
		})
	})
}

func TestCryptoClosePreservedWhenCallbackWrapsErrTransportClosed(t *testing.T) {
	serverTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer serverTr.Close()
	ln, err := serverTr.Listen(&tls.Config{
		NextProtos: []string{"test"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, fmt.Errorf("certificate lookup failed: %w", ErrTransportClosed)
		},
	}, nil)
	require.NoError(t, err)
	defer ln.Close()

	clientTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer clientTr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
	defer cancel()
	_, err = clientTr.Dial(ctx, ln.Addr(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"test"},
	}, nil)
	require.NoError(t, ctx.Err(), "client must receive remote TLS alert before dial deadline")
	var transportErr *qerr.TransportError
	require.ErrorAs(t, err, &transportErr)
	require.True(t, transportErr.Remote)
	require.Equal(t, qerr.TransportErrorCode(0x100+80), transportErr.ErrorCode)
}

type closingEventRecorder struct {
	events.Recorder
	closedOnce sync.Once
	closed     chan struct{}
}

func newClosingEventRecorder() *closingEventRecorder {
	return &closingEventRecorder{closed: make(chan struct{})}
}

func (r *closingEventRecorder) Close() error {
	r.closedOnce.Do(func() { close(r.closed) })
	return r.Recorder.Close()
}

func TestInvalidPeerTransportParametersCloseCode(t *testing.T) {
	// original_destination_connection_id (0x0) is a server-only parameter.
	previous := wire.AdditionalTransportParametersClient
	wire.AdditionalTransportParametersClient = map[uint64][]byte{0x0: {}}
	defer func() { wire.AdditionalTransportParametersClient = previous }()

	recorder := newClosingEventRecorder()
	serverTLS := testdata.GetTLSConfig()
	serverTLS.NextProtos = []string{"test"}
	ln, err := ListenAddr("127.0.0.1:0", serverTLS, &Config{
		Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
			return &events.Trace{Recorder: recorder}
		},
	})
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(t.Context(), scaleDuration(5*time.Second))
	defer cancel()
	_, err = DialAddr(ctx, ln.Addr().String(), &tls.Config{
		ServerName: "localhost",
		RootCAs:    testdata.GetRootCA(),
		NextProtos: []string{"test"},
	}, nil)
	require.ErrorIs(t, err, &qerr.TransportError{Remote: true, ErrorCode: qerr.TransportParameterError})

	select {
	case <-recorder.closed:
	case <-ctx.Done():
		t.Fatal("timed out waiting for server qlog to close")
	}
	closed := recorder.Events(qlog.ConnectionClosed{})
	require.Len(t, closed, 1)
	event := closed[0].(qlog.ConnectionClosed)
	require.Equal(t, qlog.InitiatorLocal, event.Initiator)
	require.NotNil(t, event.ConnectionError)
	require.Equal(t, qerr.TransportParameterError, *event.ConnectionError)
}

func TestCryptoClosePreservedWhenCallbackWrapsRemoteApplicationError(t *testing.T) {
	serverRecorder := newClosingEventRecorder()
	serverTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer serverTr.Close()
	ln, err := serverTr.Listen(&tls.Config{
		NextProtos: []string{"test"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, fmt.Errorf("certificate lookup failed: %w", &ApplicationError{
				Remote:       true,
				ErrorCode:    0x42,
				ErrorMessage: "upstream peer application close",
			})
		},
	}, &Config{
		Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
			return &events.Trace{Recorder: serverRecorder}
		},
	})
	require.NoError(t, err)
	defer ln.Close()

	clientTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer clientTr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
	defer cancel()
	_, err = clientTr.Dial(ctx, ln.Addr(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"test"},
	}, nil)
	require.NoError(t, ctx.Err(), "client must receive remote TLS alert before dial deadline")
	var transportErr *qerr.TransportError
	require.ErrorAs(t, err, &transportErr)
	require.True(t, transportErr.Remote)
	require.Equal(t, qerr.TransportErrorCode(0x150), transportErr.ErrorCode)

	select {
	case <-serverRecorder.closed:
	case <-time.After(scaleDuration(5 * time.Second)):
		t.Fatal("timed out waiting for server connection qlog recorder to close")
	}

	wantCode := qlog.TransportErrorCode(0x150)
	require.Equal(t,
		[]qlogwriter.Event{qlog.ConnectionClosed{
			Initiator:       qlog.InitiatorLocal,
			ConnectionError: &wantCode,
		}},
		serverRecorder.Events(qlog.ConnectionClosed{}),
	)

	var sentCryptoClose bool
	for _, ev := range serverRecorder.Events(qlog.PacketSent{}) {
		ps := ev.(qlog.PacketSent)
		for _, f := range ps.Frames {
			if ccf, ok := f.Frame.(*qlog.ConnectionCloseFrame); ok {
				require.False(t, ccf.IsApplicationError)
				require.Equal(t, uint64(0x150), ccf.ErrorCode)
				sentCryptoClose = true
			}
		}
	}
	require.True(t, sentCryptoClose, "server must send transport CONNECTION_CLOSE with TLS alert 0x150")
}

func TestCryptoClosePreservedWhenCallbackWrapsRecreateError(t *testing.T) {
	t.Run("client VerifyConnection", func(t *testing.T) {
		serverTr := &Transport{Conn: newUDPConnLocalhost(t)}
		defer serverTr.Close()
		serverTLS := testdata.GetTLSConfig()
		serverTLS.NextProtos = []string{"hq-interop"}
		ln, err := serverTr.Listen(serverTLS, nil)
		require.NoError(t, err)
		defer ln.Close()

		var verifyCalls atomic.Int32
		firstRecorder := newClosingEventRecorder()
		var traceCount atomic.Int32
		connsConstructed := countClientConstructors(t)

		budget := newSetupBudget(1, 0, time.Minute)
		clientTr := &Transport{Conn: newUDPConnLocalhost(t)}
		defer clientTr.Close()
		require.NoError(t, configureDialSetupAdmission(t, clientTr, (&correlatedDials{budget: budget}).acquire))

		ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
		defer cancel()
		_, dialErr := clientTr.Dial(ctx, ln.Addr(), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"hq-interop"},
			VerifyConnection: func(tls.ConnectionState) error {
				if verifyCalls.Add(1) == 1 {
					return fmt.Errorf("relayed: %w", &errCloseForRecreating{
						nextPacketNumber: 7,
						nextVersion:      protocol.Version2,
					})
				}
				return fmt.Errorf("unexpected redial #%d", verifyCalls.Load())
			},
		}, &Config{
			Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
				if traceCount.Add(1) == 1 {
					return &events.Trace{Recorder: firstRecorder}
				}
				return &events.Trace{Recorder: newClosingEventRecorder()}
			},
		})
		require.NoError(t, ctx.Err(), "dial must fail with TLS error before deadline")
		require.Equal(t, int32(1), connsConstructed.Load(), "must not redial on wrapped errCloseForRecreating")
		require.Equal(t, int32(1), verifyCalls.Load(), "VerifyConnection must be invoked only once")

		var transportErr *qerr.TransportError
		require.ErrorAs(t, dialErr, &transportErr)
		require.False(t, transportErr.Remote)
		require.True(t, transportErr.ErrorCode.IsCryptoError())

		select {
		case <-firstRecorder.closed:
		case <-time.After(scaleDuration(5 * time.Second)):
			t.Fatal("timed out waiting for client connection qlog recorder to close")
		}

		wantCode := transportErr.ErrorCode
		require.Equal(t,
			[]qlogwriter.Event{qlog.ConnectionClosed{
				Initiator:       qlog.InitiatorLocal,
				ConnectionError: &wantCode,
			}},
			firstRecorder.Events(qlog.ConnectionClosed{}),
		)

		var sentCryptoClose bool
		for _, ev := range firstRecorder.Events(qlog.PacketSent{}) {
			ps := ev.(qlog.PacketSent)
			for _, f := range ps.Frames {
				if ccf, ok := f.Frame.(*qlog.ConnectionCloseFrame); ok {
					require.False(t, ccf.IsApplicationError)
					require.Equal(t, uint64(transportErr.ErrorCode), ccf.ErrorCode)
					sentCryptoClose = true
				}
			}
		}
		require.True(t, sentCryptoClose, "client must send transport CONNECTION_CLOSE for TLS alert")

		budget.requireSettlement(t, false)
		st := budget.state(t)
		require.Zero(t, st.held, "dial setup reservation must be torn down, not detached")
		require.Equal(t, []bool{false}, st.settlements)
	})

	t.Run("client single-use transport closes on wrapped recreate error", func(t *testing.T) {
		serverTr := &Transport{Conn: newUDPConnLocalhost(t)}
		defer serverTr.Close()
		serverTLS := testdata.GetTLSConfig()
		serverTLS.NextProtos = []string{"hq-interop"}
		ln, err := serverTr.Listen(serverTLS, nil)
		require.NoError(t, err)
		defer ln.Close()

		var verifyCalls atomic.Int32
		connsConstructed := countClientConstructors(t)
		clientTr := &Transport{Conn: newUDPConnLocalhost(t), isSingleUse: true}
		defer clientTr.Close()

		ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
		defer cancel()
		_, dialErr := clientTr.Dial(ctx, ln.Addr(), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"hq-interop"},
			VerifyConnection: func(tls.ConnectionState) error {
				if verifyCalls.Add(1) == 1 {
					return fmt.Errorf("relayed: %w", &errCloseForRecreating{
						nextPacketNumber: 7,
						nextVersion:      protocol.Version2,
					})
				}
				return fmt.Errorf("unexpected redial #%d", verifyCalls.Load())
			},
		}, nil)
		require.NoError(t, ctx.Err())
		require.Equal(t, int32(1), connsConstructed.Load())
		var transportErr *qerr.TransportError
		require.ErrorAs(t, dialErr, &transportErr)
		require.True(t, transportErr.ErrorCode.IsCryptoError())

		_, secondErr := clientTr.Dial(ctx, ln.Addr(), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"hq-interop"},
		}, nil)
		require.ErrorIs(t, secondErr, ErrTransportClosed, "single-use transport must close after non-recreation failure")
	})

	t.Run("server GetCertificate", func(t *testing.T) {
		serverRecorder := newClosingEventRecorder()
		budget := newSetupBudget(1, 0, time.Minute)
		serverTr := newSetupTransport(t, budget)
		defer serverTr.Close()
		ln, err := serverTr.Listen(&tls.Config{
			NextProtos: []string{"test"},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return nil, fmt.Errorf("certificate lookup failed: %w", &errCloseForRecreating{
					nextPacketNumber: 7,
					nextVersion:      protocol.Version2,
				})
			},
		}, &Config{
			Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
				return &events.Trace{Recorder: serverRecorder}
			},
		})
		require.NoError(t, err)
		defer ln.Close()

		clientTr := &Transport{Conn: newUDPConnLocalhost(t)}
		defer clientTr.Close()

		ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
		defer cancel()
		_, err = clientTr.Dial(ctx, ln.Addr(), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"test"},
		}, nil)
		require.NoError(t, ctx.Err(), "client must receive remote TLS alert before dial deadline")
		var transportErr *qerr.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.True(t, transportErr.Remote)
		require.Equal(t, qerr.TransportErrorCode(0x150), transportErr.ErrorCode)

		select {
		case <-serverRecorder.closed:
		case <-time.After(scaleDuration(5 * time.Second)):
			t.Fatal("timed out waiting for server connection qlog recorder to close")
		}

		wantCode := qlog.TransportErrorCode(0x150)
		require.Equal(t,
			[]qlogwriter.Event{qlog.ConnectionClosed{
				Initiator:       qlog.InitiatorLocal,
				ConnectionError: &wantCode,
			}},
			serverRecorder.Events(qlog.ConnectionClosed{}),
		)

		budget.requireSettlement(t, false)
		st := budget.state(t)
		require.Zero(t, st.held, "server setup reservation must be torn down, not detached/leaked")
		require.Equal(t, []bool{false}, st.settlements)
	})
}

func TestCryptoClosePreservedWhenWrapSessionFails(t *testing.T) {
	for _, tcCase := range []struct {
		name string
		err  func() error
	}{
		{
			name: "plain error",
			err:  func() error { return errors.New("wrap session failed") },
		},
		{
			name: "error containing session ticket keys unavailable",
			err:  func() error { return errors.New("KMS session ticket keys unavailable") },
		},
		{
			name: "wrapped remote ApplicationError",
			err: func() error {
				return fmt.Errorf("wrap session failed: %w", &qerr.ApplicationError{
					Remote:       true,
					ErrorCode:    42,
					ErrorMessage: "remote app",
				})
			},
		},
		{
			name: "wrapped foreign errCloseForRecreating",
			err: func() error {
				return fmt.Errorf("wrap session failed: %w", &errCloseForRecreating{
					nextPacketNumber: 7,
					nextVersion:      protocol.Version2,
				})
			},
		},
	} {
		t.Run(tcCase.name, func(t *testing.T) {
			serverRecorder := newClosingEventRecorder()
			budget := newSetupBudget(1, 0, time.Minute)
			serverTr := newSetupTransport(t, budget)
			defer serverTr.Close()

			serverTLS := testdata.GetTLSConfig()
			serverTLS.NextProtos = []string{"hq-interop"}
			serverTLS.WrapSession = func(tls.ConnectionState, *tls.SessionState) ([]byte, error) {
				return nil, tcCase.err()
			}
			ln, err := serverTr.Listen(serverTLS, &Config{
				Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
					return &events.Trace{Recorder: serverRecorder}
				},
			})
			require.NoError(t, err)
			defer ln.Close()

			clientTr := &Transport{Conn: newUDPConnLocalhost(t)}
			defer clientTr.Close()

			ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
			defer cancel()
			conn, dialErr := clientTr.Dial(ctx, ln.Addr(), &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"hq-interop"},
			}, nil)
			var peerErr error
			if dialErr != nil {
				peerErr = dialErr
			} else {
				defer conn.CloseWithError(0, "")
				select {
				case <-conn.Context().Done():
					peerErr = context.Cause(conn.Context())
				case <-ctx.Done():
					t.Fatal("timed out waiting for client to observe server CONNECTION_CLOSE")
				}
			}
			require.NoError(t, ctx.Err(), "client must observe remote TLS alert before deadline")

			var transportErr *qerr.TransportError
			require.ErrorAs(t, peerErr, &transportErr)
			require.True(t, transportErr.Remote)
			require.Equal(t, qerr.TransportErrorCode(0x150), transportErr.ErrorCode)
			require.Empty(t, transportErr.ErrorMessage)

			select {
			case <-serverRecorder.closed:
			case <-time.After(scaleDuration(5 * time.Second)):
				t.Fatal("timed out waiting for server connection qlog recorder to close")
			}

			wantCode := qlog.TransportErrorCode(0x150)
			require.Equal(t,
				[]qlogwriter.Event{qlog.ConnectionClosed{
					Initiator:       qlog.InitiatorLocal,
					ConnectionError: &wantCode,
				}},
				serverRecorder.Events(qlog.ConnectionClosed{}),
			)

			var sentCryptoClose bool
			for _, ev := range serverRecorder.Events(qlog.PacketSent{}) {
				ps := ev.(qlog.PacketSent)
				for _, f := range ps.Frames {
					if ccf, ok := f.Frame.(*qlog.ConnectionCloseFrame); ok {
						require.False(t, ccf.IsApplicationError)
						require.Equal(t, uint64(0x150), ccf.ErrorCode)
						sentCryptoClose = true
					}
				}
			}
			require.True(t, sentCryptoClose, "server must send transport CONNECTION_CLOSE with TLS alert 0x150")

			budget.requireSettlement(t, false)
			st := budget.state(t)
			require.Zero(t, st.held, "server setup reservation must be torn down, not leaked")
			require.Equal(t, []bool{false}, st.settlements)
		})
	}
}

type atomicScriptedConnIDGenerator struct {
	connLen int
	calls   atomic.Int32
	next    func(call int32) (protocol.ConnectionID, error)
}

func (g *atomicScriptedConnIDGenerator) ConnectionIDLen() int { return g.connLen }

func (g *atomicScriptedConnIDGenerator) GenerateConnectionID() (protocol.ConnectionID, error) {
	return g.next(g.calls.Add(1))
}

type writeErrPacketConn struct {
	net.PacketConn
	err error
}

func (c *writeErrPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	return 0, c.err
}

func TestForeignRecreateErrorClosesWithoutRecreation(t *testing.T) {
	newForeign := func() *errCloseForRecreating {
		return &errCloseForRecreating{
			nextPacketNumber: 7,
			nextVersion:      protocol.Version2,
		}
	}

	for _, tcCase := range []struct {
		name string
		err  func() error
	}{
		{
			name: "foreign bare errCloseForRecreating",
			err:  func() error { return newForeign() },
		},
		{
			name: "wrapped errCloseForRecreating",
			err:  func() error { return fmt.Errorf("custom generator failed: %w", newForeign()) },
		},
	} {
		t.Run("client ConnectionIDGenerator/"+tcCase.name, func(t *testing.T) {
			serverTr := &Transport{Conn: newUDPConnLocalhost(t)}
			defer serverTr.Close()
			serverTLS := testdata.GetTLSConfig()
			serverTLS.NextProtos = []string{"hq-interop"}
			ln, err := serverTr.Listen(serverTLS, nil)
			require.NoError(t, err)
			defer ln.Close()

			firstRecorder := newClosingEventRecorder()
			var traceCount atomic.Int32
			connsConstructed := countClientConstructors(t)

			budget := newSetupBudget(1, 0, time.Minute)
			clientTr := &Transport{
				Conn: newUDPConnLocalhost(t),
				ConnectionIDGenerator: &atomicScriptedConnIDGenerator{
					connLen: 4,
					next: func(call int32) (protocol.ConnectionID, error) {
						if call == 1 {
							return protocol.ParseConnectionID([]byte{1, 2, 3, 4}), nil
						}
						if call == 2 {
							return protocol.ConnectionID{}, tcCase.err()
						}
						return protocol.ConnectionID{}, fmt.Errorf("unexpected CID generation #%d", call)
					},
				},
			}
			defer clientTr.Close()
			require.NoError(t, configureDialSetupAdmission(t, clientTr, (&correlatedDials{budget: budget}).acquire))

			ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
			defer cancel()
			_, dialErr := clientTr.Dial(ctx, ln.Addr(), &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"hq-interop"},
			}, &Config{
				Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
					if traceCount.Add(1) == 1 {
						return &events.Trace{Recorder: firstRecorder}
					}
					return &events.Trace{Recorder: newClosingEventRecorder()}
				},
			})
			require.NoError(t, ctx.Err())
			require.Equal(t, int32(1), connsConstructed.Load(), "must not redial on foreign recreate error")

			var transportErr *qerr.TransportError
			require.ErrorAs(t, dialErr, &transportErr)
			require.False(t, transportErr.Remote)
			require.Equal(t, qerr.InternalError, transportErr.ErrorCode)

			select {
			case <-firstRecorder.closed:
			case <-time.After(scaleDuration(5 * time.Second)):
				t.Fatal("timed out waiting for client qlog recorder to close")
			}

			wantCode := qerr.InternalError
			closedEvents := firstRecorder.Events(qlog.ConnectionClosed{})
			require.Len(t, closedEvents, 1)
			cc := closedEvents[0].(qlog.ConnectionClosed)
			require.Equal(t, qlog.InitiatorLocal, cc.Initiator)
			require.NotNil(t, cc.ConnectionError)
			require.Equal(t, wantCode, *cc.ConnectionError)

			var sentInternalClose bool
			for _, ev := range firstRecorder.Events(qlog.PacketSent{}) {
				ps := ev.(qlog.PacketSent)
				for _, f := range ps.Frames {
					if ccf, ok := f.Frame.(*qlog.ConnectionCloseFrame); ok {
						require.False(t, ccf.IsApplicationError)
						require.Equal(t, uint64(qerr.InternalError), ccf.ErrorCode)
						sentInternalClose = true
					}
				}
			}
			require.True(t, sentInternalClose, "client must send transport CONNECTION_CLOSE with INTERNAL_ERROR")

			budget.requireSettlement(t, false)
			st := budget.state(t)
			require.Zero(t, st.held)
			require.Equal(t, []bool{false}, st.settlements)
		})

		t.Run("server ConnectionIDGenerator/"+tcCase.name, func(t *testing.T) {
			serverRecorder := newClosingEventRecorder()
			budget := newSetupBudget(1, 0, time.Minute)
			serverTr := newSetupTransport(t, budget)
			serverTr.ConnectionIDGenerator = &atomicScriptedConnIDGenerator{
				connLen: 4,
				next: func(call int32) (protocol.ConnectionID, error) {
					if call == 1 {
						return protocol.ParseConnectionID([]byte{9, 8, 7, 6}), nil
					}
					return protocol.ConnectionID{}, tcCase.err()
				},
			}
			defer serverTr.Close()
			serverTLS := testdata.GetTLSConfig()
			serverTLS.NextProtos = []string{"hq-interop"}
			ln, err := serverTr.Listen(serverTLS, &Config{
				Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
					return &events.Trace{Recorder: serverRecorder}
				},
			})
			require.NoError(t, err)
			defer ln.Close()

			clientTr := &Transport{Conn: newUDPConnLocalhost(t)}
			defer clientTr.Close()

			ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
			defer cancel()
			_, dialErr := clientTr.Dial(ctx, ln.Addr(), &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"hq-interop"},
			}, nil)
			require.NoError(t, ctx.Err())

			var transportErr *qerr.TransportError
			require.ErrorAs(t, dialErr, &transportErr)
			require.True(t, transportErr.Remote)
			require.Equal(t, qerr.InternalError, transportErr.ErrorCode)

			select {
			case <-serverRecorder.closed:
			case <-time.After(scaleDuration(5 * time.Second)):
				t.Fatal("timed out waiting for server qlog recorder to close")
			}

			wantCode := qerr.InternalError
			closedEvents := serverRecorder.Events(qlog.ConnectionClosed{})
			require.Len(t, closedEvents, 1)
			cc := closedEvents[0].(qlog.ConnectionClosed)
			require.Equal(t, qlog.InitiatorLocal, cc.Initiator)
			require.NotNil(t, cc.ConnectionError)
			require.Equal(t, wantCode, *cc.ConnectionError)

			budget.requireSettlement(t, false)
			st := budget.state(t)
			require.Zero(t, st.held, "server setup reservation must be torn down, not leaked")
			require.Equal(t, []bool{false}, st.settlements)
		})

		t.Run("client immediate destroy/"+tcCase.name, func(t *testing.T) {
			serverAddr := newUDPConnLocalhost(t).LocalAddr()
			firstRecorder := newClosingEventRecorder()
			var traceCount atomic.Int32
			connsConstructed := countClientConstructors(t)

			budget := newSetupBudget(1, 0, time.Minute)
			clientTr := &Transport{
				Conn: &writeErrPacketConn{
					PacketConn: newUDPConnLocalhost(t),
					err:        tcCase.err(),
				},
			}
			defer clientTr.Close()
			require.NoError(t, configureDialSetupAdmission(t, clientTr, (&correlatedDials{budget: budget}).acquire))

			ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
			defer cancel()
			_, dialErr := clientTr.Dial(ctx, serverAddr, &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"hq-interop"},
			}, &Config{
				Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
					if traceCount.Add(1) == 1 {
						return &events.Trace{Recorder: firstRecorder}
					}
					return &events.Trace{Recorder: newClosingEventRecorder()}
				},
			})
			require.NoError(t, ctx.Err())
			require.Equal(t, int32(1), connsConstructed.Load(), "immediate destroy with foreign recreate error must not redial")
			require.Error(t, dialErr)
			_, isDirectRecreate := dialErr.(*errCloseForRecreating)
			require.False(t, isDirectRecreate, "immediate destroy must not surface a direct *errCloseForRecreating")

			select {
			case <-firstRecorder.closed:
			case <-time.After(scaleDuration(5 * time.Second)):
				t.Fatal("timed out waiting for client qlog recorder to close")
			}

			require.Equal(t,
				[]qlogwriter.Event{qlog.ConnectionClosed{Initiator: qlog.InitiatorLocal}},
				firstRecorder.Events(qlog.ConnectionClosed{}),
			)
			for _, ev := range firstRecorder.Events(qlog.PacketSent{}) {
				ps := ev.(qlog.PacketSent)
				for _, f := range ps.Frames {
					_, isClose := f.Frame.(*qlog.ConnectionCloseFrame)
					require.False(t, isClose, "immediate destroy must not emit CONNECTION_CLOSE")
				}
			}

			budget.requireSettlement(t, false)
			st := budget.state(t)
			require.Zero(t, st.held)
			require.Equal(t, []bool{false}, st.settlements)
		})
	}
}

func TestVersionNegotiationRecreationPreservesQlogAndSetupHandoff(t *testing.T) {
	serverTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer serverTr.Close()
	serverTLS := testdata.GetTLSConfig()
	serverTLS.NextProtos = []string{"hq-interop"}
	ln, err := serverTr.Listen(serverTLS, &Config{Versions: []Version{Version1}})
	require.NoError(t, err)
	defer ln.Close()

	firstRecorder := newClosingEventRecorder()
	secondRecorder := newClosingEventRecorder()
	var traceCount atomic.Int32
	connsConstructed := countClientConstructors(t)

	budget := newSetupBudget(1, 1, time.Minute)
	clientTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer clientTr.Close()
	require.NoError(t, configureDialSetupAdmission(t, clientTr, (&correlatedDials{budget: budget}).acquire))

	ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
	defer cancel()
	conn, err := clientTr.Dial(ctx, ln.Addr(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"hq-interop"},
	}, &Config{
		Versions: []Version{Version2, Version1},
		Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
			if traceCount.Add(1) == 1 {
				return &events.Trace{Recorder: firstRecorder}
			}
			return &events.Trace{Recorder: secondRecorder}
		},
	})
	require.NoError(t, err)
	require.Equal(t, Version1, conn.ConnectionState().Version)
	require.Equal(t, int32(2), connsConstructed.Load(), "genuine Version Negotiation must recreate the dial connection")

	require.Empty(t, firstRecorder.Events(qlog.ConnectionClosed{}), "genuine Version Negotiation must not record ConnectionClosed")
	for _, ev := range firstRecorder.Events(qlog.PacketSent{}) {
		ps := ev.(qlog.PacketSent)
		for _, f := range ps.Frames {
			_, isClose := f.Frame.(*qlog.ConnectionCloseFrame)
			require.False(t, isClose, "genuine Version Negotiation must not emit CONNECTION_CLOSE")
		}
	}
	select {
	case <-firstRecorder.closed:
		t.Fatal("genuine Version Negotiation must keep qlog recorder open across recreation")
	default:
	}

	st := budget.state(t)
	require.Equal(t, [3]int{1, 1, 1}, [3]int{st.acquired, st.held, st.claimed}, "recreation must reuse the detached setup reservation")
	require.Empty(t, st.settlements)

	require.NoError(t, conn.CloseWithError(0, "done"))
	select {
	case <-secondRecorder.closed:
	case <-time.After(scaleDuration(5 * time.Second)):
		t.Fatal("timed out waiting for recreated connection qlog recorder to close")
	}
	budget.requireSettlement(t, false)
	require.Zero(t, budget.state(t).held)
}

func TestHandleCloseErrorApplicationClosePaths(t *testing.T) {
	t.Run("direct remote ApplicationError drains without sending CONNECTION_CLOSE", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			var eventRecorder events.Recorder
			tc := newServerTestConnection(t, ctrl, nil, false, connectionOptTracer(&eventRecorder))
			tc.conn.handshakeComplete = true

			var replacedPayload []byte
			var replacedCalled bool
			tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).Do(
				func(_ []protocol.ConnectionID, b []byte, _ time.Duration) {
					replacedCalled = true
					replacedPayload = b
				},
			)
			tc.connRunner.EXPECT().RemoveResetToken(gomock.Any()).AnyTimes()

			var writes int
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func([]byte, uint16, protocol.ECN) error {
					writes++
					return nil
				},
			).AnyTimes()

			closeErr := &closeError{
				err: &qerr.ApplicationError{
					Remote:       true,
					ErrorCode:    0x42,
					ErrorMessage: "peer done",
				},
			}
			tc.conn.handleCloseError(closeErr)

			require.True(t, replacedCalled)
			require.Nil(t, replacedPayload, "remote close must drain without caching a local CONNECTION_CLOSE")
			require.Zero(t, writes)
			wantCode := qlog.ApplicationErrorCode(0x42)
			require.Equal(t,
				[]qlogwriter.Event{qlog.ConnectionClosed{
					Initiator:        qlog.InitiatorRemote,
					ApplicationError: &wantCode,
					Reason:           "peer done",
				}},
				eventRecorder.Events(qlog.ConnectionClosed{}),
			)
		})
	})

	t.Run("direct local ApplicationError sends application CONNECTION_CLOSE", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			var eventRecorder events.Recorder
			tc := newServerTestConnection(t, ctrl, nil, false, connectionOptTracer(&eventRecorder))
			tc.conn.handshakeComplete = true
			tc.conn.droppedInitialKeys = true
			tc.conn.handshakeConfirmed = true
			useLifecyclePacketPacker(t, ctrl, tc)

			var replacedPayload []byte
			var replacedCalled bool
			tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).Do(
				func(_ []protocol.ConnectionID, b []byte, _ time.Duration) {
					replacedCalled = true
					replacedPayload = b
				},
			)
			tc.connRunner.EXPECT().RemoveResetToken(gomock.Any()).AnyTimes()

			var writes int
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func([]byte, uint16, protocol.ECN) error {
					writes++
					return nil
				},
			).Times(1)

			closeErr := &closeError{
				err: &qerr.ApplicationError{
					Remote:       false,
					ErrorCode:    0x42,
					ErrorMessage: "local shutdown",
				},
			}
			tc.conn.handleCloseError(closeErr)

			require.True(t, replacedCalled)
			require.NotEmpty(t, replacedPayload)
			require.Equal(t, 1, writes)
			wantCode := qlog.ApplicationErrorCode(0x42)
			require.Equal(t,
				[]qlogwriter.Event{qlog.ConnectionClosed{
					Initiator:        qlog.InitiatorLocal,
					ApplicationError: &wantCode,
					Reason:           "local shutdown",
				}},
				eventRecorder.Events(qlog.ConnectionClosed{}),
			)
			var sentAppClose bool
			for _, ev := range eventRecorder.Events(qlog.PacketSent{}) {
				ps := ev.(qlog.PacketSent)
				for _, f := range ps.Frames {
					if ccf, ok := f.Frame.(*qlog.ConnectionCloseFrame); ok {
						require.True(t, ccf.IsApplicationError)
						require.Equal(t, uint64(0x42), ccf.ErrorCode)
						require.Equal(t, "local shutdown", ccf.ReasonPhrase)
						sentAppClose = true
					}
				}
			}
			require.True(t, sentAppClose, "local application close must emit an application CONNECTION_CLOSE frame")
		})
	})
}

func TestConnIDShutdownPreservedAcrossTrailingFrameParsing(t *testing.T) {
	readErr := errors.New("socket read broken")

	appendValidThenTail := func(t *testing.T, base []byte, tailKind string, encLevel protocol.EncryptionLevel) []byte {
		t.Helper()
		payload := append([]byte(nil), base...)
		var err error
		payload, err = (&wire.PingFrame{}).Append(payload, protocol.Version1)
		require.NoError(t, err)
		switch tailKind {
		case "valid_tail":
			if encLevel == protocol.Encryption1RTT {
				payload, err = (&wire.MaxDataFrame{MaximumData: 1 << 30}).Append(payload, protocol.Version1)
				require.NoError(t, err)
			}
		case "truncated_frame_type":
			// 8-byte varint prefix with no following bytes fails ParseType.
			payload = append(payload, 0xc0)
		case "truncated_frame_body":
			if encLevel == protocol.Encryption1RTT {
				// STREAM frame type without stream ID fails ParseStreamFrame.
				payload = append(payload, 0x08)
			} else {
				// ACK frame type without body fails ParseAckFrame (valid in Initial).
				payload = append(payload, 0x02)
			}
		default:
			t.Fatalf("unknown tail kind %q", tailKind)
		}
		return payload
	}

	for _, traced := range []bool{false, true} {
		for _, tailKind := range []string{"valid_tail", "truncated_frame_type", "truncated_frame_body"} {
			t.Run(fmt.Sprintf("retire/qlog=%t/%s", traced, tailKind), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctrl := gomock.NewController(t)
					unpacker := NewMockUnpacker(ctrl)
					var eventRecorder events.Recorder
					opts := []testConnectionOpt{
						connectionOptUnpacker(unpacker),
						connectionOptHandshakeConfirmed(),
					}
					if traced {
						opts = append(opts, connectionOptTracer(&eventRecorder))
					}
					tc := newServerTestConnection(t, ctrl, nil, false, opts...)

					tr := &Transport{
						connIDLen:   tc.srcConnID.Len(),
						handlers:    make(map[protocol.ConnectionID]packetHandlerEntry),
						resetTokens: make(map[protocol.StatelessResetToken]packetHandler),
						logger:      utils.DefaultLogger,
					}
					route := (*packetHandlerMap)(tr)
					require.True(t, route.Add(tc.srcConnID, tc.conn))

					running := make(chan struct{})
					close(running)
					srv := &baseServer{
						errorChan:     make(chan struct{}),
						running:       running,
						stopAccepting: make(chan struct{}),
					}
					srv.handshakingCount.Add(1)
					tr.server = srv

					firstIssued := protocol.ParseConnectionID([]byte{4, 4, 4, 4, 4, 4})
					replacement := protocol.ParseConnectionID([]byte{5, 5, 5, 5, 5, 5})
					gen := &scriptedConnIDGenerator{
						connLen: tc.srcConnID.Len(),
						next: func(call int) (protocol.ConnectionID, error) {
							if call == 1 {
								return firstIssued, nil
							}
							return replacement, nil
						},
					}
					tc.conn.connIDGenerator = newTestConnIDGenerator(tc, route, nil, tc.conn.queueControlFrame, gen)
					require.NoError(t, tc.conn.connIDGenerator.SetMaxActiveConnIDs(2))
					initialSendWindow := tc.conn.connFlowController.SendWindowSize()

					var writes int
					tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
						func([]byte, uint16, protocol.ECN) error {
							writes++
							return nil
						},
					).AnyTimes()

					base, err := (&wire.RetireConnectionIDFrame{SequenceNumber: 1}).Append(nil, protocol.Version1)
					require.NoError(t, err)
					payload := appendValidThenTail(t, base, tailKind, protocol.Encryption1RTT)
					unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
						protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
					)

					runErrChan := make(chan error, 1)
					go func() { runErrChan <- tc.conn.run() }()
					synctest.Wait()

					closeDone := make(chan struct{})
					releaseListener := sync.OnceFunc(func() { srv.handshakingCount.Done() })
					defer func() {
						releaseListener()
						<-closeDone
					}()
					go func() {
						defer close(closeDone)
						tr.close(readErr)
					}()
					synctest.Wait()

					tc.conn.handlePacket(receivedPacket{
						data:       make([]byte, 100),
						buffer:     getPacketBuffer(),
						remoteAddr: tc.remoteAddr,
						rcvTime:    monotime.Now(),
					})
					synctest.Wait()

					runErr := <-runErrChan
					cause := context.Cause(tc.conn.Context())
					require.ErrorIs(t, runErr, ErrTransportClosed)
					require.ErrorIs(t, cause, ErrTransportClosed)
					require.ErrorIs(t, cause, net.ErrClosed)
					require.ErrorIs(t, cause, readErr)
					require.Zero(t, writes, "terminal transport shutdown must attempt zero CONNECTION_CLOSE writes")
					require.Equal(t, initialSendWindow, tc.conn.connFlowController.SendWindowSize(), "trailing MAX_DATA after handler failure must not be handled")

					for _, cid := range []protocol.ConnectionID{tc.srcConnID, firstIssued, replacement} {
						_, ok := route.Get(cid)
						require.False(t, ok, "route %s must be removed immediately", cid)
					}

					if traced {
						require.Equal(t,
							[]qlogwriter.Event{qlog.ConnectionClosed{Initiator: qlog.InitiatorLocal}},
							eventRecorder.Events(qlog.ConnectionClosed{}),
						)
						rcvd := eventRecorder.Events(qlog.PacketReceived{})
						require.Len(t, rcvd, 1)
						frames := rcvd[0].(qlog.PacketReceived).Frames
						require.GreaterOrEqual(t, len(frames), 2)
						require.Equal(t, &wire.RetireConnectionIDFrame{SequenceNumber: 1}, frames[0].Frame)
						require.Equal(t, &wire.PingFrame{}, frames[1].Frame)
					}

					releaseListener()
					synctest.Wait()
					<-closeDone
				})
			})

			t.Run(fmt.Sprintf("crypto_transport_params/qlog=%t/%s", traced, tailKind), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctrl := gomock.NewController(t)
					unpacker := NewMockUnpacker(ctrl)
					cs := mocks.NewMockCryptoSetup(ctrl)
					var eventRecorder events.Recorder
					opts := []testConnectionOpt{
						connectionOptUnpacker(unpacker),
						connectionOptCryptoSetup(cs),
					}
					if traced {
						opts = append(opts, connectionOptTracer(&eventRecorder))
					}
					tc := newServerTestConnection(t, ctrl, nil, false, opts...)
					tc.conn.handshakeDestConnID = tc.destConnID

					tr := &Transport{
						connIDLen:   tc.srcConnID.Len(),
						handlers:    make(map[protocol.ConnectionID]packetHandlerEntry),
						resetTokens: make(map[protocol.StatelessResetToken]packetHandler),
						logger:      utils.DefaultLogger,
					}
					route := (*packetHandlerMap)(tr)
					require.True(t, route.Add(tc.srcConnID, tc.conn))

					running := make(chan struct{})
					close(running)
					srv := &baseServer{
						errorChan:     make(chan struct{}),
						running:       running,
						stopAccepting: make(chan struct{}),
					}
					srv.handshakingCount.Add(1)
					tr.server = srv

					candidate := protocol.ParseConnectionID([]byte{6, 6, 6, 6, 6, 6})
					gen := &scriptedConnIDGenerator{
						connLen: tc.srcConnID.Len(),
						next:    func(int) (protocol.ConnectionID, error) { return candidate, nil },
					}
					tc.conn.connIDGenerator = newTestConnIDGenerator(tc, route, nil, tc.conn.queueControlFrame, gen)

					var cryptoHandled int
					cs.EXPECT().StartHandshake(gomock.Any()).Return(nil)
					cs.EXPECT().Close().Return(nil)
					var pendingEvents []handshake.Event
					cs.EXPECT().NextEvent().DoAndReturn(func() handshake.Event {
						if len(pendingEvents) == 0 {
							return handshake.Event{Kind: handshake.EventNoEvent}
						}
						ev := pendingEvents[0]
						pendingEvents = pendingEvents[1:]
						return ev
					}).AnyTimes()
					cs.EXPECT().HandleMessage(gomock.Any(), protocol.EncryptionInitial).DoAndReturn(func([]byte, protocol.EncryptionLevel) error {
						cryptoHandled++
						pendingEvents = append(pendingEvents, handshake.Event{
							Kind: handshake.EventReceivedTransportParameters,
							TransportParameters: &wire.TransportParameters{
								InitialSourceConnectionID: tc.destConnID,
								ActiveConnectionIDLimit:   2,
								MaxUDPPayloadSize:         protocol.MaxPacketBufferSize,
							},
						})
						return nil
					}).Times(1)

					var writes int
					tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
						func([]byte, uint16, protocol.ECN) error {
							writes++
							return nil
						},
					).AnyTimes()

					base, err := (&wire.CryptoFrame{Offset: 0, Data: []byte("clienthello")}).Append(nil, protocol.Version1)
					require.NoError(t, err)
					if tailKind == "valid_tail" {
						// Add a second CRYPTO frame to prove trailing frames after handler failure are never handled.
						base, err = (&wire.CryptoFrame{Offset: 11, Data: []byte("trailing")}).Append(base, protocol.Version1)
						require.NoError(t, err)
					}
					payload := appendValidThenTail(t, base, tailKind, protocol.EncryptionInitial)

					hdr := &wire.ExtendedHeader{
						Header: wire.Header{
							Type:             protocol.PacketTypeInitial,
							DestConnectionID: tc.srcConnID,
							SrcConnectionID:  tc.destConnID,
							Version:          protocol.Version1,
							Length:           protocol.MinInitialPacketSize,
						},
						PacketNumber:    1,
						PacketNumberLen: protocol.PacketNumberLen1,
					}
					unpackedHdr := *hdr
					unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(&unpackedPacket{
						encryptionLevel: protocol.EncryptionInitial,
						hdr:             &unpackedHdr,
						data:            payload,
					}, nil)

					runErrChan := make(chan error, 1)
					go func() { runErrChan <- tc.conn.run() }()
					synctest.Wait()

					closeDone := make(chan struct{})
					releaseListener := sync.OnceFunc(func() { srv.handshakingCount.Done() })
					defer func() {
						releaseListener()
						<-closeDone
					}()
					go func() {
						defer close(closeDone)
						tr.close(readErr)
					}()
					synctest.Wait()

					pkt := getLongHeaderPacket(t, tc.remoteAddr, hdr, make([]byte, protocol.MinInitialPacketSize))
					pkt.rcvTime = monotime.Now()
					tc.conn.handlePacket(pkt)
					synctest.Wait()

					runErr := <-runErrChan
					cause := context.Cause(tc.conn.Context())
					require.ErrorIs(t, runErr, ErrTransportClosed)
					require.ErrorIs(t, cause, ErrTransportClosed)
					require.ErrorIs(t, cause, net.ErrClosed)
					require.ErrorIs(t, cause, readErr)
					require.Equal(t, 1, cryptoHandled, "trailing CRYPTO frame after handler failure must never be handled")
					require.Zero(t, writes, "terminal transport shutdown must attempt zero CONNECTION_CLOSE writes")

					for _, cid := range []protocol.ConnectionID{tc.srcConnID, candidate} {
						_, ok := route.Get(cid)
						require.False(t, ok, "route %s must be removed immediately", cid)
					}

					if traced {
						require.Equal(t,
							[]qlogwriter.Event{qlog.ConnectionClosed{Initiator: qlog.InitiatorLocal}},
							eventRecorder.Events(qlog.ConnectionClosed{}),
						)
						rcvd := eventRecorder.Events(qlog.PacketReceived{})
						require.Len(t, rcvd, 1)
						frames := rcvd[0].(qlog.PacketReceived).Frames
						require.GreaterOrEqual(t, len(frames), 2)
						require.Equal(t, &qlog.CryptoFrame{Offset: 0, Length: int64(len("clienthello"))}, frames[0].Frame)
					}

					releaseListener()
					synctest.Wait()
					<-closeDone
				})
			})
		}

		t.Run(fmt.Sprintf("malformed_without_shutdown/qlog=%t", traced), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				var eventRecorder events.Recorder
				var log func([]qlog.Frame)
				if traced {
					log = func(frames []qlog.Frame) {
						eventRecorder.RecordEvent(qlog.PacketReceived{Frames: frames})
					}
				}
				tc := newServerTestConnection(t, ctrl, nil, false, connectionOptHandshakeConfirmed())
				base, err := (&wire.PingFrame{}).Append(nil, protocol.Version1)
				require.NoError(t, err)
				// Truncated STREAM frame body with no earlier handler error.
				payload := append(base, 0x08)
				_, _, _, err = tc.conn.handleFrames(payload, tc.srcConnID, protocol.Encryption1RTT, log, monotime.Now())
				var transportErr *qerr.TransportError
				require.ErrorAs(t, err, &transportErr)
				require.Equal(t, qerr.FrameEncodingError, transportErr.ErrorCode)
			})
		})

		for _, tailKind := range []string{"truncated_frame_type", "truncated_frame_body"} {
			t.Run(fmt.Sprintf("ordinary_handler_error_then_malformed/qlog=%t/%s", traced, tailKind), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctrl := gomock.NewController(t)
					var eventRecorder events.Recorder
					var log func([]qlog.Frame)
					if traced {
						log = func(frames []qlog.Frame) {
							eventRecorder.RecordEvent(qlog.PacketReceived{Frames: frames})
						}
					}
					tc := newServerTestConnection(t, ctrl, nil, false, connectionOptHandshakeConfirmed())
					// Retiring an unissued CID sequence number returns PROTOCOL_VIOLATION (not runner shutdown).
					base, err := (&wire.RetireConnectionIDFrame{SequenceNumber: 99}).Append(nil, protocol.Version1)
					require.NoError(t, err)
					payload := appendValidThenTail(t, base, tailKind, protocol.Encryption1RTT)
					_, _, _, err = tc.conn.handleFrames(payload, tc.srcConnID, protocol.Encryption1RTT, log, monotime.Now())
					var transportErr *qerr.TransportError
					require.ErrorAs(t, err, &transportErr)
					if traced {
						require.Equal(t, qerr.FrameEncodingError, transportErr.ErrorCode)
					} else {
						require.Equal(t, qerr.ProtocolViolation, transportErr.ErrorCode)
					}
				})
			})
		}
	}
}

func TestConnIDGeneratorErrTransportClosedDistinctFromRunnerShutdown(t *testing.T) {
	readErr := errors.New("socket read broken")
	genErr := errors.New("custom generator failed")

	for _, tcCase := range []struct {
		name           string
		generatorErr   error
		runnerShutdown bool
	}{
		{name: "custom generator returning ErrTransportClosed", generatorErr: ErrTransportClosed},
		{name: "custom generator returning ordinary error", generatorErr: genErr},
		{name: "actual runner shutdown", runnerShutdown: true},
	} {
		t.Run(tcCase.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				unpacker := NewMockUnpacker(ctrl)
				var eventRecorder events.Recorder
				tc := newServerTestConnection(
					t,
					ctrl,
					nil,
					false,
					connectionOptUnpacker(unpacker),
					connectionOptHandshakeConfirmed(),
					connectionOptTracer(&eventRecorder),
				)
				tc.conn.droppedInitialKeys = true
				useLifecyclePacketPacker(t, ctrl, tc)

				tr := &Transport{
					connIDLen:   tc.srcConnID.Len(),
					handlers:    make(map[protocol.ConnectionID]packetHandlerEntry),
					resetTokens: make(map[protocol.StatelessResetToken]packetHandler),
					logger:      utils.DefaultLogger,
				}
				route := (*packetHandlerMap)(tr)
				require.True(t, route.Add(tc.srcConnID, tc.conn))
				defer tr.retireClosedStates(false)

				running := make(chan struct{})
				close(running)
				srv := &baseServer{
					errorChan:     make(chan struct{}),
					running:       running,
					stopAccepting: make(chan struct{}),
				}
				if tcCase.runnerShutdown {
					srv.handshakingCount.Add(1)
					tr.server = srv
				}

				firstIssued := protocol.ParseConnectionID([]byte{4, 4, 4, 4, 4, 4})
				replacement := protocol.ParseConnectionID([]byte{5, 5, 5, 5, 5, 5})
				gen := &scriptedConnIDGenerator{
					connLen: tc.srcConnID.Len(),
					next: func(call int) (protocol.ConnectionID, error) {
						if call == 1 {
							return firstIssued, nil
						}
						if tcCase.generatorErr != nil {
							return protocol.ConnectionID{}, tcCase.generatorErr
						}
						return replacement, nil
					},
				}
				tc.conn.connIDGenerator = newTestConnIDGenerator(tc, route, nil, tc.conn.queueControlFrame, gen)
				require.NoError(t, tc.conn.connIDGenerator.SetMaxActiveConnIDs(2))

				var writes int
				tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
					func([]byte, uint16, protocol.ECN) error {
						writes++
						return nil
					},
				).AnyTimes()

				payload, err := (&wire.RetireConnectionIDFrame{SequenceNumber: 1}).Append(nil, protocol.Version1)
				require.NoError(t, err)
				unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
				)

				runErrChan := make(chan error, 1)
				go func() { runErrChan <- tc.conn.run() }()
				synctest.Wait()

				var closeDone chan struct{}
				var releaseListener func()
				if tcCase.runnerShutdown {
					closeDone = make(chan struct{})
					releaseListener = sync.OnceFunc(func() { srv.handshakingCount.Done() })
					defer func() {
						releaseListener()
						<-closeDone
					}()
					go func() {
						defer close(closeDone)
						tr.close(readErr)
					}()
					synctest.Wait()
				}

				tc.conn.handlePacket(receivedPacket{
					data:       make([]byte, 100),
					buffer:     getPacketBuffer(),
					remoteAddr: tc.remoteAddr,
					rcvTime:    monotime.Now(),
				})
				synctest.Wait()

				runErr := <-runErrChan
				cause := context.Cause(tc.conn.Context())

				if tcCase.runnerShutdown {
					require.ErrorIs(t, runErr, ErrTransportClosed)
					require.ErrorIs(t, cause, ErrTransportClosed)
					require.ErrorIs(t, cause, net.ErrClosed)
					require.ErrorIs(t, cause, readErr)
					require.Zero(t, writes, "actual runner shutdown must attempt zero CONNECTION_CLOSE writes")
					require.Equal(t,
						[]qlogwriter.Event{qlog.ConnectionClosed{Initiator: qlog.InitiatorLocal}},
						eventRecorder.Events(qlog.ConnectionClosed{}),
					)
					for _, cid := range []protocol.ConnectionID{tc.srcConnID, firstIssued, replacement} {
						_, ok := route.Get(cid)
						require.False(t, ok, "route %s must be removed immediately", cid)
					}
					releaseListener()
					synctest.Wait()
					<-closeDone
					return
				}

				var transportErr *qerr.TransportError
				require.ErrorAs(t, runErr, &transportErr)
				require.False(t, transportErr.Remote)
				require.Equal(t, qerr.InternalError, transportErr.ErrorCode)
				require.NotErrorIs(t, runErr, ErrTransportClosed)
				require.ErrorAs(t, cause, &transportErr)
				require.Equal(t, qerr.InternalError, transportErr.ErrorCode)
				require.Equal(t, 1, writes, "generator error on open transport must attempt a CONNECTION_CLOSE write")
				wantCode := qerr.InternalError
				require.Equal(t,
					[]qlogwriter.Event{qlog.ConnectionClosed{
						Initiator:       qlog.InitiatorLocal,
						ConnectionError: &wantCode,
						Reason:          tcCase.generatorErr.Error(),
					}},
					eventRecorder.Events(qlog.ConnectionClosed{}),
				)
				var sentInternalClose bool
				for _, ev := range eventRecorder.Events(qlog.PacketSent{}) {
					ps := ev.(qlog.PacketSent)
					for _, f := range ps.Frames {
						if ccf, ok := f.Frame.(*qlog.ConnectionCloseFrame); ok {
							require.False(t, ccf.IsApplicationError)
							require.Equal(t, uint64(qerr.InternalError), ccf.ErrorCode)
							sentInternalClose = true
						}
					}
				}
				require.True(t, sentInternalClose, "generator error on open transport must emit local INTERNAL_ERROR CONNECTION_CLOSE")
			})
		})
	}
}

func TestAddPathProbeAbortsOnRunnerAttachmentRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		cs := mocks.NewMockCryptoSetup(ctrl)
		cs.EXPECT().StartHandshake(gomock.Any()).Return(nil)
		cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent})
		cs.EXPECT().Close().Return(nil)
		tc := newClientTestConnection(
			t,
			ctrl,
			nil,
			false,
			connectionOptCryptoSetup(cs),
			connectionOptHandshakeConfirmed(),
		)
		tc.conn.peerParams = &wire.TransportParameters{ActiveConnectionIDLimit: 4}
		tc.conn.sentFirstPacket = true
		require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40}),
			StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
		}))
		allowProbeRunnerCalls(tc)
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

		var targetWrites atomic.Int32
		target := newProbeTargetTransport(&recordingProbeRawConn{writes: &targetWrites}, tc.srcConnID.Len())
		incumbent := &mockPacketHandler{}
		require.True(t, (*packetHandlerMap)(target).Add(tc.srcConnID, incumbent))

		path, err := tc.conn.AddPath(target)
		require.NoError(t, err)

		probeCtx := t.Context()
		// Start two overlapping probes and wait until both are durably blocked in
		// Path.Probe before run() processes NextPathToProbe.
		probeErr1 := make(chan error, 1)
		probeErr2 := make(chan error, 1)
		go func() { probeErr1 <- path.Probe(probeCtx) }()
		go func() { probeErr2 <- path.Probe(probeCtx) }()
		synctest.Wait()

		runErr := make(chan error, 1)
		go func() { runErr <- tc.conn.run() }()
		synctest.Wait()

		for i, ch := range []chan error{probeErr1, probeErr2} {
			select {
			case err := <-ch:
				require.ErrorIs(t, err, errConnIDRegistrationFailed, "probe caller %d", i+1)
				require.NoError(t, probeCtx.Err(), "caller context must still be live")
			default:
				t.Fatalf("Path.Probe caller %d did not return attachment failure", i+1)
			}
		}

		select {
		case err := <-runErr:
			var transportErr *qerr.TransportError
			require.ErrorAs(t, err, &transportErr)
			require.Equal(t, qerr.InternalError, transportErr.ErrorCode)
		default:
			t.Fatal("connection did not close after runner attachment failure")
		}

		require.Zero(t, targetWrites.Load(), "rejected transport must record zero PATH_CHALLENGE writes")
		h, ok := (*packetHandlerMap)(target).Get(tc.srcConnID)
		require.True(t, ok)
		require.Same(t, incumbent, h, "incumbent route on target transport must stay intact")
	})
}

func TestAddPathProbeWakesDistinctHandleOnRunnerAttachmentRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		cs := mocks.NewMockCryptoSetup(ctrl)
		cs.EXPECT().StartHandshake(gomock.Any()).Return(nil)
		cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent})
		cs.EXPECT().Close().Return(nil)
		tc := newClientTestConnection(
			t,
			ctrl,
			nil,
			false,
			connectionOptCryptoSetup(cs),
			connectionOptHandshakeConfirmed(),
		)
		tc.conn.peerParams = &wire.TransportParameters{ActiveConnectionIDLimit: 4}
		tc.conn.sentFirstPacket = true
		require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40}),
			StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
		}))
		require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      2,
			ConnectionID:        protocol.ParseConnectionID([]byte{0x50, 0x60, 0x70, 0x80}),
			StatelessResetToken: protocol.StatelessResetToken{5, 6, 7, 8},
		}))
		allowProbeRunnerCalls(tc)
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

		var target1Writes, target2Writes atomic.Int32
		target1 := newProbeTargetTransport(&recordingProbeRawConn{writes: &target1Writes}, tc.srcConnID.Len())
		incumbent := &mockPacketHandler{}
		require.True(t, (*packetHandlerMap)(target1).Add(tc.srcConnID, incumbent))

		target2 := newProbeTargetTransport(&recordingProbeRawConn{writes: &target2Writes}, tc.srcConnID.Len())

		path1, err := tc.conn.AddPath(target1)
		require.NoError(t, err)
		path2, err := tc.conn.AddPath(target2)
		require.NoError(t, err)

		probeCtx1 := t.Context()
		probeCtx2 := t.Context()
		probeErr1 := make(chan error, 1)
		probeErr2 := make(chan error, 1)
		go func() { probeErr1 <- path1.Probe(probeCtx1) }()
		synctest.Wait()
		go func() { probeErr2 <- path2.Probe(probeCtx2) }()
		synctest.Wait()

		runErr := make(chan error, 1)
		go func() { runErr <- tc.conn.run() }()
		synctest.Wait()

		var connCause error
		select {
		case err := <-runErr:
			var transportErr *qerr.TransportError
			require.ErrorAs(t, err, &transportErr)
			require.Equal(t, qerr.InternalError, transportErr.ErrorCode)
			connCause = context.Cause(tc.conn.Context())
			require.ErrorAs(t, connCause, &transportErr)
		default:
			t.Fatal("connection did not close after runner attachment failure")
		}

		select {
		case err := <-probeErr1:
			require.ErrorIs(t, err, errConnIDRegistrationFailed)
			require.NoError(t, probeCtx1.Err(), "refused handle caller context must remain live")
		default:
			t.Fatal("refused handle Path.Probe did not return")
		}

		select {
		case err := <-probeErr2:
			require.Equal(t, connCause, err, "distinct handle must wake with Conn.Context cause")
			require.NoError(t, probeCtx2.Err(), "distinct handle caller context must remain live")
		default:
			t.Fatal("distinct handle Path.Probe remained blocked after connection close")
		}

		require.Zero(t, target1Writes.Load())
		require.Zero(t, target2Writes.Load())
		h, ok := (*packetHandlerMap)(target1).Get(tc.srcConnID)
		require.True(t, ok)
		require.Same(t, incumbent, h)
		_, ok = (*packetHandlerMap)(target2).Get(tc.srcConnID)
		require.False(t, ok)
	})
}

func TestAddPathProbeWakesOnOrdinaryConnectionClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tc := newClientTestConnection(
			t,
			ctrl,
			nil,
			false,
			connectionOptHandshakeConfirmed(),
		)
		useSchedulingPacketPacker(t, ctrl, tc, nil)
		tc.conn.droppedInitialKeys = true
		tc.conn.peerParams = &wire.TransportParameters{ActiveConnectionIDLimit: 4}
		tc.conn.sentFirstPacket = true
		require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40}),
			StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
		}))
		allowProbeRunnerCalls(tc)
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

		var targetWrites atomic.Int32
		target := newProbeTargetTransport(&recordingProbeRawConn{writes: &targetWrites}, tc.srcConnID.Len())

		path, err := tc.conn.AddPath(target)
		require.NoError(t, err)

		runErr := make(chan error, 1)
		go func() { runErr <- tc.conn.run() }()
		synctest.Wait()

		probeCtx := t.Context()
		probeErr := make(chan error, 1)
		go func() { probeErr <- path.Probe(probeCtx) }()
		synctest.Wait()
		require.Positive(t, targetWrites.Load(), "probe should be in flight before connection close")

		require.NoError(t, tc.conn.CloseWithError(0x42, "ordinary close"))
		synctest.Wait()

		<-runErr
		connCause := context.Cause(tc.conn.Context())
		var appErr *qerr.ApplicationError
		require.ErrorAs(t, connCause, &appErr)
		require.Equal(t, qerr.ApplicationErrorCode(0x42), appErr.ErrorCode)

		select {
		case err := <-probeErr:
			require.Equal(t, connCause, err)
			require.NoError(t, probeCtx.Err())
		default:
			t.Fatal("in-flight Path.Probe did not wake on ordinary connection close")
		}

		// Probing after the connection has already closed must also return its cause immediately.
		require.Equal(t, connCause, path.Probe(probeCtx))
	})
}

func TestAddPathProbeRejectsInvalidTargetsWithoutPeerCIDSpares(t *testing.T) {
	t.Run("zero spare peer CIDs", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tc := newClientTestConnection(t, ctrl, nil, false, connectionOptHandshakeConfirmed())
			useSchedulingPacketPacker(t, ctrl, tc, nil)
			tc.conn.droppedInitialKeys = true
			tc.conn.peerParams = &wire.TransportParameters{ActiveConnectionIDLimit: 4}
			tc.conn.sentFirstPacket = true
			tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			synctest.Wait()

			closedTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &atomic.Int32{}}, tc.srcConnID.Len())
			closedTarget.transportClosed = true
			mismatchedTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &atomic.Int32{}}, tc.srcConnID.Len()+2)

			closedPath, err := tc.conn.AddPath(closedTarget)
			require.NoError(t, err)
			mismatchedPath, err := tc.conn.AddPath(mismatchedTarget)
			require.NoError(t, err)

			liveCtx := t.Context()
			closedErr := make(chan error, 1)
			mismatchedErr := make(chan error, 1)
			go func() { closedErr <- closedPath.Probe(liveCtx) }()
			go func() { mismatchedErr <- mismatchedPath.Probe(liveCtx) }()
			synctest.Wait()

			select {
			case err := <-closedErr:
				require.ErrorIs(t, err, net.ErrClosed)
				require.NoError(t, liveCtx.Err())
			default:
				t.Fatal("closed target did not reject with zero spare peer CIDs")
			}
			select {
			case err := <-mismatchedErr:
				require.Error(t, err)
				require.True(t, isLegacyTargetRejection(err))
				require.NoError(t, liveCtx.Err())
			default:
				t.Fatal("mismatched target did not reject with zero spare peer CIDs")
			}
			require.NoError(t, tc.conn.Context().Err(), "connection must stay alive after target rejections")

			require.NoError(t, tc.conn.CloseWithError(0, "done"))
			synctest.Wait()
			<-runErr
		})
	})

	t.Run("one spare peer CID preserved for compatible target", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tc := newClientTestConnection(t, ctrl, nil, false, connectionOptHandshakeConfirmed())
			useSchedulingPacketPacker(t, ctrl, tc, nil)
			tc.conn.droppedInitialKeys = true
			tc.conn.peerParams = &wire.TransportParameters{ActiveConnectionIDLimit: 4}
			tc.conn.sentFirstPacket = true
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40}),
				StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
			}))
			allowProbeRunnerCalls(tc)
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			synctest.Wait()

			closedTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &atomic.Int32{}}, tc.srcConnID.Len())
			closedTarget.transportClosed = true
			mismatchedTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &atomic.Int32{}}, tc.srcConnID.Len()+2)
			var compatWrites atomic.Int32
			compatTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &compatWrites}, tc.srcConnID.Len())

			closedPath, err := tc.conn.AddPath(closedTarget)
			require.NoError(t, err)
			mismatchedPath, err := tc.conn.AddPath(mismatchedTarget)
			require.NoError(t, err)
			compatPath, err := tc.conn.AddPath(compatTarget)
			require.NoError(t, err)

			liveCtx := t.Context()
			closedErr := make(chan error, 1)
			mismatchedErr := make(chan error, 1)
			go func() { closedErr <- closedPath.Probe(liveCtx) }()
			go func() { mismatchedErr <- mismatchedPath.Probe(liveCtx) }()
			synctest.Wait()
			require.ErrorIs(t, <-closedErr, net.ErrClosed)
			require.True(t, isLegacyTargetRejection(<-mismatchedErr))

			// Sole spare peer CID must still be available for the compatible target.
			compatCtx, cancelCompat := context.WithCancel(liveCtx)
			compatErr := make(chan error, 1)
			go func() { compatErr <- compatPath.Probe(compatCtx) }()
			synctest.Wait()
			require.Positive(t, compatWrites.Load(), "compatible target must probe immediately using the preserved sole spare CID")
			cancelCompat()
			synctest.Wait()
			require.ErrorIs(t, <-compatErr, context.Canceled)

			require.NoError(t, tc.conn.CloseWithError(0, "done"))
			synctest.Wait()
			<-runErr
		})
	})
}

type recordingProbeRawConn struct {
	rawConn
	writes    *atomic.Int32
	localAddr net.Addr
	onWrite   func([]byte)
}

func (c *recordingProbeRawConn) WritePacket(b []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	c.writes.Add(1)
	if c.onWrite != nil {
		c.onWrite(append([]byte(nil), b...))
	}
	return len(b), nil
}

func (c *recordingProbeRawConn) SetReadDeadline(time.Time) error { return nil }

func (c *recordingProbeRawConn) capabilities() connCapabilities { return connCapabilities{} }

func (c *recordingProbeRawConn) LocalAddr() net.Addr {
	if c.localAddr != nil {
		return c.localAddr
	}
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

// newCapturingProbeRawConn returns a recordingProbeRawConn that counts writes
// in writes and copies each written packet into the returned channel, dropping
// packets once its four slots are full. localAddr may be nil.
func newCapturingProbeRawConn(writes *atomic.Int32, localAddr net.Addr) (*recordingProbeRawConn, <-chan []byte) {
	packets := make(chan []byte, 4)
	return &recordingProbeRawConn{
		writes:    writes,
		localAddr: localAddr,
		onWrite: func(pkt []byte) {
			select {
			case packets <- pkt:
			default:
			}
		},
	}, packets
}

// newProbeTargetTransport returns a stub Transport around conn for AddPath
// probe tests. It marks initOnce done without running Transport.init, so only
// conn, connIDLen, handlers and logger are set. connIDLen is explicit because
// some tests deliberately use a length that does not match the connection's.
func newProbeTargetTransport(conn *recordingProbeRawConn, connIDLen int) *Transport {
	tr := &Transport{
		conn:      conn,
		connIDLen: connIDLen,
		handlers:  make(map[protocol.ConnectionID]packetHandlerEntry),
		logger:    utils.DefaultLogger,
	}
	tr.initOnce.Do(func() {})
	return tr
}

// newProbeOriginClient returns a handshake-confirmed client test connection
// using the scheduling packet packer, with the peer's transport parameters
// (active connection ID limit 4) applied and its first packet marked as sent.
func newProbeOriginClient(t *testing.T, ctrl *gomock.Controller) (*testConnection, *MockUnpacker) {
	t.Helper()
	unpacker := NewMockUnpacker(ctrl)
	tc := newClientTestConnection(
		t,
		ctrl,
		nil,
		false,
		connectionOptUnpacker(unpacker),
		connectionOptHandshakeConfirmed(),
	)
	useSchedulingPacketPacker(t, ctrl, tc, nil)
	tc.conn.droppedInitialKeys = true
	require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID:       tc.destConnID,
		OriginalDestinationConnectionID: tc.destConnID,
		ActiveConnectionIDLimit:         4,
	}))
	tc.conn.applyTransportParameters()
	tc.conn.sentFirstPacket = true
	return tc, unpacker
}

// allowProbeRunnerCalls lets tc's connection runner receive any number of
// reset-token, close and removal calls.
func allowProbeRunnerCalls(tc *testConnection) {
	tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
	tc.connRunner.EXPECT().RemoveResetToken(gomock.Any()).AnyTimes()
	tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
}

// deliverPathResponse decodes the PATH_CHALLENGE in probePkt, sent to
// destConnID, and delivers a matching PATH_RESPONSE to tc through the mock
// unpacker as packet number pn on path 0, then waits for the bubble to settle.
// It must run inside a synctest bubble.
func deliverPathResponse(t *testing.T, tc *testConnection, unpacker *MockUnpacker, probePkt []byte, destConnID protocol.ConnectionID, pn protocol.PacketNumber) {
	t.Helper()
	challenge, err := decodeSchedulingProbe(probePkt, destConnID)
	require.NoError(t, err)
	respPayload, err := (&wire.PathResponseFrame{Data: challenge.Data}).Append(nil, protocol.Version1)
	require.NoError(t, err)
	unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
		pn, protocol.PacketNumberLen2, protocol.KeyPhaseZero, respPayload, nil,
	)
	tc.conn.handlePacket(receivedPacket{
		data:       make([]byte, 100),
		buffer:     getPacketBuffer(),
		remoteAddr: tc.remoteAddr,
		rcvTime:    monotime.Now(),
	})
	synctest.Wait()
}

func TestAddPathProbeRejectsInvalidTargetsAheadOfEmissionGates(t *testing.T) {
	t.Run("closed target under full origin send queue", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tc, unpacker := newProbeOriginClient(t, ctrl)
			spareCID := protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40})
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        spareCID,
				StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
			}))
			allowProbeRunnerCalls(tc)

			// Hold the real origin send queue full by blocking its first socket write.
			q := tc.conn.emission.queue.(*sendQueue)
			for range sendQueueCapacity {
				buf := getPacketBuffer()
				buf.Data = append(buf.Data, 0xff)
				q.Send(buf, 0, protocol.ECNUnsupported, sendMetadata{})
			}
			releaseQueue := make(chan struct{})
			released := false
			var originWrites atomic.Int32
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func([]byte, uint16, protocol.ECN) error {
				if originWrites.Add(1) == 1 {
					<-releaseQueue
				}
				return nil
			}).AnyTimes()

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			defer func() {
				if !released {
					close(releaseQueue)
				}
				_ = tc.conn.CloseWithError(0, "done")
				synctest.Wait()
				<-runErr
			}()
			synctest.Wait()
			// The send worker popped one entry and is now blocked in Write; fill
			// the vacated queue slot so WouldBlock stays true.
			refill := getPacketBuffer()
			refill.Data = append(refill.Data, 0xff)
			q.Send(refill, 0, protocol.ECNUnsupported, sendMetadata{})
			tc.conn.scheduleSending()
			synctest.Wait()
			require.True(t, q.WouldBlock(), "origin send queue must be held full")

			var closedWrites, compatWrites atomic.Int32
			closedTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &closedWrites}, tc.srcConnID.Len())

			compatAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
			compatConn, compatPackets := newCapturingProbeRawConn(&compatWrites, compatAddr)
			compatTarget := newProbeTargetTransport(compatConn, tc.srcConnID.Len())

			closedPath, err := tc.conn.AddPath(closedTarget)
			require.NoError(t, err)
			require.NoError(t, closedTarget.Close())

			compatPath, err := tc.conn.AddPath(compatTarget)
			require.NoError(t, err)

			liveCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			closedErr := make(chan error, 1)
			compatErr := make(chan error, 1)
			go func() { closedErr <- closedPath.Probe(liveCtx) }()
			go func() { compatErr <- compatPath.Probe(liveCtx) }()
			synctest.Wait()

			select {
			case err := <-closedErr:
				require.ErrorIs(t, err, net.ErrClosed)
				require.NoError(t, liveCtx.Err(), "caller context must still be live")
			default:
				t.Fatal("closed target did not fail promptly while origin send queue was full")
			}
			require.True(t, q.WouldBlock(), "origin send queue must still be full when closed target fails")
			require.Zero(t, closedWrites.Load())
			closedTarget.mutex.Lock()
			require.Empty(t, closedTarget.handlers)
			closedTarget.mutex.Unlock()
			require.Zero(t, compatWrites.Load(), "compatible candidate must not probe while origin queue is full")
			compatTarget.mutex.Lock()
			require.Empty(t, compatTarget.handlers)
			compatTarget.mutex.Unlock()
			require.NoError(t, tc.conn.Context().Err(), "original connection must remain usable")

			// Release backpressure: compatible target probes and switches cleanly.
			close(releaseQueue)
			released = true
			synctest.Wait()

			var probePkt []byte
			select {
			case probePkt = <-compatPackets:
			default:
				t.Fatal("compatible target did not emit PATH_CHALLENGE after queue drained")
			}
			deliverPathResponse(t, tc, unpacker, probePkt, spareCID, 1)

			require.NoError(t, <-compatErr)
			require.NoError(t, compatPath.Switch())
			tc.conn.scheduleSending()
			synctest.Wait()
			require.Equal(t, compatAddr, tc.conn.LocalAddr())
			_, closedAttached := tc.conn.connIDGenerator.connRunners[(*packetHandlerMap)(closedTarget)]
			require.False(t, closedAttached)
		})
	})

	t.Run("mismatched target while handshake confirmation is pending", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			unpacker := NewMockUnpacker(ctrl)
			cs := mocks.NewMockCryptoSetup(ctrl)
			cs.EXPECT().StartHandshake(gomock.Any()).Return(nil)
			cs.EXPECT().NextEvent().Return(handshake.Event{Kind: handshake.EventNoEvent}).AnyTimes()
			cs.EXPECT().Close().Return(nil)
			cs.EXPECT().DiscardInitialKeys().AnyTimes()
			cs.EXPECT().SetHandshakeConfirmed().Times(1)

			tc := newClientTestConnection(
				t,
				ctrl,
				nil,
				false,
				connectionOptCryptoSetup(cs),
				connectionOptUnpacker(unpacker),
			)
			tc.conn.handshakeComplete = true
			tc.conn.handshakeConfirmed = false
			tc.conn.droppedInitialKeys = true
			tc.conn.connIDManager.SetHandshakeComplete()
			useSchedulingPacketPacker(t, ctrl, tc, nil)
			tc.conn.sentPacketHandler.DropPackets(protocol.EncryptionInitial, monotime.Now())
			require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       tc.destConnID,
				OriginalDestinationConnectionID: tc.destConnID,
				ActiveConnectionIDLimit:         4,
			}))
			tc.conn.applyTransportParameters()
			tc.conn.sentFirstPacket = true
			allowProbeRunnerCalls(tc)
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			spareCID := protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40})
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        protocol.ParseConnectionID([]byte{0x01, 0x02, 0x03, 0x04}),
				StatelessResetToken: protocol.StatelessResetToken{9, 8, 7, 6},
			}))
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      2,
				ConnectionID:        spareCID,
				StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
			}))
			// Rotate active CID from seq 0 to seq 1 so seq 2 remains the sole spare.
			require.Equal(t, protocol.ParseConnectionID([]byte{0x01, 0x02, 0x03, 0x04}), tc.conn.connIDManager.Get())

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			defer func() {
				_ = tc.conn.CloseWithError(0, "done")
				synctest.Wait()
				<-runErr
			}()
			synctest.Wait()
			require.False(t, tc.conn.emission.queue.(*sendQueue).WouldBlock(), "origin send capacity must be available")

			var mismatchedWrites, compatWrites atomic.Int32
			mismatchedTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &mismatchedWrites}, tc.srcConnID.Len()+2)
			incumbentCID := protocol.ParseConnectionID(make([]byte, mismatchedTarget.connIDLen))
			incumbent := &mockPacketHandler{}
			require.True(t, (*packetHandlerMap)(mismatchedTarget).AddPath(incumbentCID, 0, incumbent))

			compatAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54322}
			compatConn, compatPackets := newCapturingProbeRawConn(&compatWrites, compatAddr)
			compatTarget := newProbeTargetTransport(compatConn, tc.srcConnID.Len())

			mismatchedPath, err := tc.conn.AddPath(mismatchedTarget)
			require.NoError(t, err)
			compatPath, err := tc.conn.AddPath(compatTarget)
			require.NoError(t, err)

			liveCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			mismatchedErr := make(chan error, 1)
			compatErr := make(chan error, 1)
			go func() { mismatchedErr <- mismatchedPath.Probe(liveCtx) }()
			go func() { compatErr <- compatPath.Probe(liveCtx) }()
			synctest.Wait()

			select {
			case err := <-mismatchedErr:
				require.Error(t, err)
				require.True(t, isLegacyTargetRejection(err))
				require.NoError(t, liveCtx.Err(), "caller context must still be live")
			default:
				t.Fatal("mismatched target did not fail promptly while handshake confirmation was pending")
			}
			require.Zero(t, mismatchedWrites.Load())
			mismatchedTarget.mutex.Lock()
			require.Len(t, mismatchedTarget.handlers, 1, "mismatched target must acquire zero new routes")
			mismatchedTarget.mutex.Unlock()
			gotIncumbent, ok := (*packetHandlerMap)(mismatchedTarget).Get(incumbentCID)
			require.True(t, ok)
			require.Same(t, incumbent, gotIncumbent)
			require.Zero(t, compatWrites.Load(), "compatible candidate must not probe before handshake confirmation")
			compatTarget.mutex.Lock()
			require.Empty(t, compatTarget.handlers)
			compatTarget.mutex.Unlock()
			require.NoError(t, tc.conn.Context().Err(), "original connection must remain usable")

			// Deliver HANDSHAKE_DONE to confirm handshake: compatible target probes and switches cleanly.
			donePayload, err := (&wire.HandshakeDoneFrame{}).Append(nil, protocol.Version1)
			require.NoError(t, err)
			unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
				protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseZero, donePayload, nil,
			)
			tc.conn.handlePacket(receivedPacket{
				data:       make([]byte, 100),
				buffer:     getPacketBuffer(),
				remoteAddr: tc.remoteAddr,
				rcvTime:    monotime.Now(),
			})
			synctest.Wait()

			var probePkt []byte
			select {
			case probePkt = <-compatPackets:
			default:
				t.Fatal("compatible target did not emit PATH_CHALLENGE after handshake confirmation")
			}
			deliverPathResponse(t, tc, unpacker, probePkt, spareCID, 2)

			require.NoError(t, <-compatErr)
			require.NoError(t, compatPath.Switch())
			tc.conn.scheduleSending()
			synctest.Wait()
			require.Equal(t, compatAddr, tc.conn.LocalAddr())
			_, mismatchedAttached := tc.conn.connIDGenerator.connRunners[(*packetHandlerMap)(mismatchedTarget)]
			require.False(t, mismatchedAttached)
		})
	})

	t.Run("closed target ahead of pending path switch under full origin send queue", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tc, unpacker := newProbeOriginClient(t, ctrl)
			spareCID := protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40})
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        spareCID,
				StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
			}))
			allowProbeRunnerCalls(tc)

			var holdOriginWrite atomic.Bool
			releaseQueue := make(chan struct{})
			released := false
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func([]byte, uint16, protocol.ECN) error {
				if holdOriginWrite.CompareAndSwap(true, false) {
					<-releaseQueue
				}
				return nil
			}).AnyTimes()

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			defer func() {
				if !released {
					close(releaseQueue)
				}
				_ = tc.conn.CloseWithError(0, "done")
				synctest.Wait()
				<-runErr
			}()
			synctest.Wait()

			// Validate a live target first so it is eligible for Switch().
			var validWrites atomic.Int32
			validAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54323}
			validConn, validPackets := newCapturingProbeRawConn(&validWrites, validAddr)
			validTarget := newProbeTargetTransport(validConn, tc.srcConnID.Len())
			validPath, err := tc.conn.AddPath(validTarget)
			require.NoError(t, err)

			liveCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			validErr := make(chan error, 1)
			go func() { validErr <- validPath.Probe(liveCtx) }()
			synctest.Wait()

			var probePkt []byte
			select {
			case probePkt = <-validPackets:
			default:
				t.Fatal("valid target did not emit PATH_CHALLENGE")
			}
			deliverPathResponse(t, tc, unpacker, probePkt, spareCID, 1)
			require.NoError(t, <-validErr)

			// Now hold the origin send queue full with the writer blocked.
			holdOriginWrite.Store(true)
			q := tc.conn.emission.queue.(*sendQueue)
			for range sendQueueCapacity {
				buf := getPacketBuffer()
				buf.Data = append(buf.Data, 0xff)
				q.Send(buf, 0, protocol.ECNUnsupported, sendMetadata{})
			}
			synctest.Wait()
			refill := getPacketBuffer()
			refill.Data = append(refill.Data, 0xff)
			q.Send(refill, 0, protocol.ECNUnsupported, sendMetadata{})
			tc.conn.scheduleSending()
			synctest.Wait()
			require.True(t, q.WouldBlock(), "origin send queue must be held full")

			// Request Switch() (which does not wake run() on its own), then probe an
			// already-closed target so the probe wakeup reaches run() while Switch() is pending.
			var closedWrites atomic.Int32
			closedTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &closedWrites}, tc.srcConnID.Len())
			closedPath, err := tc.conn.AddPath(closedTarget)
			require.NoError(t, err)
			require.NoError(t, closedTarget.Close())

			require.NoError(t, validPath.Switch())
			closedErr := make(chan error, 1)
			go func() { closedErr <- closedPath.Probe(liveCtx) }()
			synctest.Wait()

			select {
			case err := <-closedErr:
				require.ErrorIs(t, err, net.ErrClosed)
				require.NoError(t, liveCtx.Err(), "caller context must still be live")
			default:
				t.Fatal("closed target did not fail promptly ahead of pending path switch")
			}
			require.Zero(t, closedWrites.Load())
			closedTarget.mutex.Lock()
			require.Empty(t, closedTarget.handlers)
			closedTarget.mutex.Unlock()

			// Release the blocked origin write: the pending switch completes and connection stays usable.
			close(releaseQueue)
			released = true
			synctest.Wait()
			require.Equal(t, validAddr, tc.conn.LocalAddr())
			require.NoError(t, tc.conn.Context().Err())
		})
	})

	t.Run("closed target after independent wakeup with pending switch under full origin send queue", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tc, unpacker := newProbeOriginClient(t, ctrl)
			spareCID := protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40})
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        spareCID,
				StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
			}))
			allowProbeRunnerCalls(tc)

			originAddr := tc.conn.LocalAddr()

			var holdOriginWrite atomic.Bool
			var originWrites atomic.Int32
			releaseQueue := make(chan struct{})
			released := false
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func([]byte, uint16, protocol.ECN) error {
				originWrites.Add(1)
				if holdOriginWrite.CompareAndSwap(true, false) {
					<-releaseQueue
				}
				return nil
			}).AnyTimes()

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			defer func() {
				if !released {
					close(releaseQueue)
				}
				_ = tc.conn.CloseWithError(0, "done")
				synctest.Wait()
				<-runErr
			}()
			synctest.Wait()

			// Validate a live target first so it is eligible for Switch().
			var validWrites atomic.Int32
			validAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54324}
			validConn, validPackets := newCapturingProbeRawConn(&validWrites, validAddr)
			validTarget := newProbeTargetTransport(validConn, tc.srcConnID.Len())
			validPath, err := tc.conn.AddPath(validTarget)
			require.NoError(t, err)

			liveCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			validErr := make(chan error, 1)
			go func() { validErr <- validPath.Probe(liveCtx) }()
			synctest.Wait()

			var probePkt []byte
			select {
			case probePkt = <-validPackets:
			default:
				t.Fatal("valid target did not emit PATH_CHALLENGE")
			}
			deliverPathResponse(t, tc, unpacker, probePkt, spareCID, 1)
			require.NoError(t, <-validErr)

			// Hold the origin send queue full with the writer blocked.
			originWritesBefore := originWrites.Load()
			holdOriginWrite.Store(true)
			q := tc.conn.emission.queue.(*sendQueue)
			for range sendQueueCapacity {
				buf := getPacketBuffer()
				buf.Data = append(buf.Data, 0xff)
				q.Send(buf, 0, protocol.ECNUnsupported, sendMetadata{})
			}
			synctest.Wait()
			refill := getPacketBuffer()
			refill.Data = append(refill.Data, 0xff)
			q.Send(refill, 0, protocol.ECNUnsupported, sendMetadata{})
			tc.conn.scheduleSending()
			synctest.Wait()
			require.True(t, q.WouldBlock(), "origin send queue must be held full")
			queuedOriginPackets := int32(sendQueueCapacity + 1)

			var closedWrites atomic.Int32
			closedTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &closedWrites}, tc.srcConnID.Len())
			closedPath, err := tc.conn.AddPath(closedTarget)
			require.NoError(t, err)
			require.NoError(t, closedTarget.Close())

			// Request Switch(), let an independent wakeup reach Conn.run, and queue
			// fresh protocol work before probing the closed target.
			require.NoError(t, validPath.Switch())
			tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
			tc.conn.scheduleSending()
			synctest.Wait()

			closedErr := make(chan error, 1)
			go func() { closedErr <- closedPath.Probe(liveCtx) }()
			synctest.Wait()

			select {
			case err := <-closedErr:
				require.ErrorIs(t, err, net.ErrClosed)
				require.NoError(t, liveCtx.Err(), "caller context must still be live")
			default:
				t.Fatal("closed target did not fail promptly while origin writer was held after independent wakeup")
			}
			require.Zero(t, closedWrites.Load())
			closedTarget.mutex.Lock()
			require.Empty(t, closedTarget.handlers)
			closedTarget.mutex.Unlock()
			require.Equal(t, originAddr, tc.conn.LocalAddr(), "switch must wait for origin worker drain")
			require.NoError(t, tc.conn.Context().Err())

			// Release the blocked origin write: queued origin packets drain on origin,
			// then the pending switch completes before the next send attempt and routes
			// the newly prepared PING over validTarget.
			close(releaseQueue)
			released = true
			synctest.Wait()

			require.Equal(t, originWritesBefore+queuedOriginPackets, originWrites.Load(), "only pre-queued origin packets must write on origin")
			require.Equal(t, validAddr, tc.conn.LocalAddr())
			require.NoError(t, tc.conn.Context().Err())
			select {
			case pkt := <-validPackets:
				require.Contains(t, schedulingFrames(t, tc, pkt), &wire.PingFrame{})
			default:
				t.Fatal("newly prepared PING was not sent over validated switch target")
			}
		})
	})

	t.Run("closed target after independent wakeup with pending switch under in-flight origin write and available queue slot", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tc, unpacker := newProbeOriginClient(t, ctrl)
			spareCID := protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40})
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        spareCID,
				StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
			}))
			allowProbeRunnerCalls(tc)

			originAddr := tc.conn.LocalAddr()
			var holdOriginWrite atomic.Bool
			var originWrites atomic.Int32
			releaseQueue := make(chan struct{})
			released := false
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func([]byte, uint16, protocol.ECN) error {
				originWrites.Add(1)
				if holdOriginWrite.CompareAndSwap(true, false) {
					<-releaseQueue
				}
				return nil
			}).AnyTimes()

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			defer func() {
				if !released {
					close(releaseQueue)
				}
				_ = tc.conn.CloseWithError(0, "done")
				synctest.Wait()
				<-runErr
			}()
			synctest.Wait()

			var validWrites atomic.Int32
			validAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54325}
			validConn, validPackets := newCapturingProbeRawConn(&validWrites, validAddr)
			validTarget := newProbeTargetTransport(validConn, tc.srcConnID.Len())
			validPath, err := tc.conn.AddPath(validTarget)
			require.NoError(t, err)

			liveCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			validErr := make(chan error, 1)
			go func() { validErr <- validPath.Probe(liveCtx) }()
			synctest.Wait()

			probePkt := <-validPackets
			deliverPathResponse(t, tc, unpacker, probePkt, spareCID, 1)
			require.NoError(t, <-validErr)

			// Block a single origin write while leaving the send queue non-full
			// so packetEmission.capacity() returns nil.
			originWritesBefore := originWrites.Load()
			holdOriginWrite.Store(true)
			q := tc.conn.emission.queue.(*sendQueue)
			inFlight := getPacketBuffer()
			inFlight.Data = append(inFlight.Data, 0xff)
			q.Send(inFlight, 0, protocol.ECNUnsupported, sendMetadata{})
			synctest.Wait()
			require.False(t, q.WouldBlock(), "queue slot must remain available while write is in flight")
			require.Nil(t, tc.conn.emission.capacity(), "capacity() must be nil with an available slot")

			var closedWrites atomic.Int32
			closedTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &closedWrites}, tc.srcConnID.Len())
			closedPath, err := tc.conn.AddPath(closedTarget)
			require.NoError(t, err)
			require.NoError(t, closedTarget.Close())

			require.NoError(t, validPath.Switch())
			tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
			tc.conn.scheduleSending()
			synctest.Wait()

			closedErr := make(chan error, 1)
			go func() { closedErr <- closedPath.Probe(liveCtx) }()
			synctest.Wait()

			select {
			case err := <-closedErr:
				require.ErrorIs(t, err, net.ErrClosed)
				require.NoError(t, liveCtx.Err(), "caller context must still be live")
			default:
				t.Fatal("closed target did not fail promptly while single origin write was held in flight")
			}
			require.Zero(t, closedWrites.Load())
			closedTarget.mutex.Lock()
			require.Empty(t, closedTarget.handlers)
			closedTarget.mutex.Unlock()
			require.Equal(t, originAddr, tc.conn.LocalAddr())
			require.Empty(t, q.queue, "no newly prepared packet must enqueue on draining origin queue")

			close(releaseQueue)
			released = true
			synctest.Wait()

			require.Equal(t, originWritesBefore+1, originWrites.Load(), "only the in-flight origin packet must write on origin")
			require.Equal(t, validAddr, tc.conn.LocalAddr())
			require.NoError(t, tc.conn.Context().Err())
			select {
			case pkt := <-validPackets:
				require.Contains(t, schedulingFrames(t, tc, pkt), &wire.PingFrame{})
			default:
				t.Fatal("newly prepared PING was not sent over validated switch target")
			}
		})
	})

	t.Run("close while pending switch is draining origin queue sends CONNECTION_CLOSE on origin", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tc, unpacker := newProbeOriginClient(t, ctrl)
			spareCID := protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40})
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        spareCID,
				StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
			}))
			allowProbeRunnerCalls(tc)

			originAddr := tc.conn.LocalAddr()
			var holdOriginWrite atomic.Bool
			var originPacketsMu sync.Mutex
			var originPackets [][]byte
			releaseQueue := make(chan struct{})
			released := false
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, _ uint16, _ protocol.ECN) error {
				originPacketsMu.Lock()
				originPackets = append(originPackets, append([]byte(nil), b...))
				originPacketsMu.Unlock()
				if holdOriginWrite.CompareAndSwap(true, false) {
					<-releaseQueue
				}
				return nil
			}).AnyTimes()

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			defer func() {
				if !released {
					close(releaseQueue)
				}
				_ = tc.conn.CloseWithError(0, "cleanup")
				synctest.Wait()
				select {
				case <-runErr:
				default:
				}
			}()
			synctest.Wait()

			var validWrites atomic.Int32
			validAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54326}
			validConn, validPackets := newCapturingProbeRawConn(&validWrites, validAddr)
			validTarget := newProbeTargetTransport(validConn, tc.srcConnID.Len())
			validPath, err := tc.conn.AddPath(validTarget)
			require.NoError(t, err)

			liveCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			validErr := make(chan error, 1)
			go func() { validErr <- validPath.Probe(liveCtx) }()
			synctest.Wait()

			probePkt := <-validPackets
			deliverPathResponse(t, tc, unpacker, probePkt, spareCID, 1)
			require.NoError(t, <-validErr)
			require.EqualValues(t, 1, validWrites.Load())

			holdOriginWrite.Store(true)
			q := tc.conn.emission.queue.(*sendQueue)
			inFlight := getPacketBuffer()
			inFlight.Data = append(inFlight.Data, 0xff)
			q.Send(inFlight, 0, protocol.ECNUnsupported, sendMetadata{})
			synctest.Wait()

			// Initiate pending-switch drain, then close the connection before the origin write releases.
			require.NoError(t, validPath.Switch())
			tc.conn.scheduleSending()
			synctest.Wait()

			closeDone := make(chan error, 1)
			go func() { closeDone <- tc.conn.CloseWithError(42, "closing before cutover") }()
			synctest.Wait()

			close(releaseQueue)
			released = true
			synctest.Wait()
			require.NoError(t, <-closeDone)
			<-runErr

			require.Equal(t, originAddr, tc.conn.LocalAddr(), "closing before cutover must keep origin path")
			require.EqualValues(t, 1, validWrites.Load(), "CONNECTION_CLOSE must not go out on unapplied switch target")
			originPacketsMu.Lock()
			lastOrigin := originPackets[len(originPackets)-1]
			originPacketsMu.Unlock()
			frames, err := decodeSchedulingFrames(lastOrigin, tc.destConnID.Len())
			require.NoError(t, err)
			var sawClose bool
			for _, f := range frames {
				if cc, ok := f.(*wire.ConnectionCloseFrame); ok && cc.IsApplicationError && cc.ErrorCode == 42 {
					sawClose = true
				}
			}
			require.True(t, sawClose, "CONNECTION_CLOSE must be sent on the origin path")
		})
	})

	t.Run("close published before origin drain finishes in same iteration sends CONNECTION_CLOSE on origin", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tc, unpacker := newProbeOriginClient(t, ctrl)
			spareCID := protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40})
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        spareCID,
				StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
			}))
			allowProbeRunnerCalls(tc)

			originAddr := tc.conn.LocalAddr()
			var holdOriginWrite atomic.Bool
			var originPacketsMu sync.Mutex
			var originPackets [][]byte
			releaseQueue := make(chan struct{})
			released := false
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, _ uint16, _ protocol.ECN) error {
				originPacketsMu.Lock()
				originPackets = append(originPackets, append([]byte(nil), b...))
				originPacketsMu.Unlock()
				if holdOriginWrite.CompareAndSwap(true, false) {
					<-releaseQueue
				}
				return nil
			}).AnyTimes()

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			defer func() {
				if !released {
					close(releaseQueue)
				}
				_ = tc.conn.CloseWithError(0, "cleanup")
				synctest.Wait()
				select {
				case <-runErr:
				default:
				}
			}()
			synctest.Wait()

			var validWrites atomic.Int32
			validAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54329}
			validConn, validPackets := newCapturingProbeRawConn(&validWrites, validAddr)
			validTarget := newProbeTargetTransport(validConn, tc.srcConnID.Len())
			validPath, err := tc.conn.AddPath(validTarget)
			require.NoError(t, err)

			liveCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			validErr := make(chan error, 1)
			go func() { validErr <- validPath.Probe(liveCtx) }()
			synctest.Wait()

			probePkt := <-validPackets
			deliverPathResponse(t, tc, unpacker, probePkt, spareCID, 1)
			require.NoError(t, <-validErr)
			require.EqualValues(t, 1, validWrites.Load())

			// Hold one origin write in flight and initiate pending-switch drain.
			holdOriginWrite.Store(true)
			q := tc.conn.emission.queue.(*sendQueue)
			inFlight := getPacketBuffer()
			inFlight.Data = append(inFlight.Data, 0xff)
			q.Send(inFlight, 0, protocol.ECNUnsupported, sendMetadata{})
			synctest.Wait()

			require.NoError(t, validPath.Switch())
			tc.conn.scheduleSending()
			synctest.Wait()

			// On the next wakeup, publish CloseWithError AND finish draining the origin
			// worker before beginPathDrain polls runStopped in that same loop iteration.
			var syncWrites atomic.Int32
			syncTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &syncWrites}, tc.srcConnID.Len())
			syncPath, err := tc.conn.AddPath(syncTarget)
			require.NoError(t, err)
			closeDone := make(chan error, 1)
			var once sync.Once
			syncPath.validatePath = func() error {
				once.Do(func() {
					go func() { closeDone <- tc.conn.CloseWithError(42, "close during same-turn drain") }()
					<-tc.conn.closeChan
					close(releaseQueue)
					released = true
					<-q.runStopped
				})
				return net.ErrClosed
			}

			syncErr := make(chan error, 1)
			go func() { syncErr <- syncPath.Probe(liveCtx) }()
			synctest.Wait()

			require.NoError(t, <-closeDone)
			<-runErr
			require.ErrorIs(t, <-syncErr, net.ErrClosed)

			require.Equal(t, originAddr, tc.conn.LocalAddr(), "origin must stay active when close overlaps drain completion")
			require.EqualValues(t, 1, validWrites.Load(), "unapplied switch target must receive zero post-probe writes")
			originPacketsMu.Lock()
			lastOrigin := originPackets[len(originPackets)-1]
			originPacketsMu.Unlock()
			frames, err := decodeSchedulingFrames(lastOrigin, tc.destConnID.Len())
			require.NoError(t, err)
			var sawClose bool
			for _, f := range frames {
				if cc, ok := f.(*wire.ConnectionCloseFrame); ok && cc.IsApplicationError && cc.ErrorCode == 42 {
					sawClose = true
				}
			}
			require.True(t, sawClose, "CONNECTION_CLOSE must be sent on the origin path")
		})
	})

	t.Run("superseded switch during origin queue drain applies latest target", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tc, unpacker := newProbeOriginClient(t, ctrl)
			spareCID1 := protocol.ParseConnectionID([]byte{0x10, 0x20, 0x30, 0x40})
			spareCID2 := protocol.ParseConnectionID([]byte{0x50, 0x60, 0x70, 0x80})
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        spareCID1,
				StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
			}))
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      2,
				ConnectionID:        spareCID2,
				StatelessResetToken: protocol.StatelessResetToken{5, 6, 7, 8},
			}))
			allowProbeRunnerCalls(tc)

			var holdOriginWrite atomic.Bool
			releaseQueue := make(chan struct{})
			released := false
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func([]byte, uint16, protocol.ECN) error {
				if holdOriginWrite.CompareAndSwap(true, false) {
					<-releaseQueue
				}
				return nil
			}).AnyTimes()

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			defer func() {
				if !released {
					close(releaseQueue)
				}
				_ = tc.conn.CloseWithError(0, "done")
				synctest.Wait()
				<-runErr
			}()
			synctest.Wait()

			validateTarget := func(port int, cid protocol.ConnectionID, pn protocol.PacketNumber) (*Path, *net.UDPAddr, *atomic.Int32, <-chan []byte) {
				t.Helper()
				var writes atomic.Int32
				addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
				trConn, packets := newCapturingProbeRawConn(&writes, addr)
				tr := newProbeTargetTransport(trConn, tc.srcConnID.Len())
				p, err := tc.conn.AddPath(tr)
				require.NoError(t, err)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				errCh := make(chan error, 1)
				go func() { errCh <- p.Probe(ctx) }()
				synctest.Wait()

				probePkt := <-packets
				deliverPathResponse(t, tc, unpacker, probePkt, cid, pn)
				require.NoError(t, <-errCh)
				return p, addr, &writes, packets
			}

			path1, _, writes1, _ := validateTarget(54327, spareCID1, 1)
			path2, addr2, _, packets2 := validateTarget(54328, spareCID2, 2)
			require.EqualValues(t, 1, writes1.Load())

			holdOriginWrite.Store(true)
			q := tc.conn.emission.queue.(*sendQueue)
			inFlight := getPacketBuffer()
			inFlight.Data = append(inFlight.Data, 0xff)
			q.Send(inFlight, 0, protocol.ECNUnsupported, sendMetadata{})
			synctest.Wait()

			// Start draining for path1, then supersede with path2 before release.
			require.NoError(t, path1.Switch())
			tc.conn.scheduleSending()
			synctest.Wait()
			require.NoError(t, path2.Switch())
			tc.conn.framer.QueueControlFrame(&wire.PingFrame{})

			close(releaseQueue)
			released = true
			synctest.Wait()

			require.Equal(t, addr2, tc.conn.LocalAddr())
			require.EqualValues(t, 1, writes1.Load(), "superseded path1 must receive zero post-probe writes")
			select {
			case pkt := <-packets2:
				require.Contains(t, schedulingFrames(t, tc, pkt), &wire.PingFrame{})
			default:
				t.Fatal("newly prepared PING was not sent over superseding switch target")
			}
		})
	})
}

func TestAddPathProbeReusesSoleSpareInSameSendAttemptOnLateTargetClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := gomock.NewController(t)
		tc := newClientTestConnection(
			t,
			ctrl,
			nil,
			false,
			connectionOptHandshakeConfirmed(),
		)
		useSchedulingPacketPacker(t, ctrl, tc, nil)
		tc.conn.droppedInitialKeys = true
		tc.conn.peerParams = &wire.TransportParameters{ActiveConnectionIDLimit: 4}
		tc.conn.sentFirstPacket = true
		tc.conn.connIDManager.SetHandshakeComplete()

		var addedTokens, removedTokens []protocol.StatelessResetToken
		tc.conn.connIDManager.addStatelessResetToken = func(tok protocol.StatelessResetToken) {
			addedTokens = append(addedTokens, tok)
		}
		tc.conn.connIDManager.removeStatelessResetToken = func(tok protocol.StatelessResetToken) {
			removedTokens = append(removedTokens, tok)
		}

		// Sequence 0 is active and handshake is complete; supply exactly one spare CID.
		spareCID := protocol.ParseConnectionID([]byte{0xaa, 0xbb, 0xcc, 0xdd})
		spareToken := protocol.StatelessResetToken{0xaa, 0xbb, 0xcc, 0xdd}
		require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        spareCID,
			StatelessResetToken: spareToken,
		}))
		tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

		var closingWrites, compatWrites atomic.Int32
		closingTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &closingWrites}, tc.srcConnID.Len())

		compatConn, compatPackets := newCapturingProbeRawConn(&compatWrites, nil)
		compatTarget := newProbeTargetTransport(compatConn, tc.srcConnID.Len())

		closingPath, err := tc.conn.AddPath(closingTarget)
		require.NoError(t, err)
		origValidate := closingPath.validatePath
		origEnable := closingPath.enablePath
		var validatedClosing bool
		closingPath.validatePath = func() error {
			err := origValidate()
			if err == nil {
				validatedClosing = true
			}
			return err
		}
		closingPath.enablePath = func() error {
			require.True(t, validatedClosing, "closing target must pass prevalidation before enrollment")
			require.NoError(t, closingTarget.Close())
			return origEnable()
		}

		compatPath, err := tc.conn.AddPath(compatTarget)
		require.NoError(t, err)

		liveCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		closingErr := make(chan error, 1)
		compatErr := make(chan error, 1)
		go func() { closingErr <- closingPath.Probe(liveCtx) }()
		synctest.Wait()
		go func() { compatErr <- compatPath.Probe(liveCtx) }()
		synctest.Wait()

		// A single triggerSending attempt through the real packer must reject the
		// late-closing target and immediately hand the sole spare to compatTarget
		// without falling through to ordinary packing and rotating seq 0 -> seq 1.
		result := tc.conn.triggerSending(monotime.Now())
		require.NoError(t, result.err)
		synctest.Wait()

		select {
		case err := <-closingErr:
			require.ErrorIs(t, err, net.ErrClosed)
			require.NoError(t, liveCtx.Err())
		default:
			t.Fatal("late-closing target Probe did not return net.ErrClosed")
		}
		require.Zero(t, closingWrites.Load())
		closingTarget.mutex.Lock()
		require.Empty(t, closingTarget.handlers)
		closingTarget.mutex.Unlock()
		require.False(t, tc.conn.connIDManager.HasRetireConnectionIDFrame(), "sole spare CID must not be retired or rotated onto origin")
		require.Zero(t, tc.conn.connIDManager.activeSequenceNumber, "origin must stay on sequence 0")
		require.Equal(t, []protocol.StatelessResetToken{spareToken}, addedTokens, "reset token must be armed once for the compatible target only")
		require.Empty(t, removedTokens)

		var probePkt []byte
		select {
		case probePkt = <-compatPackets:
		default:
			t.Fatal("compatible target did not emit PATH_CHALLENGE in the same send attempt")
		}
		_, err = decodeSchedulingProbe(probePkt, spareCID)
		require.NoError(t, err)
		require.EqualValues(t, 1, compatWrites.Load())

		// Abandoning compatPath after sending its probe still retires the CID and disarms its token.
		require.NoError(t, compatPath.Close())
		synctest.Wait()
		require.ErrorIs(t, <-compatErr, ErrPathClosed)
		require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 1}}, sendAndAckRetireFrames(tc.conn.connIDManager))
		require.Equal(t, []protocol.StatelessResetToken{spareToken}, removedTokens)
	})
}

func TestAddPathProbePreservesSoleSpareAfterSoloLateTargetClose(t *testing.T) {
	t.Run("solo late close preserves spare for later compatible probe", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tc := newClientTestConnection(
				t,
				ctrl,
				nil,
				false,
				connectionOptHandshakeConfirmed(),
			)
			useSchedulingPacketPacker(t, ctrl, tc, nil)
			tc.conn.droppedInitialKeys = true
			tc.conn.peerParams = &wire.TransportParameters{ActiveConnectionIDLimit: 4}
			tc.conn.sentFirstPacket = true
			tc.conn.connIDManager.SetHandshakeComplete()

			var addedTokens, removedTokens []protocol.StatelessResetToken
			tc.conn.connIDManager.addStatelessResetToken = func(tok protocol.StatelessResetToken) {
				addedTokens = append(addedTokens, tok)
			}
			tc.conn.connIDManager.removeStatelessResetToken = func(tok protocol.StatelessResetToken) {
				removedTokens = append(removedTokens, tok)
			}

			// Sequence 0 is active and handshake is complete; supply exactly one spare CID.
			spareCID := protocol.ParseConnectionID([]byte{0xaa, 0xbb, 0xcc, 0xdd})
			spareToken := protocol.StatelessResetToken{0xaa, 0xbb, 0xcc, 0xdd}
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        spareCID,
				StatelessResetToken: spareToken,
			}))
			tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()

			var closingWrites, compatWrites atomic.Int32
			closingTarget := newProbeTargetTransport(&recordingProbeRawConn{writes: &closingWrites}, tc.srcConnID.Len())

			closingPath, err := tc.conn.AddPath(closingTarget)
			require.NoError(t, err)
			origValidate := closingPath.validatePath
			origEnable := closingPath.enablePath
			var validatedClosing bool
			closingPath.validatePath = func() error {
				err := origValidate()
				if err == nil {
					validatedClosing = true
				}
				return err
			}
			closingPath.enablePath = func() error {
				require.True(t, validatedClosing, "closing target must pass prevalidation before enrollment")
				require.NoError(t, closingTarget.Close())
				return origEnable()
			}

			liveCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			closingErr := make(chan error, 1)
			go func() { closingErr <- closingPath.Probe(liveCtx) }()
			synctest.Wait()

			// Solo candidate closes during locked enrollment, with no other candidate or
			// origin payload queued. The fallthrough ordinary pack must stay empty and
			// leave seq 0 active and the sole spare untouched.
			originQueue := tc.conn.emission.queue.(*sendQueue).queue
			result := tc.conn.triggerSending(monotime.Now())
			require.NoError(t, result.err)
			require.False(t, result.progress, "no origin packet should be emitted")
			synctest.Wait()

			select {
			case err := <-closingErr:
				require.ErrorIs(t, err, net.ErrClosed)
				require.NoError(t, liveCtx.Err())
			default:
				t.Fatal("late-closing target Probe did not return net.ErrClosed")
			}
			require.Zero(t, closingWrites.Load())
			closingTarget.mutex.Lock()
			require.Empty(t, closingTarget.handlers)
			closingTarget.mutex.Unlock()
			require.Empty(t, originQueue, "no origin packet may be queued")
			require.Zero(t, tc.conn.connIDManager.activeSequenceNumber, "origin must stay on sequence 0")
			require.True(t, tc.conn.connIDManager.HasConnIDForPath(2), "sole spare CID must remain available")
			require.False(t, tc.conn.connIDManager.HasRetireConnectionIDFrame(), "sole spare CID must not be retired")
			require.Empty(t, addedTokens, "spare stateless reset token must not be armed")
			require.Empty(t, removedTokens)

			// Queue a compatible candidate afterward without supplying any new NEW_CONNECTION_ID.
			// It must immediately send PATH_CHALLENGE using the preserved sole spare CID.
			compatConn, compatPackets := newCapturingProbeRawConn(&compatWrites, nil)
			compatTarget := newProbeTargetTransport(compatConn, tc.srcConnID.Len())

			compatPath, err := tc.conn.AddPath(compatTarget)
			require.NoError(t, err)
			compatErr := make(chan error, 1)
			go func() { compatErr <- compatPath.Probe(liveCtx) }()
			synctest.Wait()

			result = tc.conn.triggerSending(monotime.Now())
			require.NoError(t, result.err)
			synctest.Wait()

			var probePkt []byte
			select {
			case probePkt = <-compatPackets:
			default:
				t.Fatal("compatible target did not emit PATH_CHALLENGE using preserved spare CID")
			}
			_, err = decodeSchedulingProbe(probePkt, spareCID)
			require.NoError(t, err)
			require.EqualValues(t, 1, compatWrites.Load())
			require.Empty(t, originQueue, "no origin packet should be emitted for the probe turn")
			require.Zero(t, tc.conn.connIDManager.activeSequenceNumber)
			require.Equal(t, []protocol.StatelessResetToken{spareToken}, addedTokens)
			require.False(t, tc.conn.connIDManager.HasRetireConnectionIDFrame())

			// Abandoning compatPath after sending its probe still retires seq 1 and disarms its token.
			require.NoError(t, compatPath.Close())
			synctest.Wait()
			require.ErrorIs(t, <-compatErr, ErrPathClosed)
			require.Equal(t, []wire.Frame{&wire.RetireConnectionIDFrame{SequenceNumber: 1}}, sendAndAckRetireFrames(tc.conn.connIDManager))
			require.Equal(t, []protocol.StatelessResetToken{spareToken}, removedTokens)
		})
	})

	t.Run("independently pending origin traffic still rotates seq 0 after handshake completion", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tc := newClientTestConnection(
				t,
				ctrl,
				nil,
				false,
				connectionOptHandshakeConfirmed(),
			)
			useSchedulingPacketPacker(t, ctrl, tc, nil)
			tc.conn.droppedInitialKeys = true
			tc.conn.peerParams = &wire.TransportParameters{ActiveConnectionIDLimit: 4}
			tc.conn.sentFirstPacket = true
			tc.conn.connIDManager.SetHandshakeComplete()

			var addedTokens []protocol.StatelessResetToken
			tc.conn.connIDManager.addStatelessResetToken = func(tok protocol.StatelessResetToken) {
				addedTokens = append(addedTokens, tok)
			}

			spareCID := protocol.ParseConnectionID([]byte{0xaa, 0xbb, 0xcc, 0xdd})
			spareToken := protocol.StatelessResetToken{0xaa, 0xbb, 0xcc, 0xdd}
			require.NoError(t, tc.conn.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        spareCID,
				StatelessResetToken: spareToken,
			}))

			// Queue independently pending origin traffic.
			tc.conn.framer.QueueControlFrame(&wire.MaxDataFrame{MaximumData: 4096})

			originQueue := tc.conn.emission.queue.(*sendQueue).queue
			result := tc.conn.triggerSending(monotime.Now())
			require.NoError(t, result.err)
			require.True(t, result.progress)

			var packets [][]byte
			for len(originQueue) > 0 {
				entry := <-originQueue
				packets = append(packets, append([]byte(nil), entry.buf.Data...))
				entry.release()
			}
			require.NotEmpty(t, packets)

			// First emitted origin packet must use rotated seq-1 destination CID and carry MAX_DATA.
			firstDCID := protocol.ParseConnectionID(packets[0][1 : 1+spareCID.Len()])
			require.Equal(t, spareCID, firstDCID)
			firstFrames, err := decodeSchedulingFrames(packets[0], spareCID.Len())
			require.NoError(t, err)
			require.Contains(t, firstFrames, &wire.MaxDataFrame{MaximumData: 4096})

			// Rotation state and RETIRE_CONNECTION_ID(0) must be committed and emitted on seq 1.
			require.EqualValues(t, 1, tc.conn.connIDManager.activeSequenceNumber)
			require.Equal(t, []protocol.StatelessResetToken{spareToken}, addedTokens)
			require.False(t, tc.conn.connIDManager.HasRetireConnectionIDFrame(), "RETIRE_CONNECTION_ID(0) should have been drained into emitted packets")

			var retiredSeqs []uint64
			for _, pkt := range packets {
				require.Equal(t, spareCID, protocol.ParseConnectionID(pkt[1:1+spareCID.Len()]))
				frames, err := decodeSchedulingFrames(pkt, spareCID.Len())
				require.NoError(t, err)
				for _, f := range frames {
					if r, ok := f.(*wire.RetireConnectionIDFrame); ok {
						retiredSeqs = append(retiredSeqs, r.SequenceNumber)
					}
				}
			}
			require.Equal(t, []uint64{0}, retiredSeqs, "exactly one RETIRE_CONNECTION_ID(0) must be emitted on the rotated CID")
		})
	})
}

type failingTestRandReader struct{ err error }

func (r failingTestRandReader) Read([]byte) (int, error) { return 0, r.err }

func TestStartHandshakeFailureImmediateTeardown(t *testing.T) {
	t.Run("client dial TLS Rand failure cleans up CID, qlog, and setup without CONNECTION_CLOSE", func(t *testing.T) {
		peerConn := newUDPConnLocalhost(t)
		defer peerConn.Close()

		recorder := newClosingEventRecorder()
		budget := newSetupBudget(1, 0, time.Minute)
		clientTr := &Transport{Conn: newUDPConnLocalhost(t)}
		defer clientTr.Close()
		require.NoError(t, configureDialSetupAdmission(t, clientTr, (&correlatedDials{budget: budget}).acquire))

		randErr := errors.New("rand reader failure")
		ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
		defer cancel()

		_, dialErr := clientTr.Dial(ctx, peerConn.LocalAddr(), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"hq-interop"},
			Rand:               failingTestRandReader{err: randErr},
		}, &Config{
			Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
				return &events.Trace{Recorder: recorder}
			},
		})
		require.NoError(t, ctx.Err())
		var transportErr *qerr.TransportError
		require.ErrorAs(t, dialErr, &transportErr)
		require.False(t, transportErr.Remote)
		require.True(t, transportErr.ErrorCode.IsCryptoError())
		require.ErrorContains(t, transportErr, randErr.Error())

		clientTr.mutex.Lock()
		remainingHandlers := len(clientTr.handlers)
		clientTr.mutex.Unlock()
		require.Zero(t, remainingHandlers, "registered client source CID must be removed on StartHandshake failure")

		select {
		case <-recorder.closed:
		case <-time.After(scaleDuration(5 * time.Second)):
			t.Fatal("timed out waiting for client qlog recorder to close")
		}

		wantCode := transportErr.ErrorCode
		require.Equal(t,
			[]qlogwriter.Event{qlog.ConnectionClosed{
				Initiator:       qlog.InitiatorLocal,
				ConnectionError: &wantCode,
				Reason:          transportErr.ErrorMessage,
			}},
			recorder.Events(qlog.ConnectionClosed{}),
		)
		for _, ev := range recorder.Events(qlog.PacketSent{}) {
			ps := ev.(qlog.PacketSent)
			for _, f := range ps.Frames {
				_, isClose := f.Frame.(*qlog.ConnectionCloseFrame)
				require.False(t, isClose, "StartHandshake failure must not emit CONNECTION_CLOSE")
			}
		}

		budget.requireSettlement(t, false)
		st := budget.state(t)
		require.Zero(t, st.held, "dial setup reservation must be torn down, not leaked or detached")
		require.Equal(t, []bool{false}, st.settlements)
	})

	t.Run("server StartHandshake failure removes both registered CIDs, closes crypto and qlog, stops timer, and emits no CONNECTION_CLOSE", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			cs := mocks.NewMockCryptoSetup(ctrl)
			recorder := newClosingEventRecorder()
			tc := newServerTestConnection(
				t,
				ctrl,
				nil,
				false,
				connectionOptCryptoSetup(cs),
				connectionOptTracer(recorder),
			)

			clientDestCID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
			route := newTestPacketHandlerMap(tc.srcConnID.Len())
			require.True(t, route.AddWithConnID(clientDestCID, tc.srcConnID, tc.conn))
			tc.conn.connIDGenerator = newTestConnIDGenerator(tc, route, &clientDestCID, tc.conn.queueControlFrame, &protocol.DefaultConnectionIDGenerator{})

			wantErr := &qerr.TransportError{
				ErrorCode:    qerr.InternalError,
				ErrorMessage: "server handshake start failed",
			}
			gomock.InOrder(
				cs.EXPECT().StartHandshake(gomock.Any()).Return(wantErr),
				cs.EXPECT().Close(),
			)

			err := tc.conn.run()
			require.ErrorIs(t, err, wantErr)
			require.ErrorIs(t, context.Cause(tc.conn.Context()), wantErr)
			require.False(t, tc.conn.timer.Stop(), "Conn.run must stop handshake idle timer on StartHandshake failure")

			_, ok := route.Get(clientDestCID)
			require.False(t, ok, "initial client destination CID must be removed on server StartHandshake failure")
			_, ok = route.Get(tc.srcConnID)
			require.False(t, ok, "server source CID must be removed on server StartHandshake failure")

			select {
			case <-recorder.closed:
			default:
				t.Fatal("server qlog recorder must be closed on StartHandshake failure")
			}

			wantCode := wantErr.ErrorCode
			require.Equal(t,
				[]qlogwriter.Event{qlog.ConnectionClosed{
					Initiator:       qlog.InitiatorLocal,
					ConnectionError: &wantCode,
					Reason:          wantErr.ErrorMessage,
				}},
				recorder.Events(qlog.ConnectionClosed{}),
			)
			require.Empty(t, recorder.Events(qlog.PacketSent{}), "StartHandshake failure must not emit packets or CONNECTION_CLOSE")
		})
	})

	t.Run("foreign errCloseForRecreating from StartHandshake is wrapped and runs immediate teardown", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			cs := mocks.NewMockCryptoSetup(ctrl)
			recorder := newClosingEventRecorder()
			tc := newClientTestConnection(
				t,
				ctrl,
				nil,
				false,
				connectionOptCryptoSetup(cs),
				connectionOptTracer(recorder),
			)

			foreignRecreate := &errCloseForRecreating{
				nextPacketNumber: 7,
				nextVersion:      protocol.Version2,
			}
			gomock.InOrder(
				cs.EXPECT().StartHandshake(gomock.Any()).Return(foreignRecreate),
				cs.EXPECT().Close(),
			)
			tc.connRunner.EXPECT().Remove(tc.srcConnID)

			err := tc.conn.run()
			require.Error(t, err)
			_, isDirectRecreate := err.(*errCloseForRecreating)
			require.False(t, isDirectRecreate, "StartHandshake failure must not surface a direct foreign *errCloseForRecreating")
			require.ErrorIs(t, err, foreignRecreate)
			require.ErrorIs(t, context.Cause(tc.conn.Context()), err)
			require.False(t, tc.conn.timer.Stop(), "Conn.run must stop handshake idle timer on StartHandshake failure")

			select {
			case <-recorder.closed:
			default:
				t.Fatal("qlog recorder must be closed on StartHandshake failure")
			}
			require.Equal(t,
				[]qlogwriter.Event{qlog.ConnectionClosed{Initiator: qlog.InitiatorLocal}},
				recorder.Events(qlog.ConnectionClosed{}),
			)
			require.Empty(t, recorder.Events(qlog.PacketSent{}))
		})
	})

	t.Run("seals packet admission before closing qlog so late dispatch on saturated queue does not log during Close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			cs := mocks.NewMockCryptoSetup(ctrl)
			var late receivedPacket
			var recorder *admissionOrderRecorder
			var conn *Conn
			recorder = &admissionOrderRecorder{
				onClose: func() {
					// Simulate a transport reader that captured the handler before CID
					// removal and dispatches a packet while qlog.Close is running.
					conn.handlePacket(late)
				},
			}
			tc := newClientTestConnection(
				t,
				ctrl,
				nil,
				false,
				connectionOptCryptoSetup(cs),
				connectionOptTracer(recorder),
			)
			conn = tc.conn

			for range protocol.MaxConnUnprocessedPackets {
				buf := getPacketBuffer()
				buf.Data = append(buf.Data, 0)
				tc.conn.handlePacket(receivedPacket{
					data:       buf.Data,
					buffer:     buf,
					remoteAddr: tc.remoteAddr,
					rcvTime:    monotime.Now(),
				})
			}

			lateBuf := getPacketBuffer()
			lateBuf.Data = append(lateBuf.Data, 0)
			late = receivedPacket{
				data:       lateBuf.Data,
				buffer:     lateBuf,
				remoteAddr: tc.remoteAddr,
				rcvTime:    monotime.Now(),
			}

			wantErr := errors.New("start handshake failed")
			gomock.InOrder(
				cs.EXPECT().StartHandshake(gomock.Any()).Return(wantErr),
				cs.EXPECT().Close(),
			)
			tc.connRunner.EXPECT().Remove(tc.srcConnID)

			err := tc.conn.run()
			require.ErrorIs(t, err, wantErr)
			require.True(t, recorder.closed, "qlog recorder must be closed")
			require.Zero(t, recorder.eventsDuringOrAfterClose, "late dispatch must not record qlog events during or after Close")
			require.Empty(t, recorder.Events(qlog.PacketDropped{}), "late dispatch must not emit PacketDropped after startup teardown")
			require.Equal(t,
				[]qlogwriter.Event{qlog.ConnectionClosed{Initiator: qlog.InitiatorLocal}},
				recorder.Events(qlog.ConnectionClosed{}),
			)
			require.Zero(t, late.buffer.refCount, "late packet must be released when admission is sealed")
		})
	})
}

type admissionOrderRecorder struct {
	events.Recorder
	onClose                  func()
	closed                   bool
	eventsDuringOrAfterClose int
}

func (r *admissionOrderRecorder) RecordEvent(ev qlogwriter.Event) {
	if r.closed {
		r.eventsDuringOrAfterClose++
		return
	}
	r.Recorder.RecordEvent(ev)
}

func (r *admissionOrderRecorder) Close() error {
	r.closed = true
	if r.onClose != nil {
		r.onClose()
	}
	return r.Recorder.Close()
}

func TestPostRunLoopCloseSealsPacketAdmission(t *testing.T) {
	t.Run("seals packet admission before closing qlog so late dispatch on saturated queue does not log during Close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			var late receivedPacket
			var conn *Conn
			recorder := &admissionOrderRecorder{
				onClose: func() {
					// Simulate a transport reader that captured the handler before CID
					// removal and dispatches a packet while qlog.Close is running.
					conn.handlePacket(late)
				},
			}
			tc := newClientTestConnection(t, ctrl, nil, false, connectionOptTracer(recorder))
			conn = tc.conn
			useLifecyclePacketPacker(t, ctrl, tc)
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

			queuedBufs := make([]*packetBuffer, 0, protocol.MaxConnUnprocessedPackets)
			for range protocol.MaxConnUnprocessedPackets {
				buf := getPacketBuffer()
				buf.Data = append(buf.Data, 0)
				queuedBufs = append(queuedBufs, buf)
			}

			lateBuf := getPacketBuffer()
			lateBuf.Data = append(lateBuf.Data, 0)
			late = receivedPacket{
				data:       lateBuf.Data,
				buffer:     lateBuf,
				remoteAddr: tc.remoteAddr,
				rcvTime:    monotime.Now(),
			}

			tc.connRunner.EXPECT().Remove(tc.srcConnID).Do(func(protocol.ConnectionID) {
				// Saturate the unprocessed-packet queue after runLoop exits, before
				// post-runLoop teardown seals admission and closes qlog.
				for _, buf := range queuedBufs {
					conn.handlePacket(receivedPacket{
						data:       buf.Data,
						buffer:     buf,
						remoteAddr: tc.remoteAddr,
						rcvTime:    monotime.Now(),
					})
				}
			})

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			synctest.Wait()

			wantErr := errors.New("post-runLoop close")
			tc.conn.destroyImpl(wantErr)
			synctest.Wait()

			select {
			case err := <-runErr:
				require.ErrorIs(t, err, wantErr)
			default:
				t.Fatal("Conn.run did not exit after destroyImpl")
			}
			require.True(t, recorder.closed, "qlog recorder must be closed")
			require.Zero(t, recorder.eventsDuringOrAfterClose, "late dispatch must not record qlog events during or after Close")
			require.Empty(t, recorder.Events(qlog.PacketDropped{}), "late dispatch must not emit PacketDropped after post-runLoop teardown")
			require.Equal(t,
				[]qlogwriter.Event{qlog.ConnectionClosed{Initiator: qlog.InitiatorLocal}},
				recorder.Events(qlog.ConnectionClosed{}),
			)
			for i, buf := range queuedBufs {
				require.Zero(t, buf.refCount, "queued packet %d must be released when admission is sealed", i)
			}
			require.Zero(t, late.buffer.refCount, "late packet must be released when admission is sealed")
		})
	})

	t.Run("seals packet admission before closing qlog when DATAGRAM receive queue is at capacity", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			var late receivedPacket
			var conn *Conn
			recorder := &admissionOrderRecorder{
				onClose: func() {
					// With receivedPackets empty, the retained DATAGRAM receive queue
					// backlog would still trigger unprocessedPacketDropped unless
					// admission was sealed before qlog.Close.
					conn.handlePacket(late)
				},
			}
			tc := newClientTestConnection(t, ctrl, &Config{EnableDatagrams: true}, false, connectionOptTracer(recorder))
			conn = tc.conn
			useLifecyclePacketPacker(t, ctrl, tc)
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			tc.connRunner.EXPECT().Remove(tc.srcConnID)

			for range maxDatagramRcvQueueLen {
				tc.conn.datagramQueue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{1}})
			}
			require.Equal(t, maxDatagramRcvQueueLen, tc.conn.datagramQueue.receiveQueueLen())

			lateBuf := getPacketBuffer()
			lateBuf.Data = append(lateBuf.Data, 0)
			late = receivedPacket{
				data:       lateBuf.Data,
				buffer:     lateBuf,
				remoteAddr: tc.remoteAddr,
				rcvTime:    monotime.Now(),
			}

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			synctest.Wait()

			wantErr := errors.New("post-runLoop datagram close")
			tc.conn.destroyImpl(wantErr)
			synctest.Wait()

			select {
			case err := <-runErr:
				require.ErrorIs(t, err, wantErr)
			default:
				t.Fatal("Conn.run did not exit after destroyImpl")
			}
			require.True(t, recorder.closed, "qlog recorder must be closed")
			require.Zero(t, recorder.eventsDuringOrAfterClose, "late dispatch must not record qlog events during or after Close")
			require.Empty(t, recorder.Events(qlog.PacketDropped{}), "late dispatch must not emit PacketDropped after post-runLoop teardown")
			require.Equal(t,
				[]qlogwriter.Event{qlog.ConnectionClosed{Initiator: qlog.InitiatorLocal}},
				recorder.Events(qlog.ConnectionClosed{}),
			)
			require.Zero(t, late.buffer.refCount, "late packet must be released when admission is sealed")
		})
	})

	t.Run("genuine Version Negotiation recreation seals admission while keeping qlog open", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			recorder := &admissionOrderRecorder{}
			tc := newClientTestConnection(t, ctrl, nil, false, connectionOptTracer(recorder))
			useLifecyclePacketPacker(t, ctrl, tc)
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

			queuedBufs := make([]*packetBuffer, 0, protocol.MaxConnUnprocessedPackets)
			for range protocol.MaxConnUnprocessedPackets {
				buf := getPacketBuffer()
				buf.Data = append(buf.Data, 0)
				queuedBufs = append(queuedBufs, buf)
			}

			tc.connRunner.EXPECT().Remove(tc.srcConnID).Do(func(protocol.ConnectionID) {
				for _, buf := range queuedBufs {
					tc.conn.handlePacket(receivedPacket{
						data:       buf.Data,
						buffer:     buf,
						remoteAddr: tc.remoteAddr,
						rcvTime:    monotime.Now(),
					})
				}
			})

			runErr := make(chan error, 1)
			go func() { runErr <- tc.conn.run() }()
			synctest.Wait()

			vnp := getVersionNegotiationPacket(
				tc.destConnID,
				tc.srcConnID,
				[]protocol.Version{1234, protocol.Version2},
			)
			tc.conn.handlePacket(vnp)
			synctest.Wait()

			select {
			case err := <-runErr:
				var recreateErr *errCloseForRecreating
				require.ErrorAs(t, err, &recreateErr)
				require.Equal(t, protocol.Version2, recreateErr.nextVersion)
				require.True(t, tc.conn.isRecreateError(err))
			default:
				t.Fatal("Conn.run did not exit for Version Negotiation recreation")
			}

			require.False(t, recorder.closed, "genuine Version Negotiation recreation must keep qlog recorder open")
			require.Empty(t, recorder.Events(qlog.ConnectionClosed{}), "genuine Version Negotiation recreation must not record ConnectionClosed")
			for i, buf := range queuedBufs {
				require.Zero(t, buf.refCount, "queued packet %d must be released when admission is sealed", i)
			}

			lateBuf := getPacketBuffer()
			lateBuf.Data = append(lateBuf.Data, 0)
			tc.conn.handlePacket(receivedPacket{
				data:       lateBuf.Data,
				buffer:     lateBuf,
				remoteAddr: tc.remoteAddr,
				rcvTime:    monotime.Now(),
			})
			require.Empty(t, recorder.Events(qlog.PacketDropped{}), "late dispatch to retiring pre-VN connection must not emit PacketDropped")
			require.Zero(t, lateBuf.refCount, "late packet must be released when admission is sealed")
		})
	})
}
