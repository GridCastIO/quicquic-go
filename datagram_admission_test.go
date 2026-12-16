package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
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
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func newAEAD16ShortSealer(ctrl *gomock.Controller) *mocks.MockShortHeaderSealer {
	s := mocks.NewMockShortHeaderSealer(ctrl)
	s.EXPECT().KeyPhase().Return(protocol.KeyPhaseOne).AnyTimes()
	s.EXPECT().Overhead().Return(16).AnyTimes()
	s.EXPECT().EncryptHeader(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	s.EXPECT().Seal(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_, src []byte, _ protocol.PacketNumber, _ []byte) ([]byte, error) {
			return append(src, bytes.Repeat([]byte{'t'}, 16)...), nil
		},
	).AnyTimes()
	return s
}

func newSinglePathDatagramConn(t *testing.T, ctrl *gomock.Controller, dcidLen int, initialMTU uint16, ceiling protocol.ByteCount) (*Conn, *testPacketPacker, *mocks.MockShortHeaderSealer) {
	t.Helper()
	conf := populateConfig(&Config{
		EnableDatagrams:   true,
		InitialPacketSize: initialMTU,
	})
	dcid := protocol.ParseConnectionID(bytes.Repeat([]byte{0xaa}, dcidLen))
	scid := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6})
	mockSender := NewMockSender(ctrl)
	mockSender.EXPECT().WouldBlock().Return(false).AnyTimes()
	mockSender.EXPECT().Close().AnyTimes()
	mockConn := NewMockSendConn(ctrl)
	mockConn.EXPECT().capabilities().Return(connCapabilities{}).AnyTimes()
	mockConn.EXPECT().LocalAddr().Return(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}).AnyTimes()
	mockConn.EXPECT().RemoteAddr().Return(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4321}).AnyTimes()
	mockRunner := NewMockConnRunner(ctrl)
	mockRunner.EXPECT().Add(gomock.Any(), gomock.Any()).Return(true).AnyTimes()
	mockRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
	mockRunner.EXPECT().RemoveResetToken(gomock.Any()).AnyTimes()

	pktCeiling := packetCeiling(max(ceiling, protocol.MaxPacketBufferSize))
	c := newClientConnection(
		context.Background(),
		mockConn,
		mockRunner,
		dcid,
		scid,
		&protocol.DefaultConnectionIDGenerator{ConnLen: scid.Len()},
		newStatelessResetter(nil),
		conf,
		&tls.Config{},
		0,
		false,
		false,
		false,
		nil,
		utils.DefaultLogger,
		protocol.Version1,
		pktCeiling,
	).Conn
	c.emission.queue = mockSender

	tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveClient)
	tp.packer.destConnID = c.connIDManager
	tp.packer.datagramQueue = c.datagramQueue
	c.emission.packer = tp.packer

	params := &wire.TransportParameters{
		InitialSourceConnectionID:       dcid,
		OriginalDestinationConnectionID: dcid,
		MaxUDPPayloadSize:               pktCeiling.size(),
		MaxDatagramFrameSize:            wire.MaxDatagramSize,
		ActiveConnectionIDLimit:         protocol.MaxActiveConnectionIDs,
	}
	require.NoError(t, c.handleTransportParameters(params))
	c.applyTransportParameters()

	sealer := newAEAD16ShortSealer(ctrl)
	return c, tp, sealer
}

func TestDatagramAdmissionSinglePathLongDCID(t *testing.T) {
	cases := []struct {
		name       string
		mtu        protocol.ByteCount
		dcidLen    int
		pnLen      protocol.PacketNumberLen
		wantLimit  int64
		wantPacked protocol.ByteCount
	}{
		{"short_4B_pn2_preserved", 1200, 4, protocol.PacketNumberLen2, 1163, 1189},
		{"dcid14_pn4", 1200, 14, protocol.PacketNumberLen4, 1162, 1200},
		{"dcid15_pn3", 1200, 15, protocol.PacketNumberLen3, 1161, 1199},
		{"dcid16_pn2", 1200, 16, protocol.PacketNumberLen2, 1160, 1198},
		{"dcid17_pn2", 1200, 17, protocol.PacketNumberLen2, 1159, 1198},
		{"dcid18_pn2", 1200, 18, protocol.PacketNumberLen2, 1158, 1198},
		{"dcid19_pn2", 1200, 19, protocol.PacketNumberLen2, 1157, 1198},
		{"dcid20_pn2", 1200, 20, protocol.PacketNumberLen2, 1156, 1198},
		{"dcid20_pn3", 1200, 20, protocol.PacketNumberLen3, 1156, 1199},
		{"dcid20_pn4", 1200, 20, protocol.PacketNumberLen4, 1156, 1200},
		{"jumbo8972_dcid20_pn4", 8972, 20, protocol.PacketNumberLen4, 8928, 8972},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			c, tp, sealer := newSinglePathDatagramConn(t, ctrl, tc.dcidLen, uint16(tc.mtu), tc.mtu)

			var tooLarge *DatagramTooLargeError
			require.ErrorAs(t, c.SendDatagram(make([]byte, tc.wantLimit+1)), &tooLarge)
			require.Equal(t, tc.wantLimit, tooLarge.MaxDatagramPayloadSize)
			require.Nil(t, c.datagramQueue.Peek())

			require.NoError(t, c.SendDatagram(make([]byte, tc.wantLimit)))
			require.NotNil(t, c.datagramQueue.Peek())

			buf := getPacketBufferForCeiling(packetCeiling(tc.mtu))
			defer buf.Release()
			tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
			tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(10), tc.pnLen)
			tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(10))
			tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil)
			tp.framer.EXPECT().HasData().Return(false)

			pkt, err := tp.packer.AppendPacket(buf, tc.mtu, monotime.Now(), protocol.Version1)
			require.NoError(t, err)
			require.Len(t, pkt.Frames, 1)
			require.Equal(t, tc.wantPacked, buf.Len())
			require.Nil(t, c.datagramQueue.Peek())
			require.Zero(t, c.datagramQueue.sendDrops.Load())
		})
	}
}

func TestDatagramAdmissionJumboFallbackLongDCID(t *testing.T) {
	t.Run("dcid20_prunes_and_rejects_post_fallback_without_rotating_cid", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, tp, sealer := newSinglePathDatagramConn(t, ctrl, 20, 4000, 8972)
		const fallbackMTU protocol.ByteCount = 1438

		// Arm a queued CID and complete the handshake so a speculative Get() would rotate.
		require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
			StatelessResetToken: protocol.StatelessResetToken{1},
		}))
		c.connIDManager.SetHandshakeComplete()

		require.NoError(t, c.SendDatagram(make([]byte, 1401)))
		require.NotNil(t, c.datagramQueue.Peek())

		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(5), protocol.PacketNumberLen2)
		c.reducePacketSizeForRecovery(monotime.Now(), fallbackMTU)

		// Queued 1401B frame pruned (room=1399 < 1404), and CID did NOT speculatively rotate.
		require.Nil(t, c.datagramQueue.Peek())
		require.EqualValues(t, 1, c.datagramQueue.sendDrops.Load())
		require.Zero(t, c.connIDManager.activeSequenceNumber, "fallback shrink must not speculatively rotate CID via Get()")
		require.False(t, c.connIDManager.HasRetireConnectionIDFrame(), "fallback shrink must not queue RETIRE_CONNECTION_ID")

		// Post-fallback admission rejects 1401B and 1395B with limit 1394.
		var tooLarge *DatagramTooLargeError
		require.ErrorAs(t, c.SendDatagram(make([]byte, 1401)), &tooLarge)
		require.EqualValues(t, 1394, tooLarge.MaxDatagramPayloadSize)
		require.ErrorAs(t, c.SendDatagram(make([]byte, 1395)), &tooLarge)
		require.EqualValues(t, 1394, tooLarge.MaxDatagramPayloadSize)

		// 1394B is admitted and fits even at pnLen=4.
		require.NoError(t, c.SendDatagram(make([]byte, 1394)))
		buf := getPacketBuffer()
		defer buf.Release()
		// Keep CID pinned to 20B for the packing check.
		tp.packer.destConnID = staticDestConnID(protocol.ParseConnectionID(bytes.Repeat([]byte{0xaa}, 20)))
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(6), protocol.PacketNumberLen4)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(6))
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(nil)
		tp.framer.EXPECT().HasData().Return(false)

		pkt, err := tp.packer.AppendPacket(buf, fallbackMTU, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.Len(t, pkt.Frames, 1)
		require.Equal(t, fallbackMTU, buf.Len())
		require.Nil(t, c.datagramQueue.Peek())
	})

	t.Run("dcid4_preserves_1405B_survivor_ordering", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, tp, sealer := newSinglePathDatagramConn(t, ctrl, 4, 4000, 8972)
		const fallbackMTU protocol.ByteCount = 1438

		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'a'}, 2000)))
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'b'}, 1405)))
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'c'}, 1401)))

		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(5), protocol.PacketNumberLen2)
		c.reducePacketSizeForRecovery(monotime.Now(), fallbackMTU)

		require.EqualValues(t, 1, c.datagramQueue.sendDrops.Load())
		require.Equal(t, 1405, len(c.datagramQueue.Peek().Data))
		c.datagramQueue.Pop()
		require.Equal(t, 1401, len(c.datagramQueue.Peek().Data))
		c.datagramQueue.Pop()
		require.Nil(t, c.datagramQueue.Peek())

		var tooLarge *DatagramTooLargeError
		require.ErrorAs(t, c.SendDatagram(make([]byte, 1405)), &tooLarge)
		require.EqualValues(t, 1401, tooLarge.MaxDatagramPayloadSize)
	})
}

func TestDatagramAdmissionCIDTransitions(t *testing.T) {
	shortCID := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	longCID := protocol.ParseConnectionID(bytes.Repeat([]byte{0xbb}, 20))
	shortCID2 := protocol.ParseConnectionID([]byte{5, 6, 7, 8})

	t.Run("ChangeInitialConnID_growth_and_shrink", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)

		require.NoError(t, c.SendDatagram(make([]byte, 1163)))
		c.datagramQueue.Pop()

		c.connIDManager.ChangeInitialConnID(longCID)
		var tooLarge *DatagramTooLargeError
		require.ErrorAs(t, c.SendDatagram(make([]byte, 1163)), &tooLarge)
		require.EqualValues(t, 1156, tooLarge.MaxDatagramPayloadSize)
		require.NoError(t, c.SendDatagram(make([]byte, 1156)))
		c.datagramQueue.Pop()

		c.connIDManager.ChangeInitialConnID(shortCID)
		require.NoError(t, c.SendDatagram(make([]byte, 1163)))
		c.datagramQueue.Pop()
	})

	t.Run("RetirePriorTo_growth_and_shrink", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)

		require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			RetirePriorTo:       1,
			ConnectionID:        longCID,
			StatelessResetToken: protocol.StatelessResetToken{1},
		}))
		var tooLarge *DatagramTooLargeError
		require.ErrorAs(t, c.SendDatagram(make([]byte, 1163)), &tooLarge)
		require.EqualValues(t, 1156, tooLarge.MaxDatagramPayloadSize)

		require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      2,
			RetirePriorTo:       2,
			ConnectionID:        shortCID2,
			StatelessResetToken: protocol.StatelessResetToken{2},
		}))
		require.NoError(t, c.SendDatagram(make([]byte, 1163)))
	})

	t.Run("Get_rotation_growth_and_shrink", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)

		require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        longCID,
			StatelessResetToken: protocol.StatelessResetToken{1},
		}))
		c.connIDManager.SetHandshakeComplete()
		// Before Get(), limit is still 1163 (no speculative rotation).
		require.NoError(t, c.SendDatagram(make([]byte, 1163)))
		c.datagramQueue.Pop()

		// Get() rotates seq 0 -> seq 1 (20B).
		require.Equal(t, longCID, c.connIDManager.Get())
		var tooLarge *DatagramTooLargeError
		require.ErrorAs(t, c.SendDatagram(make([]byte, 1163)), &tooLarge)
		require.EqualValues(t, 1156, tooLarge.MaxDatagramPayloadSize)

		// Queue enough CIDs and packets so Get() rotates back to a 4B CID.
		require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      2,
			ConnectionID:        shortCID2,
			StatelessResetToken: protocol.StatelessResetToken{2},
		}))
		require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      3,
			ConnectionID:        protocol.ParseConnectionID([]byte{9, 10, 11, 12}),
			StatelessResetToken: protocol.StatelessResetToken{3},
		}))
		c.connIDManager.packetsSinceLastChange = c.connIDManager.packetsPerConnectionID
		require.Equal(t, shortCID2, c.connIDManager.Get())
		require.NoError(t, c.SendDatagram(make([]byte, 1163)))
	})

	t.Run("closed_or_missing_path0_cid_skips_publication", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, _, _ := newSinglePathDatagramConn(t, ctrl, 20, 1200, 1452)
		require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())

		c.connIDManager.Close()
		c.applyTransportParameters()
		require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load(), "closed connIDManager must not publish 0-length CID estimate")
	})
}

func TestDatagramAdmissionServerPreFinderAndApplyParams(t *testing.T) {
	ctrl := gomock.NewController(t)
	dcid := protocol.ParseConnectionID(bytes.Repeat([]byte{0xcc}, 20))
	scid := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	mockConn := NewMockSendConn(ctrl)
	mockConn.EXPECT().capabilities().Return(connCapabilities{}).AnyTimes()
	mockConn.EXPECT().LocalAddr().Return(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}).AnyTimes()
	mockConn.EXPECT().RemoteAddr().Return(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4321}).AnyTimes()
	mockRunner := NewMockConnRunner(ctrl)
	mockRunner.EXPECT().Add(gomock.Any(), gomock.Any()).Return(true).AnyTimes()
	mockRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
	mockRunner.EXPECT().RemoveResetToken(gomock.Any()).AnyTimes()

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	c := newConnection(
		ctx,
		cancel,
		mockConn,
		mockRunner,
		dcid,
		nil,
		dcid,
		dcid,
		scid,
		&protocol.DefaultConnectionIDGenerator{ConnLen: scid.Len()},
		newStatelessResetter(nil),
		populateConfig(&Config{EnableDatagrams: true, InitialPacketSize: 1452}),
		&tls.Config{},
		handshake.NewTokenGenerator(handshake.TokenProtectorKey{}),
		true,
		10*time.Millisecond,
		nil,
		utils.DefaultLogger,
		protocol.Version1,
		packetCeiling(protocol.MaxPacketBufferSize),
	).Conn

	// Before applyTransportParameters installs mtuDiscoverer, server maxPacketSize() is 1200.
	require.EqualValues(t, 1200, c.maxPacketSize())
	require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())

	// Once client transport parameters arrive, server installs finder at 1452 and republishes.
	require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID: dcid,
		MaxUDPPayloadSize:         1452,
		MaxDatagramFrameSize:      wire.MaxDatagramSize,
		ActiveConnectionIDLimit:   2,
	}))
	require.EqualValues(t, 1452, c.maxPacketSize())
	require.EqualValues(t, 1408, c.maxPayloadSizeEstimate.Load())
}

func TestDatagramAdmissionAckPathPreservesTightenedLimit(t *testing.T) {
	t.Run("single_path_long_dcid_not_overwritten_by_ack", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		cs := mocks.NewMockCryptoSetup(ctrl)
		c, _, _ := newSinglePathDatagramConn(t, ctrl, 20, 1200, 1452)
		c.cryptoStreamHandler = cs
		c.handshakeConfirmed = true
		c.mtuDiscoverer = c.newPathMTUFinder(1200, 1452)
		sph := mockackhandler.NewMockSentPacketHandler(ctrl)
		c.sentPacketHandler = sph

		// ACK without MTU growth must NOT overwrite 1156 with estimateMaxPayloadSize(1200)=1163.
		sph.EXPECT().ReceivedAck(gomock.Any(), protocol.Encryption1RTT, gomock.Any()).Return(protocol.ApplicationKeyReceipt{Valid: true}, nil)
		cs.EXPECT().Set1RTTAcked(gomock.Any(), gomock.Any())
		require.NoError(t, c.handleAckFrame(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}}, protocol.Encryption1RTT, monotime.Now()))
		require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())

		// ACK with MTU growth 1200 -> 1400 raises limit to 1356 (not 1363) and keeps accounting independent.
		sph.EXPECT().ReceivedAck(gomock.Any(), protocol.Encryption1RTT, gomock.Any()).DoAndReturn(func(*wire.AckFrame, protocol.EncryptionLevel, monotime.Time) (protocol.ApplicationKeyReceipt, error) {
			c.mtuDiscoverer.init(1400, 1400)
			return protocol.ApplicationKeyReceipt{Valid: true}, nil
		})
		sph.EXPECT().SetMaxDatagramSize(protocol.ByteCount(1400))
		cs.EXPECT().Set1RTTAcked(gomock.Any(), gomock.Any())
		require.NoError(t, c.handleAckFrame(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 2, Largest: 2}}}, protocol.Encryption1RTT, monotime.Now()))
		require.EqualValues(t, 1356, c.maxPayloadSizeEstimate.Load())
		select {
		case <-c.PathMTUSettledV1():
		default:
			t.Fatal("expected PathMTUSettledV1 to close on concluding ACK")
		}
	})
}

func TestDatagramAdmissionPeerMaxDatagramFrameSizeBoundary(t *testing.T) {
	type sendOp struct {
		name string
		call func(c *Conn, ctx context.Context, p []byte) error
	}
	ops := []sendOp{
		{"SendDatagram", func(c *Conn, _ context.Context, p []byte) error { return c.SendDatagram(p) }},
		{"SendDatagramContext", func(c *Conn, ctx context.Context, p []byte) error { return c.SendDatagramContext(ctx, p) }},
		{"SendDatagramOwnedContextV1", func(c *Conn, ctx context.Context, p []byte) error { return c.SendDatagramOwnedContextV1(ctx, p) }},
	}

	for _, op := range ops {
		t.Run(op.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)

			setLimit := func(limit protocol.ByteCount) {
				require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
					InitialSourceConnectionID:       c.handshakeDestConnID,
					OriginalDestinationConnectionID: c.origDestConnID,
					MaxUDPPayloadSize:               1452,
					MaxDatagramFrameSize:            limit,
					ActiveConnectionIDLimit:         2,
				}))
			}

			// Limit 0: disabled.
			setLimit(0)
			require.False(t, c.ConnectionState().SupportsDatagrams.Remote)
			require.EqualError(t, op.call(c, context.Background(), []byte{}), "datagram support disabled")
			require.EqualError(t, op.call(c, context.Background(), []byte{1}), "datagram support disabled")

			// Limit 1: Remote supported per RFC 9221 §3, but both empty and nonempty rejected with one plain error.
			setLimit(1)
			require.True(t, c.ConnectionState().SupportsDatagrams.Remote)
			emptyErr := op.call(c, context.Background(), []byte{})
			require.Error(t, emptyErr)
			var tooLarge *DatagramTooLargeError
			require.False(t, errors.As(emptyErr, &tooLarge), "limit=1 must not return DatagramTooLargeError")
			require.NotEqual(t, "datagram support disabled", emptyErr.Error())

			owned := []byte{0x42}
			nonEmptyErr := op.call(c, context.Background(), owned)
			require.EqualError(t, nonEmptyErr, emptyErr.Error())
			require.False(t, errors.As(nonEmptyErr, &tooLarge))
			require.Equal(t, []byte{0x42}, owned, "rejected payload remains caller-owned and unmodified")
			require.Nil(t, c.datagramQueue.Peek())

			// Cancellation precedence preserved at limit 1 for context variants.
			if op.name != "SendDatagram" {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				require.ErrorIs(t, op.call(c, ctx, []byte{0x42}), context.Canceled)
			}

			// Limit 2: empty succeeds and serializes 0x31 0x00; nonempty returns DatagramTooLargeError{0}.
			setLimit(2)
			require.True(t, c.ConnectionState().SupportsDatagrams.Remote)
			require.NoError(t, op.call(c, context.Background(), []byte{}))
			f := c.datagramQueue.Peek()
			require.NotNil(t, f)
			raw, err := f.Append(nil, protocol.Version1)
			require.NoError(t, err)
			require.Equal(t, []byte{0x31, 0x00}, raw)
			c.datagramQueue.Pop()

			require.ErrorAs(t, op.call(c, context.Background(), []byte{1}), &tooLarge)
			require.Zero(t, tooLarge.MaxDatagramPayloadSize)
			require.Nil(t, c.datagramQueue.Peek())
		})
	}
}

func TestDatagramAdmissionPeerLimitDowngradeAndConcurrency(t *testing.T) {
	t.Run("0rtt_rejection_downgrade_prunes_queued_frames", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			newLimit      protocol.ByteCount
			wantSurviving int
			wantDrops     uint64
		}{
			{"disabled_zero", 0, 0, 3},
			{"omitted_invalid", protocol.InvalidByteCount, 0, 3},
			{"framing_limit_one", 1, 0, 3},
			{"lowered_200", 200, 2, 1}, // 0B (len 2) and 100B (len 103) survive; 500B (len 503) dropped
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)
				// Simulate restored 0-RTT transport parameters.
				c.restoreTransportParameters(&wire.TransportParameters{
					InitialSourceConnectionID:       c.handshakeDestConnID,
					OriginalDestinationConnectionID: c.origDestConnID,
					MaxUDPPayloadSize:               1452,
					MaxDatagramFrameSize:            wire.MaxDatagramSize,
					ActiveConnectionIDLimit:         2,
				})
				require.NoError(t, c.SendDatagram(make([]byte, 500)))
				require.NoError(t, c.SendDatagram(make([]byte, 100)))
				require.NoError(t, c.SendDatagram([]byte{}))

				// 0-RTT rejected -> newly negotiated transport parameters arrive.
				require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
					InitialSourceConnectionID:       c.handshakeDestConnID,
					OriginalDestinationConnectionID: c.origDestConnID,
					MaxUDPPayloadSize:               1452,
					MaxDatagramFrameSize:            tc.newLimit,
					ActiveConnectionIDLimit:         2,
				}))

				require.Equal(t, tc.wantSurviving, c.datagramQueue.sendQueue.Len())
				require.Equal(t, tc.wantDrops, c.datagramQueue.sendDrops.Load())
				for {
					f := c.datagramQueue.Peek()
					if f == nil {
						break
					}
					require.LessOrEqual(t, f.Length(protocol.Version1), tc.newLimit)
					c.datagramQueue.Pop()
				}
			})
		}
	})

	t.Run("0rtt_downgrade_from_limit_one_disables_immediately", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			newLimit protocol.ByteCount
		}{
			{"to_zero", 0},
			{"to_omitted_invalid", protocol.InvalidByteCount},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)
				c.restoreTransportParameters(&wire.TransportParameters{
					InitialSourceConnectionID:       c.handshakeDestConnID,
					OriginalDestinationConnectionID: c.origDestConnID,
					MaxUDPPayloadSize:               1452,
					MaxDatagramFrameSize:            1,
					ActiveConnectionIDLimit:         2,
				})
				require.True(t, c.ConnectionState().SupportsDatagrams.Remote)
				require.EqualError(t, c.SendDatagram([]byte{}), errDatagramPeerFrameLimitSmall.Error())

				require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
					InitialSourceConnectionID:       c.handshakeDestConnID,
					OriginalDestinationConnectionID: c.origDestConnID,
					MaxUDPPayloadSize:               1452,
					MaxDatagramFrameSize:            tc.newLimit,
					ActiveConnectionIDLimit:         2,
				}))
				require.Zero(t, c.peerDatagramLimit())
				require.False(t, c.ConnectionState().SupportsDatagrams.Remote)
				require.EqualError(t, c.SendDatagram([]byte{}), errDatagramSupportDisabled.Error())
				require.EqualError(t, c.SendDatagramContext(context.Background(), []byte{1}), errDatagramSupportDisabled.Error())
				require.EqualError(t, c.SendDatagramOwnedContextV1(context.Background(), []byte{1}), errDatagramSupportDisabled.Error())
			})
		}
	})

	t.Run("concurrent_early_send_race_across_param_replacement", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)
		c.restoreTransportParameters(&wire.TransportParameters{
			InitialSourceConnectionID:       c.handshakeDestConnID,
			OriginalDestinationConnectionID: c.origDestConnID,
			MaxUDPPayloadSize:               1452,
			MaxDatagramFrameSize:            wire.MaxDatagramSize,
			ActiveConnectionIDLimit:         2,
		})

		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 200 {
					_ = c.SendDatagram(make([]byte, 500))
					_ = c.SendDatagramContext(ctx, make([]byte, 100))
					_ = c.SendDatagramOwnedContextV1(ctx, make([]byte, 50))
				}
			})
		}

		// Drain and replace transport parameters on the single consumer/run-loop goroutine,
		// matching production ownership where Peek/Pop and handleTransportParameters share Conn.run.
		drainSome := func() {
			for range 16 {
				if c.datagramQueue.Peek() == nil {
					return
				}
				c.datagramQueue.Pop()
			}
		}
		for _, limit := range []protocol.ByteCount{200, 1, 0} {
			drainSome()
			require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            limit,
				ActiveConnectionIDLimit:         2,
			}))
		}
		// Keep draining on the consumer goroutine until producers finish so blocked SendDatagram calls cannot stall.
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		for {
			drainSome()
			select {
			case <-done:
				goto finished
			default:
			}
		}
	finished:
		cancel()

		// After final downgrade to 0, no frame can be admitted or left queued.
		require.Nil(t, c.datagramQueue.Peek())
		require.EqualError(t, c.SendDatagram([]byte{}), "datagram support disabled")
	})

	t.Run("blocked_sender_downgrade_owned_rejected_and_fitting_waiter_proceeds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)
			c.restoreTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            wire.MaxDatagramSize,
				ActiveConnectionIDLimit:         2,
			})

			// Fill the queue with fitting 50B frames so both waiters block in addContext.
			defer c.datagramQueue.CloseWithError(errors.New("test cleanup"))
			for range maxDatagramSendQueueLen {
				require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'q'}, 50)))
			}

			ownedPayload := bytes.Repeat([]byte{'o'}, 500)
			ownedErrCh := make(chan error, 1)
			go func() {
				ownedErrCh <- c.SendDatagramOwnedContextV1(context.Background(), ownedPayload)
			}()
			synctest.Wait()

			fittingPayload := bytes.Repeat([]byte{'f'}, 100)
			fittingErrCh := make(chan error, 1)
			go func() {
				fittingErrCh <- c.SendDatagramContext(context.Background(), fittingPayload)
			}()
			synctest.Wait()

			// Downgrade peer MaxDatagramFrameSize to 200 (the 128 queued 50B frames all survive).
			require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            200,
				ActiveConnectionIDLimit:         2,
			}))
			require.Equal(t, maxDatagramSendQueueLen, c.datagramQueue.sendQueue.Len())

			// Even though zero queued frames were dropped, the 500B owned waiter must wake and
			// reject immediately at the downgrade without taking ownership, while the 100B fitting
			// waiter stays parked without spinning until a slot is freed.
			synctest.Wait()

			var tooLarge *DatagramTooLargeError
			select {
			case err := <-ownedErrCh:
				require.ErrorAs(t, err, &tooLarge)
				require.EqualValues(t, 197, tooLarge.MaxDatagramPayloadSize)
			default:
				t.Fatal("oversized owned waiter remained parked after peer-limit downgrade with zero dropped frames")
			}
			require.Equal(t, bytes.Repeat([]byte{'o'}, 500), ownedPayload, "rejected owned payload remains caller-owned")

			select {
			case err := <-fittingErrCh:
				t.Fatalf("fitting waiter unexpectedly unblocked before Pop with %v", err)
			default:
			}

			// Pop ONE slot: the parked 100B fitting waiter proceeds.
			c.datagramQueue.Pop()
			synctest.Wait()

			select {
			case err := <-fittingErrCh:
				require.NoError(t, err)
			default:
				t.Fatal("fitting waiter did not unblock after Pop freed a slot")
			}

			// Drain queue and verify no 500B frame ever entered while the 100B fitting frame did.
			foundFitting := false
			for {
				f := c.datagramQueue.Peek()
				if f == nil {
					break
				}
				require.LessOrEqual(t, f.Length(protocol.Version1), protocol.ByteCount(200))
				if len(f.Data) == 100 {
					foundFitting = true
				}
				c.datagramQueue.Pop()
			}
			require.True(t, foundFitting, "fitting waiter's frame must be queued after owned waiter rejection")
		})
	})

	t.Run("bulk_prune_downgrade_rejects_owned_and_wakes_multiple_fitting_waiters", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)
			c.restoreTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            wire.MaxDatagramSize,
				ActiveConnectionIDLimit:         2,
			})
			defer c.datagramQueue.CloseWithError(errors.New("test cleanup"))

			// Queue 124 fitting 50B frames and 4 oversized 500B frames (total 128).
			// Freeing strictly more slots than fitting waiters (freedSlots > fittingWaiterCount)
			// guarantees the oversized owned waiter also wakes and rejects regardless of
			// channel wakeup order.
			const freedSlots = 4
			const fittingWaiterCount = 3
			for range maxDatagramSendQueueLen - freedSlots {
				require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'q'}, 50)))
			}
			for range freedSlots {
				require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'b'}, 500)))
			}

			// Park a mixed waiter set: fitting waiter, oversized owned waiter, and
			// two more fitting waiters.
			fittingErrs := make([]chan error, fittingWaiterCount)
			startFitting := func(idx int) {
				ch := make(chan error, 1)
				fittingErrs[idx] = ch
				payload := bytes.Repeat([]byte{byte('a' + idx)}, 100)
				go func() {
					ch <- c.SendDatagramContext(context.Background(), payload)
				}()
				synctest.Wait()
			}

			startFitting(0)

			ownedPayload := bytes.Repeat([]byte{'o'}, 500)
			ownedErrCh := make(chan error, 1)
			go func() {
				ownedErrCh <- c.SendDatagramOwnedContextV1(context.Background(), ownedPayload)
			}()
			synctest.Wait()

			for i := 1; i < fittingWaiterCount; i++ {
				startFitting(i)
			}

			// Downgrade peer MaxDatagramFrameSize to 200: drops the 4 queued 500B frames
			// in one bulk prune without calling Pop.
			require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            200,
				ActiveConnectionIDLimit:         2,
			}))
			synctest.Wait()

			var tooLarge *DatagramTooLargeError
			select {
			case err := <-ownedErrCh:
				require.ErrorAs(t, err, &tooLarge)
				require.EqualValues(t, 197, tooLarge.MaxDatagramPayloadSize)
			default:
				t.Fatal("oversized owned waiter did not wake and reject after bulk prune")
			}
			require.Equal(t, bytes.Repeat([]byte{'o'}, 500), ownedPayload, "rejected owned payload remains caller-owned")

			for i, ch := range fittingErrs {
				select {
				case err := <-ch:
					require.NoError(t, err)
				default:
					t.Fatalf("fitting waiter %d did not admit without Pop after bulk prune", i)
				}
			}
			require.Equal(t, maxDatagramSendQueueLen-freedSlots+fittingWaiterCount, c.datagramQueue.sendQueue.Len())
			require.EqualValues(t, freedSlots, c.datagramQueue.sendDrops.Load())

			// Drain queue: no 500B frame entered, and all 3 fitting frames were admitted.
			seenFitting := make(map[byte]bool, fittingWaiterCount)
			for {
				f := c.datagramQueue.Peek()
				if f == nil {
					break
				}
				require.LessOrEqual(t, f.Length(protocol.Version1), protocol.ByteCount(200))
				if len(f.Data) == 100 {
					seenFitting[f.Data[0]] = true
				}
				c.datagramQueue.Pop()
			}
			require.Len(t, seenFitting, fittingWaiterCount)
		})
	})

	t.Run("partial_prune_downgrade_rejects_oversized_despite_fitting_waiters_refilling_queue", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)
			c.restoreTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            wire.MaxDatagramSize,
				ActiveConnectionIDLimit:         2,
			})
			defer c.datagramQueue.CloseWithError(errors.New("test cleanup"))

			// Queue 126 fitting 50B frames and 2 oversized 500B frames (k = 2 freed slots),
			// while parking 3 fitting waiters (fittingWaiters > k) and 2 oversized waiters.
			// Even when fitting waiters consume every freed slot and refill the queue to 128,
			// both oversized waiters must still wake and reject immediately at the downgrade.
			const freedSlots = 2
			const fittingWaiterCount = 3
			for range maxDatagramSendQueueLen - freedSlots {
				require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'q'}, 50)))
			}
			for range freedSlots {
				require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'b'}, 500)))
			}

			fittingErrs := make([]chan error, fittingWaiterCount)
			for i := range fittingErrs {
				ch := make(chan error, 1)
				fittingErrs[i] = ch
				payload := bytes.Repeat([]byte{byte('a' + i)}, 100)
				go func() {
					ch <- c.SendDatagramContext(context.Background(), payload)
				}()
				synctest.Wait()
			}

			ownedPayload := bytes.Repeat([]byte{'o'}, 500)
			ownedErrCh := make(chan error, 1)
			go func() {
				ownedErrCh <- c.SendDatagramOwnedContextV1(context.Background(), ownedPayload)
			}()
			synctest.Wait()

			copyErrCh := make(chan error, 1)
			go func() {
				copyErrCh <- c.SendDatagramContext(context.Background(), bytes.Repeat([]byte{'c'}, 500))
			}()
			synctest.Wait()

			require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            200,
				ActiveConnectionIDLimit:         2,
			}))
			synctest.Wait()

			var tooLarge *DatagramTooLargeError
			select {
			case err := <-ownedErrCh:
				require.ErrorAs(t, err, &tooLarge)
				require.EqualValues(t, 197, tooLarge.MaxDatagramPayloadSize)
			default:
				t.Fatal("oversized owned waiter remained parked after partial prune")
			}
			require.Equal(t, bytes.Repeat([]byte{'o'}, 500), ownedPayload, "rejected owned payload remains caller-owned")

			select {
			case err := <-copyErrCh:
				require.ErrorAs(t, err, &tooLarge)
				require.EqualValues(t, 197, tooLarge.MaxDatagramPayloadSize)
			default:
				t.Fatal("oversized copy waiter remained parked after partial prune")
			}

			admitted := make([]bool, fittingWaiterCount)
			admittedCount := 0
			for i, ch := range fittingErrs {
				select {
				case err := <-ch:
					require.NoError(t, err)
					admitted[i] = true
					admittedCount++
				default:
				}
			}
			require.Equal(t, freedSlots, admittedCount, "exactly freedSlots fitting waiters must admit")
			require.Equal(t, maxDatagramSendQueueLen, c.datagramQueue.sendQueue.Len())
			require.EqualValues(t, freedSlots, c.datagramQueue.sendDrops.Load())

			// Free one slot: the remaining excess fitting waiter admits cleanly.
			c.datagramQueue.Pop()
			synctest.Wait()

			for i, ch := range fittingErrs {
				if admitted[i] {
					continue
				}
				select {
				case err := <-ch:
					require.NoError(t, err)
					admitted[i] = true
					admittedCount++
				default:
					t.Fatalf("excess fitting waiter %d did not admit after Pop", i)
				}
			}
			require.Equal(t, fittingWaiterCount, admittedCount)
		})
	})

	t.Run("upgrade_publishes_limit_coherently_for_admission", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)
		applyLimit := func(limit protocol.ByteCount) error {
			return c.handleTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            limit,
				ActiveConnectionIDLimit:         2,
			})
		}

		require.NoError(t, applyLimit(0))
		require.Zero(t, c.peerDatagramLimit())
		require.False(t, c.ConnectionState().SupportsDatagrams.Remote)
		require.EqualError(t, c.SendDatagram(make([]byte, 100)), errDatagramSupportDisabled.Error())

		require.NoError(t, applyLimit(200))
		require.EqualValues(t, 200, c.peerDatagramLimit())
		require.True(t, c.ConnectionState().SupportsDatagrams.Remote)
		require.NoError(t, c.SendDatagram(make([]byte, 100)))
		require.NotNil(t, c.datagramQueue.Peek())
		c.datagramQueue.Pop()

		// Exercise repeated concurrent 0 -> 200 upgrades: any sender that observes
		// peerDatagramLimit() == 200 must immediately admit without seeing a stale disabled limit.
		for range 50 {
			require.NoError(t, applyLimit(0))
			done := make(chan struct{})
			var applyErr error
			go func() {
				defer close(done)
				applyErr = applyLimit(200)
			}()
			for c.peerDatagramLimit() != 200 {
				select {
				case <-done:
					require.NoError(t, applyErr)
					require.EqualValues(t, 200, c.peerDatagramLimit(), "publisher finished without exposing upgraded limit")
				default:
				}
			}
			require.True(t, c.ConnectionState().SupportsDatagrams.Remote)
			require.NoError(t, c.SendDatagram(make([]byte, 100)))
			<-done
			require.NoError(t, applyErr)
			c.datagramQueue.Pop()
		}
	})
}

func TestDatagramAdmissionSinglePathShrinkBacklogProgress(t *testing.T) {
	for _, mode := range []string{"handshake_fallback", "path_migration_reset"} {
		t.Run(mode, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			var initialMTU uint16 = 1452
			oversized := 1400
			if mode == "handshake_fallback" {
				initialMTU = 0 // unset -> InitialPacketSize (1280)
				oversized = 1240
			}
			c, tp, sealer := newSinglePathDatagramConn(t, ctrl, 4, initialMTU, 1452)

			// Arm a queued CID and complete handshake so speculative Get() during shrink would rotate.
			require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      1,
				ConnectionID:        protocol.ParseConnectionID([]byte{9, 9, 9, 9}),
				StatelessResetToken: protocol.StatelessResetToken{9},
			}))
			c.connIDManager.SetHandshakeComplete()

			if mode == "path_migration_reset" {
				c.effectiveInitialPacketSize = 1200
				c.mtuDiscoverer.init(1452, 1452)
				c.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(1452)))
			}

			require.NoError(t, c.SendDatagram(make([]byte, oversized)))
			require.NoError(t, c.SendDatagram(make([]byte, oversized)))
			require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'f'}, 500)))

			tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
			tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2)
			if mode == "handshake_fallback" {
				c.lowerUnsetInitialPacketSize()
			} else {
				now := monotime.Now()
				c.resetPathPacketSize(now, now)
			}

			require.Zero(t, c.connIDManager.activeSequenceNumber, "shrink pruning must not speculatively rotate CID via Get()")
			require.False(t, c.connIDManager.HasRetireConnectionIDFrame(), "shrink pruning must not queue RETIRE_CONNECTION_ID")
			require.Equal(t, 1, c.datagramQueue.sendQueue.Len())
			require.EqualValues(t, 2, c.datagramQueue.sendDrops.Load())

			// Fitting 500B frame leaves on the very first eligible send opportunity (even with an ACK).
			buf := getPacketBuffer()
			defer buf.Release()
			tp.packer.destConnID = staticDestConnID(protocol.ParseConnectionID([]byte{0xaa, 0xaa, 0xaa, 0xaa}))
			tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
			tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(2), protocol.PacketNumberLen2)
			tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(2))
			tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}})
			tp.framer.EXPECT().HasData().Return(false)

			pkt, err := tp.packer.AppendPacket(buf, 1200, monotime.Now(), protocol.Version1)
			require.NoError(t, err)
			require.Len(t, pkt.Frames, 1)
			require.Equal(t, 500, len(pkt.Frames[0].Frame.(*wire.DatagramFrame).Data))
			require.Nil(t, c.datagramQueue.Peek())
		})
	}

	t.Run("0rtt_second_handshake_pto_prunes_oversized_and_sends_follower_in_0rtt", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, tp, q := newCoalescedSendLoopConn(t, ctrl, protocol.PerspectiveClient, 8)
		c.config.InitialPacketSize = 0
		c.effectiveInitialPacketSize = protocol.InitialPacketSize // 1280
		c.mtuDiscoverer = nil
		c.publishCurrentPathZeroDatagramLimit(protocol.InitialPacketSize)
		c.restoreTransportParameters(&wire.TransportParameters{
			InitialSourceConnectionID:       c.handshakeDestConnID,
			OriginalDestinationConnectionID: c.origDestConnID,
			MaxUDPPayloadSize:               1452,
			MaxDatagramFrameSize:            wire.MaxDatagramSize,
			ActiveConnectionIDLimit:         2,
		})

		require.NoError(t, c.SendDatagram(make([]byte, 1240)))
		require.NoError(t, c.SendDatagram(make([]byte, 1240)))
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'f'}, 500)))

		// Only 0-RTT keys exist (1-RTT keys not yet available).
		tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped).AnyTimes()
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
		tp.sealingManager.EXPECT().Get0RTTSealer().Return(aead16LongSealer{}, nil).AnyTimes()

		// Two handshake PTO expirations trigger lowerUnsetInitialPacketSize (1280 -> 1200).
		c.countHandshakeTimeout(handshakePTO(protocol.EncryptionInitial))
		c.countHandshakeTimeout(handshakePTO(protocol.EncryptionInitial))

		require.EqualValues(t, 1200, c.maxPacketSize())
		require.EqualValues(t, 2, c.datagramQueue.sendDrops.Load(), "both permanently oversized frames pruned at shrink")
		require.Equal(t, 1, c.datagramQueue.sendQueue.Len())

		// The 500B follower leaves on the very first eligible 0-RTT pass.
		res := c.triggerSending(monotime.Now())
		require.NoError(t, res.err)
		require.True(t, res.progress)
		require.Len(t, q.queue, 1)
		pkt := <-q.queue
		pkt.buf.Release()
		require.Nil(t, c.datagramQueue.Peek())
	})

	t.Run("0rtt_rejected_before_1rtt_keys_prunes_oversized_on_second_handshake_pto", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, tp, q := newCoalescedSendLoopConn(t, ctrl, protocol.PerspectiveClient, 8)
		sealer := newAEAD16ShortSealer(ctrl)
		c.config.InitialPacketSize = 0
		c.effectiveInitialPacketSize = protocol.InitialPacketSize // 1280
		c.mtuDiscoverer = nil
		c.publishCurrentPathZeroDatagramLimit(protocol.InitialPacketSize)
		c.restoreTransportParameters(&wire.TransportParameters{
			InitialSourceConnectionID:       c.handshakeDestConnID,
			OriginalDestinationConnectionID: c.origDestConnID,
			MaxUDPPayloadSize:               1452,
			MaxDatagramFrameSize:            wire.MaxDatagramSize,
			ActiveConnectionIDLimit:         2,
		})

		require.NoError(t, c.SendDatagram(make([]byte, 1240)))
		require.NoError(t, c.SendDatagram(make([]byte, 1240)))
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'f'}, 500)))

		// Simulate 0-RTT rejection before 1-RTT keys arrive: 0-RTT keys are dropped,
		// 1-RTT keys are not yet available, and queued DATAGRAMs remain across dropEncryptionLevel.
		c.dropEncryptionLevel(protocol.Encryption0RTT, monotime.Now())

		var have1RTT bool
		tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped).AnyTimes()
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
		tp.sealingManager.EXPECT().Get0RTTSealer().Return(nil, handshake.ErrKeysDropped).AnyTimes()
		tp.sealingManager.EXPECT().Get1RTTSealer().DoAndReturn(func() (handshake.ShortHeaderSealer, error) {
			if !have1RTT {
				return nil, handshake.ErrKeysNotYetAvailable
			}
			return sealer, nil
		}).AnyTimes()

		// Two handshake PTO expirations trigger lowerUnsetInitialPacketSize (1280 -> 1200)
		// while neither 0-RTT nor 1-RTT sealers are available.
		c.countHandshakeTimeout(handshakePTO(protocol.EncryptionInitial))
		c.countHandshakeTimeout(handshakePTO(protocol.EncryptionInitial))

		require.EqualValues(t, 1200, c.maxPacketSize())
		require.EqualValues(t, 2, c.datagramQueue.sendDrops.Load(), "both permanently oversized frames pruned at shrink even after 0-RTT rejection")
		require.Equal(t, 1, c.datagramQueue.sendQueue.Len())

		// Once 1-RTT keys arrive, the 500B follower leaves on the very first standalone 1-RTT pass.
		have1RTT = true
		res := c.triggerSending(monotime.Now())
		require.NoError(t, res.err)
		require.True(t, res.progress)
		require.Len(t, q.queue, 1)
		pkt := <-q.queue
		pkt.buf.Release()
		require.Nil(t, c.datagramQueue.Peek())
	})
}

type aead16LongSealer struct{}

func (aead16LongSealer) Seal(_, src []byte, _ protocol.PacketNumber, _ []byte) []byte {
	return append(src, bytes.Repeat([]byte{'l'}, 16)...)
}
func (aead16LongSealer) Overhead() int                       { return 16 }
func (aead16LongSealer) EncryptHeader([]byte, *byte, []byte) {}

func newCoalescedSendLoopConn(
	t *testing.T,
	ctrl *gomock.Controller,
	pers protocol.Perspective,
	dcidLen int,
) (*Conn, *testPacketPacker, *sendQueue) {
	t.Helper()
	c, tp, _ := newSinglePathDatagramConn(t, ctrl, dcidLen, 1200, 1452)
	c.perspective = pers
	tp.packer.perspective = pers
	tp.packer.pnManager = c.sentPacketHandler
	tp.packer.acks = &c.receivedPacketHandler
	// Use a fresh empty framer so NEW_CONNECTION_ID frames queued during setup
	// do not piggyback on the coalesced / 0-RTT / standalone 1-RTT test packets.
	c.framer = newFramer(c.connFlowController, c.connIDManager)
	tp.packer.framer = c.framer
	c.handshakeConfirmed = false
	q := newSendQueue(c.conn, &c.handshakeSendFeedback).(*sendQueue)
	c.emission.queue = q
	return c, tp, q
}

func TestDatagramAdmissionCoalesced1RTTSendLoopTransition(t *testing.T) {
	ctrl := gomock.NewController(t)
	c, tp, q := newCoalescedSendLoopConn(t, ctrl, protocol.PerspectiveServer, 4)
	sealer := newAEAD16ShortSealer(ctrl)

	require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'d'}, 1100)))
	tp.handshakeStream.Write(make([]byte, 200))

	tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped).AnyTimes()
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(aead16LongSealer{}, nil).AnyTimes()
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil).AnyTimes()

	now := monotime.Now()
	// Pass 1: Handshake packet (243B) coalesces first; 1100B DATAGRAM does not fit the
	// 957B coalesced remainder and must stay held rather than being silently popped.
	res1 := c.triggerSending(now)
	require.NoError(t, res1.err)
	require.True(t, res1.progress)
	require.Equal(t, deadlineSendImmediately, res1.deadline, "coalesced send must schedule next standalone 1-RTT pass")
	require.Len(t, q.queue, 1)
	pkt1 := <-q.queue
	pkt1.buf.Release()
	require.NotNil(t, c.datagramQueue.Peek(), "held DATAGRAM must remain queued after failed coalesced 1-RTT fit")

	// Pass 2: real send loop advances with NO further application write and packs the
	// held 1100B DATAGRAM into a standalone 1-RTT packet.
	res2 := c.triggerSending(now)
	require.NoError(t, res2.err)
	require.True(t, res2.progress)
	require.Len(t, q.queue, 1)
	pkt2 := <-q.queue
	require.EqualValues(t, 1126, pkt2.buf.Len(), "standalone 1-RTT packet carries the 1100B DATAGRAM")
	pkt2.buf.Release()
	require.Nil(t, c.datagramQueue.Peek())

	// Pass 3: nothing left to pack -> supplyExhausted with no spin.
	res3 := c.triggerSending(now)
	require.NoError(t, res3.err)
	require.False(t, res3.progress)
	require.True(t, res3.supplyExhausted)
	require.Zero(t, res3.deadline)
	require.False(t, res3.retry)
	require.Empty(t, q.queue)
}

func TestDatagramAdmission0RTTHoldAndKeyTransitionSendLoop(t *testing.T) {
	t.Run("held_in_0rtt_emitted_once_in_1rtt_with_fifo_hol_tradeoff", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, tp, q := newCoalescedSendLoopConn(t, ctrl, protocol.PerspectiveClient, 8)
		sealer := newAEAD16ShortSealer(ctrl)

		// Restore 0-RTT transport parameters.
		c.restoreTransportParameters(&wire.TransportParameters{
			InitialSourceConnectionID:       c.handshakeDestConnID,
			OriginalDestinationConnectionID: c.origDestConnID,
			MaxUDPPayloadSize:               1452,
			MaxDatagramFrameSize:            wire.MaxDatagramSize,
			ActiveConnectionIDLimit:         2,
		})

		// Admit a 1163B DATAGRAM (fits 1-RTT at 1193B, exceeds 0-RTT long header) followed
		// by a small 50B DATAGRAM. Accepting the 0-RTT FIFO HOL trade-off, the trailing 50B
		// frame waits behind the held 1163B head until 1-RTT keys arrive.
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'h'}, 1163)))
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'t'}, 50)))

		var have1RTT bool
		tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped).AnyTimes()
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
		tp.sealingManager.EXPECT().Get1RTTSealer().DoAndReturn(func() (handshake.ShortHeaderSealer, error) {
			if !have1RTT {
				return nil, handshake.ErrKeysNotYetAvailable
			}
			return sealer, nil
		}).AnyTimes()
		tp.sealingManager.EXPECT().Get0RTTSealer().DoAndReturn(func() (handshake.LongHeaderSealer, error) {
			if have1RTT {
				return nil, handshake.ErrKeysDropped
			}
			return aead16LongSealer{}, nil
		}).AnyTimes()

		now := monotime.Now()
		// During 0-RTT: head does not fit 0-RTT long header; both frames remain queued in FIFO order,
		// and emission stops cleanly with supplyExhausted (no send loop).
		res0 := c.triggerSending(now)
		require.NoError(t, res0.err)
		require.False(t, res0.progress)
		require.True(t, res0.supplyExhausted)
		require.Zero(t, res0.deadline)
		require.False(t, res0.retry)
		require.Empty(t, q.queue)
		require.Equal(t, 2, c.datagramQueue.sendQueue.Len())
		require.Equal(t, 1163, len(c.datagramQueue.Peek().Data))

		// Simulate 0-RTT rejection where newly negotiated parameters still allow the held frames,
		// followed by 1-RTT keys becoming available with NO further application write.
		require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
			InitialSourceConnectionID:       c.handshakeDestConnID,
			OriginalDestinationConnectionID: c.origDestConnID,
			MaxUDPPayloadSize:               1452,
			MaxDatagramFrameSize:            wire.MaxDatagramSize,
			ActiveConnectionIDLimit:         2,
		}))
		c.applyTransportParameters()
		have1RTT = true

		// Pass 1 in 1-RTT: emits the held 1163B head and schedules the next pass.
		res1 := c.triggerSending(now)
		require.NoError(t, res1.err)
		require.True(t, res1.progress)
		require.Equal(t, deadlineSendImmediately, res1.deadline)
		require.Len(t, q.queue, 1)
		pkt1 := <-q.queue
		require.EqualValues(t, 1193, pkt1.buf.Len(), "held 1163B DATAGRAM sent once in standalone 1-RTT")
		pkt1.buf.Release()

		// Pass 2 in 1-RTT: emits the trailing 50B DATAGRAM.
		res2 := c.triggerSending(now)
		require.NoError(t, res2.err)
		require.True(t, res2.progress)
		require.Len(t, q.queue, 1)
		pkt2 := <-q.queue
		pkt2.buf.Release()
		require.Nil(t, c.datagramQueue.Peek())

		// Pass 3: queue empty, supplyExhausted with no spin.
		res3 := c.triggerSending(now)
		require.NoError(t, res3.err)
		require.False(t, res3.progress)
		require.True(t, res3.supplyExhausted)
		require.Zero(t, res3.deadline)
		require.False(t, res3.retry)
		require.Empty(t, q.queue)
	})

	t.Run("running_conn_parks_then_emits_fifo_on_handshake_flight", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			dcid := protocol.ParseConnectionID(bytes.Repeat([]byte{0xaa}, 8))
			scid := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})

			var emittedMx sync.Mutex
			var emitted [][]byte
			mockSender := NewMockSender(ctrl)
			mockSender.EXPECT().Run().Return(nil).AnyTimes()
			mockSender.EXPECT().WouldBlock().Return(false).AnyTimes()
			mockSender.EXPECT().Close().AnyTimes()
			mockSender.EXPECT().Send(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Do(func(p *packetBuffer, _ uint16, _ protocol.ECN, _ sendMetadata) {
				emittedMx.Lock()
				emitted = append(emitted, bytes.Clone(p.Data))
				emittedMx.Unlock()
				p.Release()
			}).AnyTimes()

			mockConn := NewMockSendConn(ctrl)
			mockConn.EXPECT().capabilities().Return(connCapabilities{}).AnyTimes()
			mockConn.EXPECT().LocalAddr().Return(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}).AnyTimes()
			mockConn.EXPECT().RemoteAddr().Return(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4321}).AnyTimes()

			mockRunner := NewMockConnRunner(ctrl)
			mockRunner.EXPECT().Add(gomock.Any(), gomock.Any()).Return(true).AnyTimes()
			mockRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			mockRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
			mockRunner.EXPECT().RemoveResetToken(gomock.Any()).AnyTimes()
			mockRunner.EXPECT().ReplaceWithClosed(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()

			conf := populateConfig(&Config{
				EnableDatagrams:         true,
				InitialPacketSize:       1200,
				DisablePathMTUDiscovery: true,
				MaxIdleTimeout:          time.Minute,
			})
			c := newClientConnection(
				context.Background(),
				mockConn,
				mockRunner,
				dcid,
				scid,
				&protocol.DefaultConnectionIDGenerator{ConnLen: scid.Len()},
				newStatelessResetter(nil),
				conf,
				&tls.Config{},
				0,
				true,
				false,
				false,
				nil,
				utils.DefaultLogger,
				protocol.Version1,
				packetCeiling(protocol.MaxPacketBufferSize),
			).Conn
			c.emission.queue = mockSender

			params := &wire.TransportParameters{
				InitialSourceConnectionID:       dcid,
				OriginalDestinationConnectionID: dcid,
				MaxIdleTimeout:                  time.Minute,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            wire.MaxDatagramSize,
				ActiveConnectionIDLimit:         2,
			}

			var events []handshake.Event
			events = append(events, handshake.Event{Kind: handshake.EventRestoredTransportParameters, TransportParameters: params})
			var have1RTT bool
			sealer := newAEAD16ShortSealer(ctrl)

			cs := mocks.NewMockCryptoSetup(ctrl)
			cs.EXPECT().StartHandshake(gomock.Any()).Return(nil)
			cs.EXPECT().NextEvent().DoAndReturn(func() handshake.Event {
				if len(events) == 0 {
					return handshake.Event{Kind: handshake.EventNoEvent}
				}
				ev := events[0]
				events = events[1:]
				return ev
			}).AnyTimes()
			cs.EXPECT().HandleMessage(gomock.Any(), protocol.EncryptionHandshake).DoAndReturn(func([]byte, protocol.EncryptionLevel) error {
				have1RTT = true
				events = append(events,
					handshake.Event{Kind: handshake.EventDiscard0RTTKeys},
					handshake.Event{Kind: handshake.EventReceivedTransportParameters, TransportParameters: params},
					handshake.Event{Kind: handshake.EventHandshakeComplete},
				)
				return nil
			})
			cs.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped).AnyTimes()
			cs.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
			cs.EXPECT().Get1RTTSealer().DoAndReturn(func() (handshake.ShortHeaderSealer, error) {
				if !have1RTT {
					return nil, handshake.ErrKeysNotYetAvailable
				}
				return sealer, nil
			}).AnyTimes()
			cs.EXPECT().Get0RTTSealer().DoAndReturn(func() (handshake.LongHeaderSealer, error) {
				if have1RTT {
					return nil, handshake.ErrKeysDropped
				}
				return aead16LongSealer{}, nil
			}).AnyTimes()
			cs.EXPECT().ConnectionState().Return(handshake.ConnectionState{}).AnyTimes()
			cs.EXPECT().Close().Return(nil).AnyTimes()
			c.cryptoStreamHandler = cs
			c.emission.packer.cryptoSetup = cs

			unpacker := NewMockUnpacker(ctrl)
			cryptoPayload, err := (&wire.CryptoFrame{Offset: 0, Data: []byte("finished")}).Append(nil, protocol.Version1)
			require.NoError(t, err)
			unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(&unpackedPacket{
				encryptionLevel: protocol.EncryptionHandshake,
				hdr: &wire.ExtendedHeader{
					Header: wire.Header{
						Type:             protocol.PacketTypeHandshake,
						DestConnectionID: scid,
						SrcConnectionID:  dcid,
						Version:          protocol.Version1,
					},
					PacketNumber:    1,
					PacketNumberLen: protocol.PacketNumberLen2,
				},
				data: cryptoPayload,
			}, nil)
			c.unpacker = unpacker

			runDone := make(chan error, 1)
			go func() { runDone <- c.run() }()
			defer func() {
				c.destroy(nil)
				synctest.Wait()
				<-runDone
			}()

			<-c.earlyConnReadyChan
			synctest.Wait()
			// Ignore initial NEW_CONNECTION_ID control packet emitted after restoring 0-RTT parameters.
			emittedMx.Lock()
			emitted = nil
			emittedMx.Unlock()

			headPayload := bytes.Repeat([]byte{'H'}, 1163)
			followerPayload := bytes.Repeat([]byte{'F'}, 50)
			require.NoError(t, c.SendDatagram(headPayload))
			require.NoError(t, c.SendDatagram(followerPayload))
			synctest.Wait()

			// Conn.run must park idle with both payloads still queued in FIFO order.
			emittedMx.Lock()
			require.Empty(t, emitted, "neither payload should leave while head is held in 0-RTT")
			emittedMx.Unlock()
			require.Equal(t, 2, c.datagramQueue.sendQueue.Len())

			time.Sleep(5 * time.Millisecond)
			synctest.Wait()
			emittedMx.Lock()
			require.Empty(t, emitted, "Conn.run must stay parked during 0-RTT idle interval")
			emittedMx.Unlock()

			// Deliver the handshake packet completing the handshake with NO further application
			// write and NO manual triggerSending call.
			pkt := getLongHeaderPacket(t, mockConn.RemoteAddr(), &wire.ExtendedHeader{
				Header: wire.Header{
					Type:             protocol.PacketTypeHandshake,
					DestConnectionID: scid,
					SrcConnectionID:  dcid,
					Length:           protocol.ByteCount(len(cryptoPayload) + 18),
					Version:          protocol.Version1,
				},
				PacketNumber:    1,
				PacketNumberLen: protocol.PacketNumberLen2,
			}, append(cryptoPayload, make([]byte, 16)...))
			c.handlePacket(pkt)
			synctest.Wait()

			require.Nil(t, c.datagramQueue.Peek(), "both held DATAGRAMs must drain automatically via Conn.run")
			emittedMx.Lock()
			headIdx, followerIdx := -1, -1
			headCount, followerCount := 0, 0
			for i, raw := range emitted {
				if bytes.Contains(raw, headPayload) {
					headIdx = i
					headCount++
				}
				if bytes.Contains(raw, followerPayload) {
					followerIdx = i
					followerCount++
				}
			}
			afterHandshake := len(emitted)
			emittedMx.Unlock()

			require.Equal(t, 1, headCount, "held 1163B head must be emitted exactly once")
			require.Equal(t, 1, followerCount, "held 50B follower must be emitted exactly once")
			require.Less(t, headIdx, followerIdx, "held payloads must be emitted in FIFO order")

			// Verify Conn.run stays idle after both deliveries (no send loop / spin).
			time.Sleep(5 * time.Millisecond)
			synctest.Wait()
			emittedMx.Lock()
			require.Equal(t, afterHandshake, len(emitted), "no extra packets emitted after draining held queue")
			emittedMx.Unlock()
		})
	})

	t.Run("fitting_0rtt_and_coalesced_1rtt_pack_immediately", func(t *testing.T) {
		// Fitting 0-RTT frame packs immediately.
		{
			ctrl := gomock.NewController(t)
			c, tp, q := newCoalescedSendLoopConn(t, ctrl, protocol.PerspectiveClient, 8)
			require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'z'}, 100)))

			tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
			tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
			tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
			tp.sealingManager.EXPECT().Get0RTTSealer().Return(aead16LongSealer{}, nil)

			res := c.triggerSending(monotime.Now())
			require.NoError(t, res.err)
			require.True(t, res.progress)
			require.Len(t, q.queue, 1)
			pkt := <-q.queue
			pkt.buf.Release()
			require.Nil(t, c.datagramQueue.Peek())
		}

		// Fitting coalesced 1-RTT frame packs alongside Handshake in the same UDP datagram.
		{
			ctrl := gomock.NewController(t)
			c, tp, q := newCoalescedSendLoopConn(t, ctrl, protocol.PerspectiveServer, 4)
			sealer := newAEAD16ShortSealer(ctrl)
			require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'c'}, 100)))
			tp.handshakeStream.Write(make([]byte, 200))

			tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
			tp.sealingManager.EXPECT().GetHandshakeSealer().Return(aead16LongSealer{}, nil)
			tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)

			res := c.triggerSending(monotime.Now())
			require.NoError(t, res.err)
			require.True(t, res.progress)
			require.Len(t, q.queue, 1)
			pkt := <-q.queue
			pkt.buf.Release()
			require.Nil(t, c.datagramQueue.Peek(), "fitting DATAGRAM packed immediately in coalesced 1-RTT")
		}
	})

	t.Run("standalone_full_mtu_1rtt_discard_unchanged", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, tp, q := newCoalescedSendLoopConn(t, ctrl, protocol.PerspectiveServer, 4)
		sealer := newAEAD16ShortSealer(ctrl)

		// Enqueue an oversized frame directly (cannot fit standalone 1200B 1-RTT).
		require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{
			DataLenPresent: true,
			Data:           make([]byte, 1250),
		}))

		tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
		tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysDropped)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)

		res := c.triggerSending(monotime.Now())
		require.NoError(t, res.err)
		require.False(t, res.progress)
		require.True(t, res.supplyExhausted)
		require.Empty(t, q.queue)
		require.Nil(t, c.datagramQueue.Peek(), "standalone full-MTU 1-RTT still discards non-fitting frame")
	})
}

func TestDatagramAdmission0RTTPeerLimitIncreaseDeferral(t *testing.T) {
	type sendOp struct {
		name string
		call func(c *Conn, ctx context.Context, p []byte) error
	}
	ops := []sendOp{
		{"SendDatagram", func(c *Conn, _ context.Context, p []byte) error { return c.SendDatagram(p) }},
		{"SendDatagramContext", func(c *Conn, ctx context.Context, p []byte) error { return c.SendDatagramContext(ctx, p) }},
		{"SendDatagramOwnedContextV1", func(c *Conn, ctx context.Context, p []byte) error { return c.SendDatagramOwnedContextV1(ctx, p) }},
	}

	t.Run("accepted_0rtt_increase_deferred_until_applyTransportParameters", func(t *testing.T) {
		for _, tc := range []struct {
			name             string
			savedLimit       protocol.ByteCount
			wantSavedVisible protocol.ByteCount
			newLimit         protocol.ByteCount
		}{
			{"disabled_zero_to_limit_one", 0, 0, 1},
			{"omitted_invalid_to_limit_one", protocol.InvalidByteCount, 0, 1},
			{"disabled_zero_to_max", 0, 0, wire.MaxDatagramSize},
			{"omitted_invalid_to_max", protocol.InvalidByteCount, 0, wire.MaxDatagramSize},
			{"limit_one_to_max", 1, 1, wire.MaxDatagramSize},
			{"smaller_200_to_max", 200, 200, wire.MaxDatagramSize},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				c, tp, q := newCoalescedSendLoopConn(t, ctrl, protocol.PerspectiveClient, 8)
				sealer := newAEAD16ShortSealer(ctrl)

				// Simulate EncryptedExtensions arriving before ServerFinished:
				// 0-RTT write keys are still active, 1-RTT write keys are unavailable,
				// and cryptoSetup has not yet set Used0RTT to true.
				var have1RTT bool
				cs := mocks.NewMockCryptoSetup(ctrl)
				cs.EXPECT().ConnectionState().DoAndReturn(func() handshake.ConnectionState {
					return handshake.ConnectionState{Used0RTT: have1RTT}
				}).AnyTimes()
				c.cryptoStreamHandler = cs

				tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped).AnyTimes()
				tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
				tp.sealingManager.EXPECT().Get1RTTSealer().DoAndReturn(func() (handshake.ShortHeaderSealer, error) {
					if !have1RTT {
						return nil, handshake.ErrKeysNotYetAvailable
					}
					return sealer, nil
				}).AnyTimes()
				tp.sealingManager.EXPECT().Get0RTTSealer().DoAndReturn(func() (handshake.LongHeaderSealer, error) {
					if have1RTT {
						return nil, handshake.ErrKeysDropped
					}
					return aead16LongSealer{}, nil
				}).AnyTimes()

				c.restoreTransportParameters(&wire.TransportParameters{
					InitialSourceConnectionID:       c.handshakeDestConnID,
					OriginalDestinationConnectionID: c.origDestConnID,
					MaxUDPPayloadSize:               1452,
					MaxDatagramFrameSize:            tc.savedLimit,
					ActiveConnectionIDLimit:         2,
				})

				// Server sends increased max_datagram_frame_size in EncryptedExtensions
				// before ServerFinished (applyTransportParameters has not run yet).
				require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
					InitialSourceConnectionID:       c.handshakeDestConnID,
					OriginalDestinationConnectionID: c.origDestConnID,
					MaxUDPPayloadSize:               1452,
					MaxDatagramFrameSize:            tc.newLimit,
					ActiveConnectionIDLimit:         2,
				}))

				require.False(t, c.ConnectionState().Used0RTT, "Used0RTT is still false before ServerFinished installs 1-RTT keys")
				require.Equal(t, tc.wantSavedVisible, c.peerDatagramLimit())
				require.Equal(t, tc.wantSavedVisible > 0, c.ConnectionState().SupportsDatagrams.Remote)

				// Payloads exceeding the remembered 0-RTT limit must be rejected across all
				// send entry points and by datagramQueue directly, and must never be queued
				// or packed into a 0-RTT packet.
				assertRejected := func(label string, err error) {
					switch tc.wantSavedVisible {
					case 0:
						require.EqualError(t, err, errDatagramSupportDisabled.Error(), label)
					case 1:
						require.EqualError(t, err, errDatagramPeerFrameLimitSmall.Error(), label)
					default:
						var tooLarge *DatagramTooLargeError
						require.ErrorAs(t, err, &tooLarge, label)
						require.EqualValues(t, 197, tooLarge.MaxDatagramPayloadSize, label)
					}
				}
				for _, op := range ops {
					oversized := bytes.Repeat([]byte{'x'}, 500)
					assertRejected(op.name, op.call(c, context.Background(), oversized))
					require.Equal(t, bytes.Repeat([]byte{'x'}, 500), oversized, "%s must not mutate rejected payload", op.name)
				}
				assertRejected("datagramQueue.Add", c.datagramQueue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'q'}, 500),
				}))
				require.Nil(t, c.datagramQueue.Peek())

				now := monotime.Now()
				res0 := c.triggerSending(now)
				require.NoError(t, res0.err)
				require.False(t, res0.progress)
				require.Empty(t, q.queue, "no 0-RTT DATAGRAM packet may be emitted for rejected payloads")

				// When the remembered 0-RTT limit allowed small frames (200), a fitting 100B
				// payload is still admitted and packed in 0-RTT while the increase is deferred.
				if tc.wantSavedVisible == 200 {
					require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'s'}, 100)))
					resFit := c.triggerSending(now)
					require.NoError(t, resFit.err)
					require.True(t, resFit.progress)
					require.Len(t, q.queue, 1)
					pkt := <-q.queue
					require.True(t, wire.IsLongHeaderPacket(pkt.buf.Data[0]), "fitting payload must be packed in a 0-RTT long header packet")
					pkt.buf.Release()
					require.Nil(t, c.datagramQueue.Peek())
				}

				// Handshake completes: 1-RTT keys become available and applyTransportParameters runs.
				have1RTT = true
				c.applyTransportParameters()

				require.Equal(t, tc.newLimit, c.peerDatagramLimit())
				require.True(t, c.ConnectionState().SupportsDatagrams.Remote)

				if tc.newLimit == 1 {
					for _, op := range ops {
						err := op.call(c, context.Background(), []byte{})
						require.EqualError(t, err, errDatagramPeerFrameLimitSmall.Error(), op.name)
					}
					return
				}

				// With 1-RTT keys and applied transport parameters, all send entry points
				// admit 500B payloads and they pack into standalone 1-RTT packets.
				for _, op := range ops {
					require.NoError(t, op.call(c, context.Background(), bytes.Repeat([]byte{'1'}, 500)), op.name)
					res1 := c.triggerSending(now)
					require.NoError(t, res1.err, op.name)
					require.True(t, res1.progress, op.name)
					require.Len(t, q.queue, 1, op.name)
					pkt := <-q.queue
					require.False(t, wire.IsLongHeaderPacket(pkt.buf.Data[0]), "%s payload must be packed in a 1-RTT short header packet", op.name)
					pkt.buf.Release()
					require.Nil(t, c.datagramQueue.Peek(), op.name)
				}
			})
		}
	})

	t.Run("concurrent_ConnectionState_across_0rtt_param_replacement", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)
		cs := mocks.NewMockCryptoSetup(ctrl)
		cs.EXPECT().ConnectionState().Return(handshake.ConnectionState{}).AnyTimes()
		c.cryptoStreamHandler = cs

		for range 50 {
			c.restoreTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            0,
				ActiveConnectionIDLimit:         2,
			})

			started := make(chan struct{})
			stopPreApply := make(chan struct{})
			readerDone := make(chan struct{})
			var observedRemoteDuringDefer atomic.Bool
			go func() {
				defer close(readerDone)
				close(started)
				for {
					if c.ConnectionState().SupportsDatagrams.Remote {
						observedRemoteDuringDefer.Store(true)
					}
					select {
					case <-stopPreApply:
						return
					default:
					}
				}
			}()

			<-started
			require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            wire.MaxDatagramSize,
				ActiveConnectionIDLimit:         2,
			}))
			close(stopPreApply)
			<-readerDone

			require.False(t, observedRemoteDuringDefer.Load(), "SupportsDatagrams.Remote must stay false while 0-RTT increase is deferred")
			c.applyTransportParameters()
			require.True(t, c.ConnectionState().SupportsDatagrams.Remote)
		}
	})

	t.Run("concurrent_senders_observe_visibility_and_admission_at_applyTransportParameters", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, _, _ := newSinglePathDatagramConn(t, ctrl, 4, 1200, 1452)

		for range 50 {
			c.restoreTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            0,
				ActiveConnectionIDLimit:         2,
			})
			require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
				InitialSourceConnectionID:       c.handshakeDestConnID,
				OriginalDestinationConnectionID: c.origDestConnID,
				MaxUDPPayloadSize:               1452,
				MaxDatagramFrameSize:            600,
				ActiveConnectionIDLimit:         2,
			}))
			// Increase remains deferred before applyTransportParameters.
			require.Zero(t, c.peerDatagramLimit())
			require.EqualError(t, c.SendDatagram(make([]byte, 500)), errDatagramSupportDisabled.Error())

			done := make(chan struct{})
			go func() {
				c.applyTransportParameters()
				close(done)
			}()
			for c.peerDatagramLimit() != 600 {
				select {
				case <-done:
					require.EqualValues(t, 600, c.peerDatagramLimit(), "applyTransportParameters finished without publishing upgraded limit")
				default:
				}
			}
			// Once the atomic snapshot exposes 600, datagramQueue must already enforce 600.
			require.NoError(t, c.SendDatagram(make([]byte, 500)))
			<-done
			c.datagramQueue.Pop()
		}
	})
}

type countingDestConnID struct {
	destConnIDSource
	gets int
}

func (c *countingDestConnID) Get() protocol.ConnectionID {
	c.gets++
	return c.destConnIDSource.Get()
}

func TestDatagramAdmissionRotationAtPacking(t *testing.T) {
	longCID := protocol.ParseConnectionID(bytes.Repeat([]byte{0xee}, 20))
	for _, mode := range []string{"ordinary", "prepared", "coalesced", "optional PTO", "required PTO", "fitting follower"} {
		t.Run(mode, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			c, tp, _ := newCoalescedSendLoopConn(t, ctrl, protocol.PerspectiveClient, 4)
			source := &countingDestConnID{destConnIDSource: c.connIDManager}
			tp.packer.destConnID = source
			tp.packer.pnManager = tp.pnManager
			tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(42), protocol.PacketNumberLen2)
			tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(42))
			sealer := newAEAD16ShortSealer(ctrl)
			tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)

			require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'a'}, 1163)))
			follower := []byte("fits after rotation")
			if mode == "fitting follower" {
				require.NoError(t, c.SendDatagram(follower))
			}
			require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber: 1, ConnectionID: longCID, StatelessResetToken: protocol.StatelessResetToken{0xee, 1},
			}))
			c.connIDManager.SetHandshakeComplete()

			now := monotime.Now()
			var buf *packetBuffer
			switch mode {
			case "coalesced":
				tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
				tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysDropped)
				packet, err := tp.packer.PackCoalescedPacket(false, 1200, now, protocol.Version1)
				require.NoError(t, err)
				require.NotNil(t, packet)
				buf = packet.buffer
				defer buf.Release()
			case "optional PTO", "required PTO":
				packet, err := tp.packer.PackPTOProbePacket(protocol.Encryption1RTT, 1200, mode == "required PTO", now, protocol.Version1)
				require.NoError(t, err)
				require.NotNil(t, packet)
				buf = packet.buffer
				defer buf.Release()
			case "prepared":
				buf = getPacketBuffer()
				defer buf.Release()
				prepared := ackhandler.PreparePacket()
				defer prepared.Discard()
				var header nativeHeaderFacts
				require.NoError(t, tp.packer.appendPreparedPacket(nil, ackhandler.AckCarriage{}, buf, 1200, false, now, protocol.Version1, &prepared, &header))
			default:
				buf = getPacketBuffer()
				defer buf.Release()
				_, err := tp.packer.AppendPacket(buf, 1200, now, protocol.Version1)
				require.NoError(t, err)
			}
			require.Equal(t, 1, source.gets)
			require.EqualValues(t, 1, c.connIDManager.activeSequenceNumber)
			require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())
			require.Nil(t, c.datagramQueue.Peek())
			require.Equal(t, longCID, protocol.ParseConnectionID(buf.Data[1:1+longCID.Len()]))
			offset, pn, _, _, err := wire.ParseShortHeader(buf.Data, longCID.Len())
			require.NoError(t, err)
			require.EqualValues(t, 42, pn)
			frames := buf.Data[offset : len(buf.Data)-sealer.Overhead()]
			switch mode {
			case "fitting follower":
				require.Equal(t, append([]byte{0x31, byte(len(follower))}, follower...), frames)
			case "required PTO":
				require.Equal(t, []byte{0, 1}, frames) // padding and the guaranteed PING
			default:
				require.Equal(t, []byte{0x19, 0}, frames) // RETIRE_CONNECTION_ID(0)
			}
		})
	}
}

func TestDatagramAdmissionRotationDiscardAndFollowerProgress(t *testing.T) {
	longCID := protocol.ParseConnectionID(bytes.Repeat([]byte{0xee}, 20))
	longToken := protocol.StatelessResetToken{0xee, 0x01}

	t.Run("oversized_discard_on_longer_rotation_updates_admission_limit", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, tp, q := newCoalescedSendLoopConn(t, ctrl, protocol.PerspectiveClient, 4)
		c.handshakeConfirmed = true
		c.sentPacketHandler.ReceivedBytes(1<<20, monotime.Now())
		sealer := newAEAD16ShortSealer(ctrl)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil).AnyTimes()

		require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        longCID,
			StatelessResetToken: longToken,
		}))
		c.connIDManager.SetHandshakeComplete()

		// Before rotation commits, active 4B CID admits 1163B (preserving Get_rotation_growth_and_shrink).
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'a'}, 1163)))

		// Packing sizes for the eligible 20B CID, discards the non-fitting 1163B frame,
		// commits rotation (dropping admission to 1156B), and immediately emits
		// RETIRE_CONNECTION_ID(0) on the rotated 20B CID so the new CID is used on the wire.
		res := c.triggerSending(monotime.Now())
		require.NoError(t, res.err)
		require.True(t, res.progress, "rotation committed on discard must emit RETIRE_CONNECTION_ID(0) on the rotated CID")
		require.Nil(t, c.datagramQueue.Peek())
		require.EqualValues(t, 1, c.connIDManager.activeSequenceNumber)
		require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())
		require.NotEmpty(t, q.queue)
		var sawRetire bool
		for len(q.queue) > 0 {
			entry := <-q.queue
			raw := append([]byte(nil), entry.buf.Data...)
			entry.release()
			require.Equal(t, longCID, protocol.ParseConnectionID(raw[1:1+longCID.Len()]))
			hdrLen, _, _, _, err := wire.ParseShortHeader(raw, longCID.Len())
			require.NoError(t, err)
			parser := wire.NewFrameParser(true, false, false)
			b := raw[hdrLen : len(raw)-sealer.Overhead()]
			for len(b) > 0 {
				typ, l, err := parser.ParseType(b, protocol.Encryption1RTT)
				require.NoError(t, err)
				f, n, err := parser.ParseLessCommonFrame(typ, b[l:], protocol.Version1)
				require.NoError(t, err)
				if r, ok := f.(*wire.RetireConnectionIDFrame); ok && r.SequenceNumber == 0 {
					sawRetire = true
				}
				b = b[l+n:]
			}
		}
		require.True(t, sawRetire, "RETIRE_CONNECTION_ID(0) must be emitted on the rotated 20B CID")

		// Subsequent 1163B submissions immediately receive DatagramTooLargeError(1156)
		// instead of being silently admitted and dropped again.
		for range 3 {
			var tooLarge *DatagramTooLargeError
			require.ErrorAs(t, c.SendDatagram(bytes.Repeat([]byte{'a'}, 1163)), &tooLarge)
			require.EqualValues(t, 1156, tooLarge.MaxDatagramPayloadSize)
		}

		// A 1156B submission succeeds and emits on sequence 1 (20B CID).
		payload := bytes.Repeat([]byte{'b'}, 1156)
		require.NoError(t, c.SendDatagram(payload))
		res = c.triggerSending(monotime.Now())
		require.NoError(t, res.err)
		require.True(t, res.progress)
		require.Nil(t, c.datagramQueue.Peek())

		var sawPayload bool
		for len(q.queue) > 0 {
			entry := <-q.queue
			raw := append([]byte(nil), entry.buf.Data...)
			entry.release()
			require.Equal(t, longCID, protocol.ParseConnectionID(raw[1:1+longCID.Len()]))
			if bytes.Contains(raw, payload) {
				sawPayload = true
			}
		}
		require.True(t, sawPayload, "1156B datagram must be emitted on the rotated 20B CID")
	})

	t.Run("non_gso_discards_oversized_head_and_emits_fitting_follower_on_single_wakeup", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		c, tp, q := newCoalescedSendLoopConn(t, ctrl, protocol.PerspectiveClient, 4)
		c.handshakeConfirmed = true
		c.sentPacketHandler.ReceivedBytes(1<<20, monotime.Now())
		sealer := newAEAD16ShortSealer(ctrl)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil).AnyTimes()

		// Queue an oversized 1163B frame followed by a fitting follower before the 20B CID is eligible.
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'o'}, 1163)))
		follower := bytes.Repeat([]byte{'f'}, 500)
		require.NoError(t, c.SendDatagram(follower))

		require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        longCID,
			StatelessResetToken: longToken,
		}))
		c.connIDManager.SetHandshakeComplete()

		// One non-GSO send opportunity with no other traffic must discard the 1163B head
		// and emit the fitting follower on seq 1 without waiting for another wakeup.
		res := c.triggerSending(monotime.Now())
		require.NoError(t, res.err)
		require.True(t, res.progress)
		require.Nil(t, c.datagramQueue.Peek(), "fitting follower must not be stranded in datagramQueue")
		require.EqualValues(t, 1, c.connIDManager.activeSequenceNumber)
		require.EqualValues(t, 1156, c.maxPayloadSizeEstimate.Load())

		var sawFollower bool
		for len(q.queue) > 0 {
			entry := <-q.queue
			raw := append([]byte(nil), entry.buf.Data...)
			entry.release()
			require.Equal(t, longCID, protocol.ParseConnectionID(raw[1:1+longCID.Len()]))
			if bytes.Contains(raw, follower) {
				sawFollower = true
			}
		}
		require.True(t, sawFollower, "fitting follower must be emitted on the same wakeup")
	})
}
