package ackhandler

import (
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestAckFrequencyOrdinaryReportAwaitsSocket(t *testing.T) {
	received := NewReceivedPacketHandler(utils.DefaultLogger)
	received.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	now := monotime.Now()
	require.NoError(t, received.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}))
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, received.ReceivedPacket(protocol.PacketNumber(2*i), protocol.ECNNon, protocol.Encryption1RTT, now, true))
	}
	for _, accepted := range []bool{false, true} {
		ack := received.GetAckFrame(protocol.Encryption1RTT, now, true)
		require.NotNil(t, ack)
		require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
		receipt := received.TakeAckSubmission()
		require.NotNil(t, receipt)
		require.Nil(t, received.TakeAckSubmission())
		require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, false))
		allow, _ := received.AckRangeAdmission(133)
		require.False(t, allow)
		receipt.Complete(accepted, now)
	}
	allow, _ := received.AckRangeAdmission(133)
	require.True(t, allow)
	require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, true))
}

func TestAckFrequencyUnsubmittedACKRetriesEveryRange(t *testing.T) {
	received := NewReceivedPacketHandler(utils.DefaultLogger)
	rtt := utils.NewRTTStats()
	received.EnableAckFrequency(time.Millisecond, rtt)
	sent, err := NewLocalSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, received.IgnorePacketsBelowOnPath, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	require.NoError(t, err)
	received.TrackLocalAckSubmission(sent)
	now := monotime.Now()
	require.NoError(t, received.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}))
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, received.ReceivedPacket(protocol.PacketNumber(2*i), protocol.ECT0, protocol.Encryption1RTT, now, true))
	}
	selectAck := func() *wire.AckFrame { return received.GetAckFrame(protocol.Encryption1RTT, now, true) }
	ack := selectAck()
	require.NotNil(t, ack)
	require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
	// An ACK-only packet has no retransmittable frame handler.
	token, err := sent.RegisterLocalPacket(PacketContext{}, now, 0, ack.LargestAcked(), nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 200)
	require.NoError(t, err)
	allow, _ := received.AckRangeAdmission(130)
	require.False(t, allow)
	// A late packet closes a gap after construction. The retry must include it too.
	require.NoError(t, received.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	received.IgnorePacketsBelow(110)
	require.NoError(t, sent.CompleteLocalPacket(token, LocalPacketUnsubmitted, now))
	ack = selectAck()
	require.NotNil(t, ack)
	for i := range protocol.MaxNumAckRanges {
		require.True(t, ack.AcksPacket(protocol.PacketNumber(2*i)))
	}
	require.True(t, ack.AcksPacket(1))
	token, err = sent.RegisterLocalPacket(PacketContext{}, now, 1, ack.LargestAcked(), nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 200)
	require.NoError(t, err)
	require.NoError(t, sent.CompleteLocalPacket(token, LocalPacketAccepted, now))
	allow, _ = received.AckRangeAdmission(130)
	require.True(t, allow)
	require.Nil(t, selectAck())
}

func TestAckFrequencyPreparedReportKeepsNewArrivalsUnderBatchedCompletion(t *testing.T) {
	sent, previous := newLocalSpanTest(t, false)
	received := NewReceivedPacketHandler(utils.DefaultLogger)
	received.EnableAckFrequency(time.Millisecond, sent.rttStats)
	received.TrackLocalAckSubmission(sent)
	now := monotime.Time(time.Second + time.Millisecond)
	require.NoError(t, received.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}))
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, received.ReceivedPacket(protocol.PacketNumber(2*i), protocol.ECT0, protocol.Encryption1RTT, now, true))
	}
	ack := received.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	// Native data+ACK packets transfer their fields through a preparation.
	prepared := PreparePacket()
	prepared.SetLargestAcked(ack.LargestAcked())
	prepared.SetLength(1200)
	prepared.SetFrames([]Frame{{Frame: &wire.PingFrame{}}}, nil)
	token, err := RegisterPreparedPacket(sent, &prepared, now, sent.PopPacketNumber(protocol.Encryption1RTT), protocol.ECNNon)
	require.NoError(t, err)
	require.NoError(t, received.ReceivedPacket(1, protocol.ECT0, protocol.Encryption1RTT, now, true))
	require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, true), "wait for the pending local report")
	received.IgnorePacketsBelow(110)
	require.True(t, TryCompleteLocalAcceptedPackets(sent, append(previous, token), now))
	ack = received.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	require.True(t, ack.AcksPacket(1), "a late arrival was outside the accepted report")
}

func TestAckFrequencyLocalImmediateAckBeforeFirstRequest(t *testing.T) {
	received := NewReceivedPacketHandler(utils.DefaultLogger)
	rtt := utils.NewRTTStats()
	received.EnableAckFrequency(time.Millisecond, rtt)
	sent, err := NewLocalSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, received.IgnorePacketsBelowOnPath, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	require.NoError(t, err)
	received.TrackLocalAckSubmission(sent)
	now := monotime.Now()
	received.QueueImmediateAck()
	require.NoError(t, received.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	// Discard an initial construction, then retry a known-unsubmitted carrier.
	for pn := range protocol.PacketNumber(3) {
		ack := received.GetAckFrame(protocol.Encryption1RTT, now, true)
		require.NotNil(t, ack)
		require.True(t, ack.AcksPacket(0))
		if pn == 0 {
			continue
		}
		token, err := sent.RegisterLocalPacket(PacketContext{}, now, pn-1, ack.LargestAcked(), nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 100)
		require.NoError(t, err)
		outcome := LocalPacketUnsubmitted
		if pn == 2 {
			outcome = LocalPacketAccepted
		}
		require.NoError(t, sent.CompleteLocalPacket(token, outcome, now))
	}
	require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, true))
	require.NoError(t, received.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, true), "ordinary pre-request timing resumes")
}
