package ackhandler

import (
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestAckFrequencyReceiverThresholdAndDeadline(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	now := monotime.Now()
	// The advertisement alone retains the ordinary every-second-packet rule.
	for pn := protocol.PacketNumber(0); pn < 2; pn++ {
		require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		require.Equal(t, pn == 1, h.GetAckFrame(protocol.Encryption1RTT, now, true) != nil)
	}
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{
		AckElicitingThreshold: 3, RequestMaxAckDelay: 10 * time.Millisecond,
	}))
	for pn := protocol.PacketNumber(2); pn < 6; pn++ {
		require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		require.Equal(t, pn == 5, h.GetAckFrame(protocol.Encryption1RTT, now, true) != nil)
	}
	require.NoError(t, h.ReceivedPacket(6, protocol.ECNNon, protocol.Encryption1RTT, now.Add(time.Millisecond), true))
	require.NoError(t, h.ReceivedPacket(7, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.Equal(t, now.Add(10*time.Millisecond), h.GetAlarmTimeout())
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now.Add(9*time.Millisecond), true))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now.Add(10*time.Millisecond), true))
}

func TestAckFrequencyReceiverRequestSequenceAndBounds(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	request := func(seq uint64, delay time.Duration) error {
		return h.HandleAckFrequency(&wire.AckFrequencyFrame{SequenceNumber: seq, AckElicitingThreshold: 50, RequestMaxAckDelay: delay})
	}
	require.NoError(t, request(0, time.Millisecond))
	now := monotime.Now()
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.Equal(t, now.Add(time.Millisecond), h.GetAlarmTimeout())
	require.NoError(t, request(5, (1<<14)*time.Millisecond-time.Microsecond))
	require.Equal(t, now.Add(16383999*time.Microsecond), h.GetAlarmTimeout())
	// Obsolete or duplicate requests are ignored even if their requested delay is invalid.
	require.NoError(t, request(4, 0))
	require.NoError(t, request(5, 0))
	require.Equal(t, now.Add(16383999*time.Microsecond), h.GetAlarmTimeout())
	for _, delay := range []time.Duration{time.Millisecond - time.Microsecond, (1 << 14) * time.Millisecond} {
		var transportErr *qerr.TransportError
		require.ErrorAs(t, request(6, delay), &transportErr)
		require.Equal(t, qerr.ProtocolViolation, transportErr.ErrorCode)
		require.Equal(t, uint64(wire.FrameTypeAckFrequency), transportErr.FrameType)
		require.Equal(t, now.Add(16383999*time.Microsecond), h.GetAlarmTimeout())
	}
	// A valid newer request can shorten a deadline for previously accumulated packets.
	require.NoError(t, request(6, 2*time.Millisecond))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now.Add(2*time.Millisecond), true))
}

func TestAckFrequencyReceiverReordering(t *testing.T) {
	for _, tc := range []struct {
		name          string
		threshold     protocol.PacketNumber
		packets, acks []protocol.PacketNumber
	}{
		{"draft table 1", 3, []protocol.PacketNumber{0, 1, 3, 4, 5, 8, 9, 10, 7}, []protocol.PacketNumber{5, 9, 10, 7}},
		{"draft table 2", 5, []protocol.PacketNumber{0, 1, 3, 5, 6, 7, 8, 9}, []protocol.PacketNumber{7, 9}},
		{"immediate on gap", 1, []protocol.PacketNumber{0, 3, 1}, []protocol.PacketNumber{3, 1}},
		{"no gap trigger", 0, []protocol.PacketNumber{0, 7, 8, 1, 12}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewReceivedPacketHandler(utils.DefaultLogger)
			h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
			require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{
				AckElicitingThreshold: 200, ReorderingThreshold: tc.threshold, RequestMaxAckDelay: time.Second,
			}))
			now := monotime.Now()
			var acked []protocol.PacketNumber
			for _, pn := range tc.packets {
				require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, true))
				if h.GetAckFrame(protocol.Encryption1RTT, now, true) != nil {
					acked = append(acked, pn)
				}
			}
			require.Equal(t, tc.acks, acked)
		})
	}
}

func TestAckFrequencyReceiverLargestElicitingPacket(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{
		AckElicitingThreshold: 100, ReorderingThreshold: 3, RequestMaxAckDelay: time.Second,
	}))
	now := monotime.Now()
	require.NoError(t, h.ReceivedPacket(1000, protocol.ECNNon, protocol.Encryption1RTT, now, false))
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	require.NoError(t, h.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
}

func TestAckFrequencyReceiverImmediateAndIdle(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(20*time.Millisecond, 0)
	h.EnableAckFrequency(time.Millisecond, rtt)
	now := monotime.Now()
	// A one-shot request works even before the first ACK_FREQUENCY frame.
	h.QueueImmediateAck()
	require.NoError(t, h.ReceivedPacket(0, protocol.ECT0, protocol.Encryption1RTT, now, true))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{
		AckElicitingThreshold: 100, RequestMaxAckDelay: time.Second,
	}))
	receive := func(pn protocol.PacketNumber, after time.Duration, eliciting bool) *wire.AckFrame {
		t.Helper()
		at := now.Add(after)
		require.NoError(t, h.ReceivedPacket(pn, protocol.ECT0, protocol.Encryption1RTT, at, eliciting))
		return h.GetAckFrame(protocol.Encryption1RTT, at, true)
	}
	require.Nil(t, receive(1, 20*time.Millisecond, true))
	require.Nil(t, receive(2, 21*time.Millisecond, false))
	require.NotNil(t, receive(3, 22*time.Millisecond, true))
	require.Nil(t, receive(4, 23*time.Millisecond, true))
	// Piggybacking an ACK also restarts the idle interval.
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now.Add(35*time.Millisecond), false))
	require.Nil(t, receive(5, 54*time.Millisecond, true))
	h.QueueImmediateAck()
	require.NotNil(t, receive(6, 54*time.Millisecond, true))
	require.Nil(t, receive(7, 55*time.Millisecond, true))
}

func TestAckFrequencyReceiverCE(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	request := func(seq, threshold uint64) {
		t.Helper()
		require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{
			SequenceNumber: seq, AckElicitingThreshold: threshold, RequestMaxAckDelay: time.Second,
		}))
	}
	request(0, 100)
	now := monotime.Now()
	var pn protocol.PacketNumber
	receive := func(ecn protocol.ECN, eliciting bool) *wire.AckFrame {
		t.Helper()
		require.NoError(t, h.ReceivedPacket(pn, ecn, protocol.Encryption1RTT, now, eliciting))
		pn++
		return h.GetAckFrame(protocol.Encryption1RTT, now, true)
	}
	require.NotNil(t, receive(protocol.ECNCE, true))
	require.Nil(t, receive(protocol.ECNCE, true))
	require.Nil(t, receive(protocol.ECT0, false))
	ack := receive(protocol.ECNCE, true)
	require.NotNil(t, ack)
	require.EqualValues(t, 3, ack.ECNCE)
	request(1, 1)
	require.NotNil(t, receive(protocol.ECNCE, true))
	require.NotNil(t, receive(protocol.ECNCE, true))
	request(2, 0)
	require.NotNil(t, receive(protocol.ECT0, true))
	require.NotNil(t, receive(protocol.ECNCE, true))
	require.Nil(t, receive(protocol.ECNCE, false))
}

func TestAckFrequencyReceiverRangePressure(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{AckElicitingThreshold: 1<<62 - 1, RequestMaxAckDelay: time.Second}))
	now := monotime.Now()
	for i := range protocol.MaxNumAckRanges - 1 {
		pn := protocol.PacketNumber(2 * i)
		allow, needsEliciting := h.AckRangeAdmission(pn)
		require.True(t, allow)
		require.False(t, needsEliciting)
		require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, false))
	}
	// If all previous packets were ACK-only, reserve room for one that allows a response.
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	last := protocol.PacketNumber(2 * (protocol.MaxNumAckRanges - 1))
	allow, needsEliciting := h.AckRangeAdmission(last)
	require.True(t, allow)
	require.True(t, needsEliciting)
	require.NoError(t, h.ReceivedPacket(last, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	allow, _ = h.AckRangeAdmission(last + 2)
	require.False(t, allow)
	// Merging two ranges does not require another slot, even at capacity.
	allow, needsEliciting = h.AckRangeAdmission(1)
	require.True(t, allow)
	require.False(t, needsEliciting)
	require.False(t, h.CanFitAppDataAck(64, now, protocol.Version1))
	// All 64 ranges have small gaps. They fit in 132 bytes despite their large worst-case encoding.
	require.True(t, h.CanFitAppDataAck(132, now, protocol.Version1))
	ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
	for i := range protocol.MaxNumAckRanges {
		require.True(t, ack.AcksPacket(protocol.PacketNumber(2*i)))
	}
	allow, needsEliciting = h.AckRangeAdmission(last + 2)
	require.True(t, allow)
	require.False(t, needsEliciting)
}

func TestAckFrequencyReceiverConfirmedACKPreservesLateArrival(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{AckElicitingThreshold: 100, RequestMaxAckDelay: time.Second}))
	now := monotime.Now()
	require.NoError(t, h.ReceivedPacket(30, protocol.ECT0, protocol.Encryption1RTT, now, true))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, false))
	require.NoError(t, h.ReceivedPacket(20, protocol.ECT0, protocol.Encryption1RTT, now, true))
	// The peer confirms the earlier ACK of packet 30, before we report packet 20.
	h.IgnorePacketsBelow(31)
	ack := h.GetAckFrame(protocol.Encryption1RTT, now, false)
	require.NotNil(t, ack)
	require.True(t, ack.AcksPacket(20))
	require.True(t, h.IsPotentiallyDuplicate(29, protocol.Encryption1RTT))
}

func TestAckFrequencyAdvertisementKeepsOrdinaryRangeBehavior(t *testing.T) {
	now := monotime.Now()
	for _, enabled := range []bool{false, true} {
		h := NewReceivedPacketHandler(utils.DefaultLogger)
		if enabled {
			h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
		}
		for i := range protocol.MaxNumAckRanges + 1 {
			pn := protocol.PacketNumber(2 * i)
			allow, needsEliciting := h.AckRangeAdmission(pn)
			require.True(t, allow)
			require.False(t, needsEliciting)
			require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, i != 0))
		}
		require.True(t, h.CanFitAppDataAck(9, now, protocol.Version1))
		ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
		require.NotNil(t, ack)
		ack.Truncate(9, protocol.Version1)
		require.Equal(t, protocol.PacketNumber(128), ack.LargestAcked())
		// A full ACK history only trims the oldest range on ordinary insertion.
		require.False(t, h.IsPotentiallyDuplicate(3, protocol.Encryption1RTT))
		require.NoError(t, h.ReceivedPacket(3, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		h.IgnorePacketsBelow(100)
		ack = h.GetAckFrame(protocol.Encryption1RTT, now, false)
		require.NotNil(t, ack)
		require.False(t, ack.AcksPacket(3))
	}
}

func TestAckFrequencyReceiverActivatesAtFullHistory(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	now := monotime.Now()
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(2*i), protocol.ECNNon, protocol.Encryption1RTT, now, false))
	}
	// This disjoint request cannot be processed until every range fits in an ACK.
	require.False(t, h.NeedsAckFrequencyScan(1))
	require.True(t, h.NeedsAckFrequencyScan(128))
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	request := &wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}
	require.NoError(t, h.DeferAckFrequencyAtCapacity(request))
	require.False(t, h.CanFitAppDataAck(9, now, protocol.Version1))
	ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
	require.False(t, ack.AcksPacket(128))
	require.False(t, h.NeedsAckFrequencyScan(130))
	require.NoError(t, h.HandleAckFrequency(request))
	require.NoError(t, h.ReceivedPacket(130, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
}

func TestAckFrequencyReceiverNonElicitingCE(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{AckElicitingThreshold: 100, RequestMaxAckDelay: time.Second}))
	now := monotime.Now()
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNCE, protocol.Encryption1RTT, now, false))
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	require.NoError(t, h.ReceivedPacket(1, protocol.ECT0, protocol.Encryption1RTT, now, true))
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	require.NoError(t, h.ReceivedPacket(2, protocol.ECNCE, protocol.Encryption1RTT, now, false))
	ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	require.True(t, ack.AcksPacket(1))
	require.EqualValues(t, 2, ack.ECNCE)
}
