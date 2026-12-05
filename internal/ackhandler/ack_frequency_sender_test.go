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

func TestAckFrequencySenderUsesConfirmedDelayForPTO(t *testing.T) {
	now := monotime.Now()
	rtt := utils.NewRTTStats()
	rtt.SetMaxAckDelay(25 * time.Millisecond)
	h := newSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger, nil)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	sender := EnableAckFrequency(h, 2, time.Millisecond, func() protocol.ByteCount { return 1200 })
	require.Nil(t, sender.AppendRequest(now, 1200, protocol.Version1).Frame)
	rtt.UpdateRTT(20*time.Millisecond, 0)
	request := sender.AppendRequest(now, 1200, protocol.Version1)
	require.Equal(t, &wire.AckFrequencyFrame{AckElicitingThreshold: 1, RequestMaxAckDelay: 5 * time.Millisecond, ReorderingThreshold: 1}, request.Frame)
	require.Equal(t, 25*time.Millisecond, rtt.MaxAckDelay())

	pn := h.PopPacketNumber(protocol.Encryption1RTT)
	h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{request}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn), DelayTime: 20 * time.Millisecond}, protocol.Encryption1RTT, now.Add(40*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, 20*time.Millisecond, rtt.LatestRTT(), "the confirming ACK can still carry the old delay")
	require.Equal(t, 5*time.Millisecond, rtt.MaxAckDelay())
}

func TestAckFrequencySenderRetransmitsOneRequestAndReevaluatesAfterFeedback(t *testing.T) {
	now := monotime.Now()
	rtt := utils.NewRTTStats()
	rtt.SetMaxAckDelay(25 * time.Millisecond)
	rtt.UpdateRTT(20*time.Millisecond, 0)
	h := newSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger, nil)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	packetSize := protocol.ByteCount(1200)
	sender := EnableAckFrequency(h, 16, 2*time.Millisecond, func() protocol.ByteCount { return packetSize })
	send := func(at monotime.Time, f Frame) protocol.PacketNumber {
		pn := h.PopPacketNumber(protocol.Encryption1RTT)
		h.SentPacket(at, pn, protocol.InvalidPacketNumber, nil, []Frame{f}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
		return pn
	}
	ack := func(at monotime.Time, pn protocol.PacketNumber) {
		t.Helper()
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, at)
		require.NoError(t, err)
	}
	require.Nil(t, sender.AppendRequest(now, 1, protocol.Version1).Frame)
	first := sender.AppendRequest(now, 1200, protocol.Version1)
	require.Equal(t, uint64(7), first.Frame.(*wire.AckFrequencyFrame).AckElicitingThreshold)
	lost := send(now, first)
	packetSize = 9000 // a new policy becomes desirable while the first is outstanding
	require.Nil(t, sender.AppendRequest(now.Add(time.Second), 1200, protocol.Version1).Frame)
	require.True(t, h.QueueProbePacketAt(protocol.Encryption1RTT, now.Add(20*time.Millisecond)))
	retry := sender.AppendRequest(now.Add(20*time.Millisecond), 1200, protocol.Version1)
	require.Equal(t, first.Frame, retry.Frame)
	retransmitted := send(now.Add(20*time.Millisecond), retry)
	ack(now.Add(21*time.Millisecond), lost)
	require.Equal(t, 5*time.Millisecond, rtt.MaxAckDelay(), "a late-only ACK confirms the original carrier")
	require.Equal(t, now.Add(20*time.Millisecond).Add(rtt.PTO(true)), h.GetLossDetectionTimeout(), "rearm for the retry still in flight")
	ack(now.Add(40*time.Millisecond), retransmitted)
	require.Equal(t, 5*time.Millisecond, rtt.MaxAckDelay())

	rtt.UpdateRTT(time.Second, 0)
	require.Nil(t, sender.AppendRequest(now.Add(41*time.Millisecond), 1200, protocol.Version1).Frame)
	next := sender.AppendRequest(now.Add(time.Second), 1200, protocol.Version1)
	require.Equal(t, &wire.AckFrequencyFrame{SequenceNumber: 1, AckElicitingThreshold: 1, RequestMaxAckDelay: 25 * time.Millisecond, ReorderingThreshold: 1}, next.Frame)
	increase := send(now.Add(time.Second), next)
	require.Equal(t, 25*time.Millisecond, rtt.MaxAckDelay(), "an increase protects the PTO before peer confirmation")
	require.Equal(t, now.Add(time.Second).Add(rtt.PTO(true)), h.GetLossDetectionTimeout())
	ack(now.Add(1100*time.Millisecond), increase)
	require.Nil(t, sender.AppendRequest(now.Add(2*time.Second), 1200, protocol.Version1).Frame)
}

func TestAckFrequencySenderLocalDisposalAndMigration(t *testing.T) {
	now := monotime.Now()
	rtt := utils.NewRTTStats()
	rtt.SetMaxAckDelay(time.Second)
	rtt.UpdateRTT(20*time.Millisecond, 0)
	h, err := NewLocalSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	require.NoError(t, err)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	sender := EnableAckFrequency(h, 2, 500*time.Millisecond, func() protocol.ByteCount { return 1200 })
	first := sender.AppendRequest(now, 1200, protocol.Version1)
	require.Equal(t, 500*time.Millisecond, first.Frame.(*wire.AckFrequencyFrame).RequestMaxAckDelay, "peer minimum takes precedence over the local 25 ms delay target")
	unsubmitted, token := registerLocalTestPacket(t, h, now, protocol.Encryption1RTT, []Frame{first})
	require.NoError(t, h.CompleteLocalPacket(token, LocalPacketUnsubmitted, now.Add(time.Millisecond)))
	_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(unsubmitted)}, protocol.Encryption1RTT, now.Add(time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, time.Second, rtt.MaxAckDelay(), "a definitely unsubmitted original supplies no receipt")
	retry := sender.AppendRequest(now.Add(time.Millisecond), 1200, protocol.Version1)
	require.Equal(t, first.Frame, retry.Frame)
	pn, token := registerLocalTestPacket(t, h, now.Add(time.Millisecond), protocol.Encryption1RTT, []Frame{retry})
	require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(time.Millisecond)))
	_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, now.Add(21*time.Millisecond))
	require.NoError(t, err)
	h.MigratedPath(now.Add(time.Second), 1200)
	require.Equal(t, 2*utils.DefaultInitialRTT+500*time.Millisecond, rtt.PTO(true), "retain the peer delay while the new path has no RTT sample")
	require.Equal(t, 2*utils.DefaultInitialRTT, rtt.PTO(false))
	require.Nil(t, sender.AppendRequest(now.Add(time.Second), 1200, protocol.Version1).Frame)
	rtt.UpdateRTT(30*time.Millisecond, 0)
	fresh := sender.AppendRequest(now.Add(2*time.Second), 1200, protocol.Version1)
	require.Equal(t, &wire.AckFrequencyFrame{SequenceNumber: 1, AckElicitingThreshold: 1, RequestMaxAckDelay: 500 * time.Millisecond, ReorderingThreshold: 1}, fresh.Frame)
}

func TestAckFrequencyRetiredCarrierWithFreshDelivery(t *testing.T) {
	now := monotime.Now()
	rtt := utils.NewRTTStats()
	rtt.SetMaxAckDelay(25 * time.Millisecond)
	rtt.UpdateRTT(20*time.Millisecond, 0)
	h := newSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger, nil)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	sender := EnableAckFrequency(h, 2, time.Millisecond, func() protocol.ByteCount { return 1200 })
	original, _ := sendFrequencyRequest(t, h, sender, now)
	require.True(t, h.QueueProbePacketAt(protocol.Encryption1RTT, now.Add(time.Millisecond)))
	retry, _ := sendFrequencyRequest(t, h, sender, now.Add(time.Millisecond))
	witness := sendCongestionTestPacket(h, now.Add(2*time.Millisecond), protocol.Encryption1RTT, 1200)
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(original, witness), DelayTime: 20 * time.Millisecond}, protocol.Encryption1RTT, now.Add(42*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, 20*time.Millisecond, rtt.LatestRTT(), "the confirming mixed ACK uses its pre-confirmation delay bound")
	require.Equal(t, 5*time.Millisecond, rtt.MaxAckDelay())
	for range 12 {
		rtt.UpdateRTT(time.Millisecond, 0)
	}
	next, newRequest := sendFrequencyRequest(t, h, sender, now.Add(time.Second))
	require.EqualValues(t, 1, newRequest.SequenceNumber)
	require.Less(t, newRequest.RequestMaxAckDelay, 5*time.Millisecond)
	acknowledgeRecoveryPacket(t, h, protocol.Encryption1RTT, now.Add(1001*time.Millisecond), retry, original)
	require.Equal(t, 5*time.Millisecond, rtt.MaxAckDelay(), "old copies cannot confirm a new decrease")
	acknowledgeRecoveryPacket(t, h, protocol.Encryption1RTT, now.Add(1002*time.Millisecond), next)
	require.Equal(t, newRequest.RequestMaxAckDelay, rtt.MaxAckDelay())
}

func TestAckFrequencyRetiredCarrierSequenceLimit(t *testing.T) {
	now := monotime.Now()
	rtt := utils.NewRTTStats()
	rtt.SetMaxAckDelay(25 * time.Millisecond)
	rtt.UpdateRTT(20*time.Millisecond, 0)
	h := newSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger, nil)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	sender := EnableAckFrequency(h, 2, time.Millisecond, func() protocol.ByteCount { return 1200 })
	var old protocol.PacketNumber
	for range maxRetiredAckCarriers {
		pn, request := sendFrequencyRequest(t, h, sender, now)
		require.Zero(t, request.SequenceNumber)
		old = pn
		now = now.Add(time.Millisecond)
		require.True(t, h.QueueProbePacketAt(protocol.Encryption1RTT, now))
	}
	newest, next := sendFrequencyRequest(t, h, sender, now)
	require.EqualValues(t, 1, next.SequenceNumber)
	acknowledgeRecoveryPacket(t, h, protocol.Encryption1RTT, now.Add(time.Millisecond), old)
	require.Equal(t, 25*time.Millisecond, rtt.MaxAckDelay(), "replacing a full receipt set carries the old PTO bound forward")
	acknowledgeRecoveryPacket(t, h, protocol.Encryption1RTT, now.Add(2*time.Millisecond), newest)
	require.Equal(t, 5*time.Millisecond, rtt.MaxAckDelay())
}

func TestAckFrequencyRetiredCarrierPendingLocalCompletion(t *testing.T) {
	for _, ackFirst := range []bool{false, true} {
		now := monotime.Now()
		h := newLocalTestHandler(t)
		rtt := h.(*sentPacketHandler).rttStats
		rtt.SetMaxAckDelay(25 * time.Millisecond)
		rtt.UpdateRTT(20*time.Millisecond, 0)
		h.DropPackets(protocol.EncryptionInitial, now)
		h.DropPackets(protocol.EncryptionHandshake, now)
		sender := EnableAckFrequency(h, 2, time.Millisecond, func() protocol.ByteCount { return 1200 })
		f := sender.AppendRequest(now, 1200, protocol.Version1)
		pn, token := registerLocalTestPacket(t, h, now, protocol.Encryption1RTT, []Frame{f})
		h.MigratedPath(now.Add(time.Millisecond), 1200) // retires this packet before its local result
		if !ackFirst {
			require.NoError(t, h.CompleteLocalPacket(token, LocalPacketUnsubmitted, now.Add(2*time.Millisecond)))
		}
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, now.Add(3*time.Millisecond))
		require.NoError(t, err)
		if ackFirst {
			require.Equal(t, 5*time.Millisecond, rtt.MaxAckDelay())
			require.ErrorIs(t, h.CompleteLocalPacket(token, LocalPacketUnsubmitted, now.Add(4*time.Millisecond)), ErrLocalCompletionContradiction)
		} else {
			require.Equal(t, 25*time.Millisecond, rtt.MaxAckDelay())
		}
	}
}
