package ackhandler

import (
	"slices"
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

// AddPath models a test path on the same socket as the root.
func (h *sentPacketHandler) AddPath(id protocol.PathID, size protocol.ByteCount) error {
	return h.AddPathWithRTT(id, size, utils.NewRTTStats(), h.enableECN)
}

func TestSentPathIndependentLoss(t *testing.T) {
	h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
	now := monotime.Time(time.Second)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	require.NoError(t, h.AddPath(17, 1200))
	var zero, other packetTracker
	for pn := range protocol.PacketNumber(4) {
		h.SentPacketWithContext(PacketContext{}, now, pn, protocol.InvalidPacketNumber, nil, []Frame{zero.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
		h.SentPacketWithContext(PacketContext{PathID: 17, TupleGeneration: 2}, now, pn, protocol.InvalidPacketNumber, nil, []Frame{other.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}
	receipt, err := h.ReceivedAck(&wire.AckFrame{HasPathID: true, PathID: 17, AckRanges: ackRanges(3)}, protocol.Encryption1RTT, now.Add(100*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, protocol.PathID(17), receipt.PathID)
	require.Equal(t, []protocol.PacketNumber{0}, other.Lost)
	require.Equal(t, []protocol.PacketNumber{3}, other.Acked)
	require.Empty(t, zero.Lost)
	require.Empty(t, zero.Acked)
	require.EqualValues(t, 4800, h.bytesInFlight)
	require.EqualValues(t, 38400, h.congestion.GetCongestionWindow())
}

func TestSentPathClearProbeCreditKeepsBackoff(t *testing.T) {
	h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger).(*sentPacketHandler)
	now := monotime.Time(time.Second)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	require.NoError(t, h.AddPath(17, 1200))
	path := h.path(17)
	var tracker packetTracker
	for range 2 {
		pn := path.PopPacketNumber(protocol.Encryption1RTT)
		h.SentPacketWithContext(PacketContext{PathID: 17}, now, pn, protocol.InvalidPacketNumber, nil, []Frame{tracker.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}
	expire := func() {
		t.Helper()
		outcome, err := h.OnLossDetectionTimeout(path.alarm.Time)
		require.NoError(t, err)
		require.True(t, outcome.PTO)
		require.Equal(t, protocol.PathID(17), outcome.PathID)
	}

	expire()
	require.Equal(t, SendPTOAppData, path.SendMode(now))
	require.EqualValues(t, 1, path.ptoCount)
	alarm := path.alarm

	path.ClearProbeCredit()
	require.Equal(t, SendAny, path.SendMode(now), "the owed probes are gone")
	require.EqualValues(t, 1, path.ptoCount, "the backoff stays")
	require.Equal(t, alarm, path.alarm)
	require.False(t, alarm.Time.IsZero())

	expire()
	require.Equal(t, SendPTOAppData, path.SendMode(now), "and a later PTO requests new ones")
	require.EqualValues(t, 2, path.ptoCount)
	require.Equal(t, 2, path.numProbesToSend)
}

func TestSentPathAckedTupleFact(t *testing.T) {
	h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger).(*sentPacketHandler)
	now := monotime.Time(time.Second)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	ctx := PacketContext{TupleGeneration: 2}
	send := func(pn protocol.PacketNumber, frames []Frame, mtuProbe, pathProbe bool) {
		h.SentPacketWithContext(ctx, now, pn, protocol.InvalidPacketNumber, nil, frames, protocol.Encryption1RTT, protocol.ECNNon, 1200, mtuProbe, pathProbe)
	}
	ack := func(pn protocol.PacketNumber) {
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}, protocol.Encryption1RTT, now)
		require.NoError(t, err)
	}

	send(0, []Frame{{Frame: &wire.PingFrame{}}}, false, false)
	ack(0)
	_, live := h.TakeAckedTuple()
	require.False(t, live, "without path policy, an ordinary connection keeps no fact")

	h.EnablePathPolicy()
	send(1, []Frame{{Frame: &wire.PingFrame{}}}, true, false)
	ack(1)
	tuple, live := h.TakeAckedTuple()
	require.True(t, live, "a PMTU probe is ACK-eliciting traffic on the current tuple")
	require.Equal(t, uint64(2), tuple)
	_, live = h.TakeAckedTuple()
	require.False(t, live, "the fact is taken once")

	send(2, []Frame{{Frame: &wire.PingFrame{}}}, false, true)
	ack(2)
	_, live = h.TakeAckedTuple()
	require.False(t, live, "a path validation packet can be probing another tuple")
}

func TestSentPathLocalCompletion(t *testing.T) {
	handler, err := NewLocalSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	require.NoError(t, err)
	h := handler.(*sentPacketHandler)
	now := monotime.Time(time.Second)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	require.NoError(t, h.AddPath(17, 1200))
	path := h.RecoveryOnPath(17)
	pn := path.PopPacketNumber(protocol.Encryption1RTT)
	var tracker packetTracker
	token, err := h.RegisterLocalPacket(PacketContext{PathID: 17, TupleGeneration: 3}, now, pn, protocol.InvalidPacketNumber, nil, []Frame{tracker.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200)
	require.NoError(t, err)
	require.True(t, h.GetLossDetectionTimeout().IsZero(), "pending registration cannot arm network PTO")
	require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(time.Millisecond)))
	require.False(t, h.GetLossDetectionTimeout().IsZero())
	_, err = h.ReceivedAck(&wire.AckFrame{HasPathID: true, PathID: 17, AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, now.Add(20*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, []protocol.PacketNumber{pn}, tracker.Acked)
	require.Error(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now.Add(30*time.Millisecond)))
	h.CloseLocal(now.Add(time.Second))
	require.Equal(t, SendNone, path.SendMode(now.Add(time.Second)))
}

func newSentPathFixture(t *testing.T) *sentPacketHandler {
	t.Helper()
	h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
	now := monotime.Time(time.Second)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	require.NoError(t, h.AddPath(17, 1200))
	return h
}

func sendOnRecoveryPath(h *sentPacketHandler, id protocol.PathID, now monotime.Time, frames []Frame) protocol.PacketNumber {
	pn := h.RecoveryOnPath(id).PopPacketNumber(protocol.Encryption1RTT)
	h.SentPacketWithContext(PacketContext{PathID: id, TupleGeneration: 2}, now, pn, protocol.InvalidPacketNumber, nil, frames, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	return pn
}

func ackOnRecoveryPath(t *testing.T, h *sentPacketHandler, id protocol.PathID, now monotime.Time, pns ...protocol.PacketNumber) {
	t.Helper()
	_, err := h.ReceivedAck(&wire.AckFrame{HasPathID: true, PathID: id, AckRanges: ackRanges(slices.Clone(pns)...)}, protocol.Encryption1RTT, now)
	require.NoError(t, err)
}

func TestSentPathIndependentPTO(t *testing.T) {
	h := newSentPathFixture(t)
	now := monotime.Time(time.Second)
	zero := sendOnRecoveryPath(h, 0, now, []Frame{{Frame: &wire.PingFrame{}}})
	sendOnRecoveryPath(h, 17, now.Add(5*time.Millisecond), []Frame{{Frame: &wire.PingFrame{}}})
	first := h.GetLossDetectionTimeout()
	outcome, err := h.OnLossDetectionTimeout(first)
	require.NoError(t, err)
	require.True(t, outcome.PTO)
	require.Zero(t, outcome.PathID)
	next := h.GetLossDetectionTimeout()
	require.Equal(t, first.Add(5*time.Millisecond), next)
	outcome, err = h.OnLossDetectionTimeout(next)
	require.NoError(t, err)
	require.True(t, outcome.PTO)
	require.Equal(t, protocol.PathID(17), outcome.PathID)
	ackOnRecoveryPath(t, h, 0, next.Add(time.Millisecond), zero)
	require.Equal(t, SendPTOAppData, h.RecoveryOnPath(17).SendMode(next))
	require.False(t, h.GetLossDetectionTimeout().IsZero(), "ACK on zero cannot cancel the other path's PTO")
}

func TestSentPathUndoAndAdaptiveIsolation(t *testing.T) {
	h := newSentPathFixture(t)
	// The cross-path ACKs below require matching packet numbers without skips.
	h.appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	h.path(17).appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	now := monotime.Time(time.Second)
	var zero, other packetTracker
	var pns []protocol.PacketNumber
	for pn := range protocol.PacketNumber(5) {
		sendOnRecoveryPath(h, 0, now.Add(time.Duration(pn)*time.Millisecond), []Frame{zero.NewPingFrame(pn)})
		pns = append(pns, sendOnRecoveryPath(h, 17, now.Add(time.Duration(pn)*time.Millisecond), []Frame{other.NewPingFrame(pn)}))
	}
	ackOnRecoveryPath(t, h, 17, now.Add(100*time.Millisecond), pns[4])
	otherOwner := h.path(17)
	require.EqualValues(t, 26880, otherOwner.congestion.GetCongestionWindow())
	ackOnRecoveryPath(t, h, 17, now.Add(105*time.Millisecond), pns...)
	require.EqualValues(t, 38400, otherOwner.congestion.GetCongestionWindow(), "only the proven path restores its cutback")
	require.EqualValues(t, 38400, h.congestion.GetCongestionWindow())
	ackOnRecoveryPath(t, h, 0, now.Add(106*time.Millisecond), pns[4])
	require.Equal(t, pns[:2], zero.Lost, "proof on 17 cannot train zero's adaptive threshold")
	var fresh []protocol.PacketNumber
	for range 5 {
		next, _ := h.RecoveryOnPath(17).PeekPacketNumber(protocol.Encryption1RTT)
		fresh = append(fresh, sendOnRecoveryPath(h, 17, now.Add(110*time.Millisecond), []Frame{other.NewPingFrame(next)}))
	}
	ackOnRecoveryPath(t, h, 17, now.Add(210*time.Millisecond), fresh[4])
	require.Len(t, other.Lost, 2, "fresh packet-distance loss is suppressed on the trained path")
	require.False(t, otherOwner.PathLossDetectionTimeout(17).IsZero())
}

func TestSentPathAggregateCapacity(t *testing.T) {
	h := newSentPathFixture(t)
	now := monotime.Time(time.Second)
	h.appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	h.path(17).appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	// Both paths individually remain below their history and congestion limits.
	for n := range protocol.MaxTrackedSentPackets {
		id := protocol.PathID(0)
		if n%2 != 0 {
			id = 17
		}
		pn := h.RecoveryOnPath(id).PopPacketNumber(protocol.Encryption1RTT)
		h.SentPacketWithContext(PacketContext{PathID: id}, now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1, false, false)
	}
	require.Equal(t, SendNone, h.SendMode(now))
	require.Equal(t, SendNone, h.RecoveryOnPath(17).SendMode(now))
	require.False(t, h.CanSendPathProbe())
	require.False(t, h.RecoveryOnPath(17).CanSendPathProbe())
	require.Equal(t, protocol.MaxTrackedSentPackets, h.numTrackedPackets())
}

func TestSentPathACKCarrierPruning(t *testing.T) {
	h := newSentPathFixture(t)
	received := NewReceivedPacketHandler(utils.DefaultLogger)
	require.NoError(t, received.AddPath(17))
	now := monotime.Time(time.Second)
	for _, id := range []protocol.PathID{0, 17} {
		require.NoError(t, received.ReceivedPacketOnPath(id, 9, protocol.ECNNon, now, true))
	}
	h.ignorePacketsBelow = received.IgnorePacketsBelowOnPath
	h.path(17).ignorePacketsBelow = received.IgnorePacketsBelowOnPath
	pn := sendOnRecoveryPath(h, 17, now, []Frame{
		{Frame: &wire.AckFrame{AckRanges: ackRanges(9)}},
		{Frame: &wire.AckFrame{HasPathID: true, PathID: 17, AckRanges: ackRanges(9)}},
		{Frame: &wire.PingFrame{}},
	})
	ackOnRecoveryPath(t, h, 17, now.Add(time.Millisecond), pn)
	require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, false))
	require.Nil(t, received.GetPathAckFrame(17, now, false))
}

func TestSentPathAdmissionAndUnsupportedModes(t *testing.T) {
	h := newSentPathFixture(t)
	require.Error(t, h.AddPath(17, 1200))
	require.Error(t, h.AddPath(18, 1200))
	require.Nil(t, h.RecoveryOnPath(99))
	_, err := h.ReceivedAck(&wire.AckFrame{HasPathID: true, PathID: 99, AckRanges: ackRanges(0)}, protocol.Encryption1RTT, monotime.Time(time.Second))
	require.Error(t, err)
	require.Panics(t, func() { EnableBBR(h, 1200, func() protocol.ByteCount { return 0 }) })
	require.Panics(t, func() { EnableBBR(h.RecoveryOnPath(17), 1200, func() protocol.ByteCount { return 0 }) })
	for _, level := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake, protocol.Encryption0RTT} {
		require.Panics(t, func() {
			h.SentPacketWithContext(PacketContext{PathID: 17}, monotime.Time(time.Second), 0, protocol.InvalidPacketNumber, nil, nil, level, protocol.ECNNon, 1200, false, false)
		})
	}
	require.Zero(t, h.connStats.BytesSent.Load())
	fresh := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
	require.Error(t, fresh.AddPath(17, 1200), "handshake spaces remain unique before confirmation")
}

func TestSentPathIndependentPacing(t *testing.T) {
	h := newSentPathFixture(t)
	now := monotime.Time(time.Second)
	for range 32 {
		sendOnRecoveryPath(h, 0, now, []Frame{{Frame: &wire.PingFrame{}}})
	}
	require.NotEqual(t, SendAny, h.SendMode(now))
	require.Equal(t, SendAny, h.RecoveryOnPath(17).SendMode(now))
	require.True(t, h.TimeUntilSend().After(now))
	require.True(t, h.RecoveryOnPath(17).TimeUntilSend().IsZero())
}

func TestSentPathRetainedGenerationCarrier(t *testing.T) {
	h := newSentPathFixture(t)
	received := NewReceivedPacketHandler(utils.DefaultLogger)
	now := monotime.Time(time.Second)
	require.NoError(t, received.ReceivedPacketOnPath(0, 9, protocol.ECNNon, now, true))
	h.path(17).ignorePacketsBelow = received.IgnorePacketsBelowOnPath
	pn := sendOnRecoveryPath(h, 17, now, []Frame{{Frame: &wire.AckFrame{AckRanges: ackRanges(9)}}, {Frame: &wire.PingFrame{}}})
	sendOnRecoveryPath(h, 0, now, []Frame{{Frame: &wire.PingFrame{}}})
	h.RecoveryOnPath(17).MigratedPath(now.Add(time.Millisecond), 1200)
	// The old tuple's carrier receipt still belongs to path 17. It can prune
	// zero's receive watermark, but cannot ACK zero's same-number transmission.
	ackOnRecoveryPath(t, h, 17, now.Add(2*time.Millisecond), pn)
	require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, false))
	require.EqualValues(t, 1200, h.bytesInFlight)
	require.EqualValues(t, 38400, h.congestion.GetCongestionWindow())
	require.Equal(t, utils.DefaultInitialRTT, h.path(17).rttStats.SmoothedRTT(), "old generation ACK cannot sample the replacement tuple")
}

func TestSentPathSkipCapacity(t *testing.T) {
	h := newSentPathFixture(t)
	now := monotime.Time(time.Second)
	h.appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	h.path(17).appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	for n := range protocol.MaxTrackedSentPackets - 1 {
		id := protocol.PathID(0)
		if n%2 != 0 {
			id = 17
		}
		pn := h.RecoveryOnPath(id).PopPacketNumber(protocol.Encryption1RTT)
		h.SentPacketWithContext(PacketContext{PathID: id}, now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1, false, false)
	}
	next := h.appDataPackets.pns.Peek()
	h.appDataPackets.pns = &skippingPacketNumberGenerator{next: next, nextToSkip: next, period: 1, maxPeriod: 2}
	require.Equal(t, SendNone, h.SendMode(now), "one remaining slot cannot hold both the skip marker and packet")
	require.False(t, h.CanSendPathProbe())
}

func TestSentPathAdmissionPreservesExistingFlight(t *testing.T) {
	h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
	now := monotime.Time(time.Second)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	var tracked packetTracker
	pn := h.PopPacketNumber(protocol.Encryption1RTT)
	h.SentPacketWithContext(PacketContext{}, now, pn, protocol.InvalidPacketNumber, nil, []Frame{tracked.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	deadline := h.GetLossDetectionTimeout()
	require.NoError(t, h.AddPath(17, 1200))
	require.Equal(t, deadline, h.GetLossDetectionTimeout())
	ackOnRecoveryPath(t, h, 0, now.Add(10*time.Millisecond), pn)
	require.Equal(t, []protocol.PacketNumber{pn}, tracked.Acked)
	require.Zero(t, h.bytesInFlight)
	require.Equal(t, SendAny, h.RecoveryOnPath(17).SendMode(now))
}

func TestSentPathLocalECNEvidence(t *testing.T) {
	handler, err := NewLocalSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, true, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	require.NoError(t, err)
	h := handler.(*sentPacketHandler)
	now := monotime.Time(time.Second)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	require.NoError(t, h.AddPath(1, 1200))
	path := h.RecoveryOnPath(1)

	ecn := path.ECNMode(true)
	require.Equal(t, protocol.ECT0, ecn, "a path validates ECN of its own")
	pn := path.PopPacketNumber(protocol.Encryption1RTT)
	var tracker packetTracker
	token, err := h.RegisterLocalPacket(PacketContext{PathID: 1}, now, pn, protocol.InvalidPacketNumber, nil, []Frame{tracker.NewPingFrame(pn)}, protocol.Encryption1RTT, ecn, 1200)
	require.NoError(t, err, "the mark registers on the path that chose it")
	require.NoError(t, h.CompleteLocalPacket(token, LocalPacketAccepted, now))
	_, err = h.ReceivedAck(&wire.AckFrame{HasPathID: true, PathID: 1, ECT0: 1, AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, now.Add(time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, protocol.ECT0, h.ECNMode(true), "the root's evidence is unaffected")
}

func TestSentPathReplacement(t *testing.T) {
	h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
	now0 := monotime.Time(time.Second)
	h.DropPackets(protocol.EncryptionInitial, now0)
	h.DropPackets(protocol.EncryptionHandshake, now0)
	require.NoError(t, h.AddPath(17, 1200))
	require.Error(t, h.AddPath(18, 1200), "both live slots are charged")
	h.RetirePath(17)
	require.Error(t, h.AddPath(17, 1200), "an ID is never reused")
	require.NoError(t, h.AddPath(18, 1200))
	require.True(t, h.PathQuiescent(17))
	h.RetirePath(18)
	require.NoError(t, h.AddPath(19, 1200))
	h.RetirePath(19)
	require.NoError(t, h.AddPath(20, 1200))
	h.RetirePath(20)
	require.Error(t, h.AddPath(21, 1200), "four nonzero contexts is the ceiling")

	h.RemovePath(17)
	require.Nil(t, h.RecoveryOnPath(17))
	ack := func(id protocol.PathID) *wire.AckFrame {
		return &wire.AckFrame{HasPathID: true, PathID: id, AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}}
	}
	_, err := h.ReceivedAck(ack(17), protocol.Encryption1RTT, monotime.Now())
	require.NoError(t, err, "a reclaimed ID is ignored")
	_, err = h.ReceivedAck(ack(5), protocol.Encryption1RTT, monotime.Now())
	require.NoError(t, err, "as is a skipped lower ID, since the two can't be told apart")
	_, err = h.ReceivedAck(ack(21), protocol.Encryption1RTT, monotime.Now())
	require.Error(t, err, "an ID above the admitted range keeps its violation")

	// A retired path zero's span would otherwise charge every survivor's ceiling.
	// An unacknowledged ACK-only entry holds the span open once the rest is drained.
	h.SentPacketWithContext(PacketContext{}, now0, 0, 0, nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
	h.SentPacketWithContext(PacketContext{}, now0, 1, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	require.True(t, h.QueueProbePacketAt(protocol.Encryption1RTT, now0))
	require.NotZero(t, h.appDataPackets.history.Len())
	h.RemovePath(0)
	require.Zero(t, h.appDataPackets.history.Len())
	require.NotEqual(t, protocol.InvalidPacketNumber, h.appDataPackets.history.highestPacketNumber)
	require.NotEqual(t, SendNone, h.SendMode(now0), "the next packet number is still measured")

	received := NewReceivedPacketHandler(utils.DefaultLogger)
	require.NoError(t, received.AddPath(17))
	require.NoError(t, received.AddPath(18))
	for _, id := range []protocol.PathID{17, 18} {
		require.NoError(t, received.ReceivedPacketOnPath(id, 0, protocol.ECNNon, now0, true))
		require.NoError(t, received.ReceivedPacketOnPath(id, 1, protocol.ECNNon, now0, true))
	}
	first, _ := received.AppendPathAckFrames(nil, 1000, now0, false, protocol.Version1, AckCarriage{}, 0)
	require.Len(t, first, 1, "one PATH_ACK per carrier")
	second, _ := received.AppendPathAckFrames(nil, 1000, now0, false, protocol.Version1, AckCarriage{}, 0)
	require.Len(t, second, 1, "and the other waits for the next")
	require.NotEqual(t, first[0].Frame.(*wire.AckFrame).PathID, second[0].Frame.(*wire.AckFrame).PathID)
}

// TestSentPathTupleECN restarts validation for a new tuple. Cumulative counts persist,
// because the peer's do, while testing length and mangling count from the cutover.
func TestSentPathTupleECN(t *testing.T) {
	newCapable := func(t *testing.T) *ecnTracker {
		e := newECNTracker(utils.DefaultLogger, nil)
		require.Equal(t, protocol.ECT0, e.Mode())
		for pn := range protocol.PacketNumber(numECNTestingPackets) {
			e.SentPacket(pn, protocol.ECT0)
		}
		require.False(t, e.handleCounts(10, 0, true, 10, 0, 0))
		require.Equal(t, ecnStateCapable, e.state)
		for pn := protocol.PacketNumber(numECNTestingPackets); pn < 40; pn++ {
			e.SentPacket(pn, protocol.ECT0)
		}
		return e
	}
	t.Run("a whole testing run after substantial old traffic", func(t *testing.T) {
		e := newCapable(t)
		e.restartTuple()
		require.Equal(t, int64(40), e.numSentECT0, "cumulative counts persist")
		require.Equal(t, protocol.ECT0, e.Mode())
		for pn := protocol.PacketNumber(40); pn < 40+numECNTestingPackets-1; pn++ {
			e.SentPacket(pn, protocol.ECT0)
			require.Equal(t, ecnStateTesting, e.state)
		}
		e.SentPacket(40+numECNTestingPackets-1, protocol.ECT0)
		require.Equal(t, ecnStateUnknown, e.state)
	})
	t.Run("mangling counts from the cutover", func(t *testing.T) {
		e := newCapable(t)
		e.restartTuple()
		require.Equal(t, protocol.ECT0, e.Mode())
		for pn := protocol.PacketNumber(40); pn < 40+numECNTestingPackets; pn++ {
			e.SentPacket(pn, protocol.ECT0)
		}
		require.False(t, e.handleCounts(numECNTestingPackets, 0, true, 10, 0, numECNTestingPackets))
		require.Equal(t, ecnStateFailed, e.state, "every testing packet came back CE")
	})
	t.Run("mixed feedback certifies early, and the next ACK corrects a bleaching tuple", func(t *testing.T) {
		e := newCapable(t)
		e.restartTuple()
		require.Equal(t, protocol.ECT0, e.Mode())
		e.SentPacket(40, protocol.ECT0)
		e.SentPacket(41, protocol.ECT0)
		require.False(t, e.handleCounts(1, 0, true, 11, 0, 0), "an old packet's count raised this")
		require.Equal(t, ecnStateCapable, e.state)
		require.False(t, e.handleCounts(1, 0, false, 11, 0, 0))
		require.Equal(t, ecnStateFailed, e.state)
		require.Equal(t, protocol.ECNNon, e.Mode())
	})
	t.Run("a failure stays failed", func(t *testing.T) {
		e := newCapable(t)
		e.state = ecnStateFailed
		e.restartTuple()
		require.Equal(t, ecnStateFailed, e.state)
		require.Equal(t, protocol.ECNNon, e.Mode())
	})
}

func TestRenoECNMixedPathProbeACKAfterTupleRestart(t *testing.T) {
	h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, true, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
	now := monotime.Time(time.Second)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	const pathID protocol.PathID = 17
	require.NoError(t, h.AddPath(pathID, 1200))
	target := h.path(pathID)
	carrierECN, targetECN := h.ecnTracker.(*ecnTracker), target.ecnTracker.(*ecnTracker)

	var carrierPNs [3]protocol.PacketNumber
	for i := range carrierPNs {
		carrierPNs[i] = sendMarkedPathPacket(h, 0, now, pingFrame)
	}
	ecnPathAck(t, h, 0, 0, now.Add(time.Millisecond), 3, 0, carrierPNs[:]...)
	oldPN := sendMarkedPathPacket(h, pathID, now, pingFrame)
	ecnPathAck(t, h, pathID, pathID, now.Add(time.Millisecond), 1, 0, oldPN)
	require.Equal(t, ecnStateCapable, targetECN.state)

	now = now.Add(2 * time.Millisecond)
	target.MigratedPath(now, 1200)
	target.SetPathECN(PathECN{Capable: true, RestartValidation: true})
	require.EqualValues(t, 1, targetECN.numAckedECT0)
	const level = protocol.Encryption1RTT
	newTuple := PacketContext{PathID: pathID, TupleGeneration: 1}
	data := target.PopPacketNumber(level)
	require.Greater(t, data, oldPN)
	h.SentPacketWithContext(newTuple, now, data, protocol.InvalidPacketNumber, nil, []Frame{pingFrame(data)}, level, target.ECNMode(true), 1200, false, false)
	probe := target.PopPacketNumber(level)
	h.SentPacketWithContext(newTuple, now, probe, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PathChallengeFrame{}}}, level, protocol.ECNNon, 1200, false, true)
	ecnPathAck(t, h, pathID, 0, now.Add(time.Millisecond), 2, 0, data, probe)

	require.Equal(t, ecnStateCapable, targetECN.state)
	require.EqualValues(t, 2, targetECN.numAckedECT0)
	require.Equal(t, protocol.ECT0, target.ECNMode(true))
	require.Equal(t, ecnStateCapable, carrierECN.state)
	require.EqualValues(t, 3, carrierECN.numAckedECT0)
}

// A turn may take a path's span to exactly its strict share, not past it, and no
// turn runs once the oldest outstanding ack-eliciting record is older than one PTO.
// Both reads leave recovery unchanged.
func TestAckTurnRoom(t *testing.T) {
	require.Equal(t, 4999, ackTurnShare)
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(10*time.Millisecond, 0)
	h := NewSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
	start := monotime.Now()
	ping := func(pn protocol.PacketNumber) {
		h.SentPacket(start, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 30, false, false)
	}
	require.True(t, h.AckTurnRoom(start), "an empty history reserves one record")
	require.True(t, h.OnlyPingsOutstanding(), "nothing outstanding")
	for pn := range protocol.PacketNumber(ackTurnShare - 1) {
		ping(pn)
	}
	require.True(t, h.AckTurnRoom(start), "the turn takes the span to exactly 4,999")
	ping(ackTurnShare - 1)
	require.False(t, h.AckTurnRoom(start), "the turn would take the span past 4,999")
	require.True(t, h.OnlyPingsOutstanding())
	require.Equal(t, ackTurnShare, h.appDataPackets.history.Len(), "the reads change nothing")

	fresh := NewSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
	fresh.SentPacket(start, 0, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 30, false, false)
	pto := rtt.PTO(true)
	require.True(t, fresh.AckTurnRoom(start.Add(pto)), "a record exactly one PTO old leaves room")
	require.False(t, fresh.AckTurnRoom(start.Add(pto+1)), "an older one pins the path's front")
	fresh.SentPacket(start, 1, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.MaxDataFrame{MaximumData: 1}}}, protocol.Encryption1RTT, protocol.ECNNon, 30, false, false)
	require.False(t, fresh.OnlyPingsOutstanding(), "any other frame fails it")
}
