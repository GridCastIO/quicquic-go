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

func TestAckFrequencyPeerProofUsesLocalSendTimeAfterIdle(t *testing.T) {
	for _, tc := range []struct {
		name          string
		callbackFirst bool
	}{
		{"peer proof first", false}, {"socket callback first", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewReceivedPacketHandler(utils.DefaultLogger)
			rtt := utils.NewRTTStats()
			rtt.UpdateRTT(100*time.Millisecond, 0)
			h.EnableAckFrequency(time.Millisecond, rtt)
			require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: 25 * time.Millisecond, AckElicitingThreshold: 15}))
			packed := monotime.Now()
			h.QueueImmediateAck()
			require.NoError(t, h.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, packed, true))
			require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, packed, true))
			receipt := h.TakeAckSubmission(7)
			localSend := packed
			if tc.callbackFirst {
				localSend = packed.Add(40 * time.Millisecond)
				receipt.Uncertain(localSend)
			}
			h.AcknowledgeAckSubmission(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 7, Largest: 7}}}, packed.Add(80*time.Millisecond))
			require.Zero(t, h.GetAlarmTimeout())
			if !tc.callbackFirst {
				receipt.Uncertain(packed.Add(90 * time.Millisecond))
			}
			// At one SRTT the regular delay still applies. Just after one
			// SRTT the post-idle rule expedites the pending feedback.
			at := localSend.Add(100 * time.Millisecond)
			require.NoError(t, h.ReceivedPacket(2, protocol.ECNNon, protocol.Encryption1RTT, at, true))
			require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, at, true))
			at = at.Add(time.Millisecond)
			require.NoError(t, h.ReceivedPacket(3, protocol.ECNNon, protocol.Encryption1RTT, at, true))
			require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, at, true))
		})
	}
}

func TestAckFrequencyRegularFeedbackKeepsCarrierEligible(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	rtt := utils.NewRTTStats()
	h.EnableAckFrequency(time.Millisecond, rtt)
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}))
	now := monotime.Now()
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(2+4*i), protocol.ECNNon, protocol.Encryption1RTT, now, true))
	}
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	h.TakeAckSubmission(7).Uncertain(now)
	probeAt := now.Add(rtt.PTO(true))
	packets := []protocol.PacketNumber{1, 255, 256, 257, 258, 259, 260, 261, 262, 263}
	for i, pn := range packets {
		now = now.Add(10 * time.Millisecond)
		require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
		require.NotNil(t, ack)
		require.True(t, ack.AcksPacket(pn))
		require.False(t, h.SelectedAckSubmissionNeedsPing())
		require.Nil(t, h.TakeAckSubmission(protocol.PacketNumber(8+i)), "regular feedback must preserve the first carrier")
		require.Equal(t, probeAt, h.GetAlarmTimeout())
	}
	// The peer proves only the first report, after ten later sends. Its
	// watermark may advance through the newer range, which still needs proof.
	h.IgnorePacketsBelow(264)
	h.AcknowledgeAckSubmission(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 7, Largest: 7}}}, now)
	require.Equal(t, probeAt, h.GetAlarmTimeout())
	require.False(t, h.IsPotentiallyDuplicate(300, protocol.Encryption1RTT))
	allow, _ := h.AckRangeAdmission(300)
	require.True(t, allow, "the first report freed its covered ranges")
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, probeAt.Add(-time.Nanosecond), true))
	probe := h.GetAckFrame(protocol.Encryption1RTT, probeAt, true)
	require.NotNil(t, probe)
	require.True(t, h.SelectedAckSubmissionNeedsPing(), "an idle confirmation retry elicits proof")
	for _, pn := range packets {
		require.True(t, probe.AcksPacket(pn), "old proof must preserve packet %d", pn)
	}
	require.False(t, probe.AcksPacket(6), "submitted ranges below the confirmed watermark were retired")
	h.TakeAckSubmission(18).Complete(true, probeAt)
	require.Zero(t, h.GetAlarmTimeout())
}

func TestAckFrequencyOlderProofKeepsRegularFeedbackTime(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(100*time.Millisecond, 0)
	h.EnableAckFrequency(time.Millisecond, rtt)
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: 25 * time.Millisecond, AckElicitingThreshold: 15}))
	start := monotime.Now()
	h.QueueImmediateAck()
	require.NoError(t, h.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, start, true))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, start, true))
	h.TakeAckSubmission(7).Uncertain(start)
	require.NoError(t, h.ReceivedPacket(2, protocol.ECNNon, protocol.Encryption1RTT, start.Add(80*time.Millisecond), true))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, start.Add(105*time.Millisecond), true))
	h.AcknowledgeAckSubmission(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 7, Largest: 7}}}, start.Add(110*time.Millisecond))
	h.GetAlarmTimeout()
	// More than one SRTT since the proven carrier, but only 45 ms since
	// regular feedback. A new packet follows its negotiated deadline.
	at := start.Add(150 * time.Millisecond)
	require.NoError(t, h.ReceivedPacket(3, protocol.ECNNon, protocol.Encryption1RTT, at, true))
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, at, true))
	ack := h.GetAckFrame(protocol.Encryption1RTT, at.Add(25*time.Millisecond), true)
	require.NotNil(t, ack)
	require.True(t, ack.AcksPacket(2))
	require.True(t, ack.AcksPacket(3))
	require.False(t, h.SelectedAckSubmissionNeedsPing())
	require.NotNil(t, h.TakeAckSubmission(9))
}

func TestAckFrequencyNewArrivalKeepsEarlierProofDeadline(t *testing.T) {
	run := func(t *testing.T, requested bool) {
		h := NewReceivedPacketHandler(utils.DefaultLogger)
		rtt := utils.NewRTTStats()
		h.EnableAckFrequency(time.Millisecond, rtt)
		if requested {
			require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: 25 * time.Millisecond, AckElicitingThreshold: 15}))
		}
		start := monotime.Now()
		probeAt := start.Add(rtt.PTO(true))
		h.QueueImmediateAck()
		require.NoError(t, h.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, start, true))
		require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, start, true))
		h.TakeAckSubmission(7).Uncertain(start)
		require.NoError(t, h.ReceivedPacket(2, protocol.ECNNon, protocol.Encryption1RTT, probeAt.Add(-30*time.Millisecond), true))
		require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, probeAt.Add(-5*time.Millisecond), true))
		h.AcknowledgeAckSubmission(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 7, Largest: 7}}}, probeAt.Add(-4*time.Millisecond))
		require.Equal(t, probeAt, h.GetAlarmTimeout())

		// The new packet's 25 ms delay expires after the existing proof probe.
		require.NoError(t, h.ReceivedPacket(3, protocol.ECNNon, protocol.Encryption1RTT, probeAt.Add(-time.Millisecond), true))
		require.Equal(t, probeAt, h.GetAlarmTimeout())
		require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, probeAt.Add(-time.Nanosecond), true))
		ack := h.GetAckFrame(protocol.Encryption1RTT, probeAt, true)
		require.NotNil(t, ack)
		require.True(t, ack.AcksPacket(2))
		require.True(t, ack.AcksPacket(3))
		require.True(t, h.SelectedAckSubmissionNeedsPing())
	}
	t.Run("before first request", func(t *testing.T) { run(t, false) })
	t.Run("after first request", func(t *testing.T) { run(t, true) })
}

func TestAckFrequencyIndeterminateSocketReport(t *testing.T) {
	for _, outcome := range []string{"peer before callback", "peer after callback", "retry accepted", "retry confirmed"} {
		t.Run(outcome, func(t *testing.T) {
			h := NewReceivedPacketHandler(utils.DefaultLogger)
			rtt := utils.NewRTTStats()
			h.EnableAckFrequency(time.Millisecond, rtt)
			require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}))
			now := monotime.Now()
			for i := range protocol.MaxNumAckRanges {
				require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(2+4*i), protocol.ECNNon, protocol.Encryption1RTT, now, true))
			}
			require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
			require.False(t, h.NeedsAckSubmissionPing())
			first := h.TakeAckSubmission(7)
			require.NotNil(t, first)
			confirm := func(pn protocol.PacketNumber) {
				h.AcknowledgeAckSubmission(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}, now)
			}
			if outcome == "peer before callback" {
				confirm(7)
			}
			first.Uncertain(now)
			// This packet extends a range after the first report was packed.
			require.NoError(t, h.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, now, false))
			switch outcome {
			case "peer after callback":
				confirm(7)
			case "retry accepted", "retry confirmed":
				confirm(8)
				deadline := now.Add(rtt.PTO(true))
				require.Equal(t, deadline, h.GetAlarmTimeout())
				require.False(t, h.CanFitAppDataAck(1200, now, protocol.Version1))
				require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, deadline.Add(-time.Nanosecond), false))
				require.True(t, h.NeedsAckSubmissionPing())
				now = deadline
				require.True(t, h.CanFitAppDataAck(1200, now, protocol.Version1))
				ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
				require.NotNil(t, ack)
				require.True(t, ack.AcksPacket(1))
				for i := range protocol.MaxNumAckRanges {
					require.True(t, ack.AcksPacket(protocol.PacketNumber(2+4*i)))
				}
				require.True(t, h.NeedsAckSubmissionPing())
				retry := h.TakeAckSubmission(9)
				require.NotNil(t, retry)
				if outcome == "retry accepted" {
					retry.Complete(true, now)
				} else {
					retry.Uncertain(now)
					confirm(7) // the first carrier never contained packet 1
					require.Equal(t, now.Add(rtt.PTO(true)), h.GetAlarmTimeout())
					require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
					confirm(9)
				}
			}
			require.Zero(t, h.GetAlarmTimeout())
			require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
			require.False(t, h.NeedsAckSubmissionPing())
			require.False(t, h.IsPotentiallyDuplicate(300, protocol.Encryption1RTT))
			allow, _ := h.AckRangeAdmission(300)
			require.True(t, allow)
			require.NoError(t, h.ReceivedPacket(300, protocol.ECNNon, protocol.Encryption1RTT, now, true))
			ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
			require.NotNil(t, ack)
			if outcome == "peer before callback" || outcome == "peer after callback" {
				require.True(t, ack.AcksPacket(1), "the original carrier did not contain this late arrival")
			}
		})
	}
}

func TestAckFrequencyIndeterminateWritePreservesNegotiatedDeadline(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond, AckElicitingThreshold: 15}))
	now := monotime.Now()
	h.QueueImmediateAck()
	require.NoError(t, h.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	h.TakeAckSubmission(1).Uncertain(now)
	now = now.Add(5 * time.Millisecond)
	require.NoError(t, h.ReceivedPacket(2, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	deadline := now.Add(time.Millisecond)
	require.Equal(t, deadline, h.GetAlarmTimeout())
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, deadline.Add(-time.Nanosecond), true))
	ack := h.GetAckFrame(protocol.Encryption1RTT, deadline, true)
	require.NotNil(t, ack)
	require.True(t, ack.AcksPacket(1))
	require.True(t, ack.AcksPacket(2))
}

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
		receipt := received.TakeAckSubmission(0)
		require.NotNil(t, receipt)
		require.Nil(t, received.TakeAckSubmission(0))
		require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, false))
		allow, _ := received.AckRangeAdmission(133)
		require.False(t, allow)
		// Synthetic clocks can precede the monotonic origin. Only socket
		// disposition determines whether these ranges were submitted.
		receipt.Complete(accepted, -now)
		receipt.Complete(!accepted, now)
	}
	require.False(t, received.IsPotentiallyDuplicateOnPath(0, 133))
	allow, _ := received.AckRangeAdmission(133)
	require.True(t, allow)
	require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, true))
}

func TestAckFrequencyImmediateCarrierBeforeFullHistory(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	now := monotime.Now()
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(4+2*i), protocol.ECNNon, protocol.Encryption1RTT, now, false))
	}
	h.QueueImmediateAck()
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	for _, accepted := range []bool{false, true} {
		ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
		require.NotNil(t, ack)
		ack.Truncate(1200, protocol.Version1)
		require.True(t, ack.AcksPacket(0))
		require.True(t, ack.AcksPacket(130))
		require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
		require.Equal(t, wire.AckRange{Smallest: 0, Largest: 0}, ack.AckRanges[len(ack.AckRanges)-1])
		require.Equal(t, wire.AckRange{Smallest: 6, Largest: 6}, ack.AckRanges[len(ack.AckRanges)-2])
		h.TakeAckSubmission(0).Complete(accepted, now)
	}
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, false))
	require.True(t, h.IsPotentiallyDuplicate(0, protocol.Encryption1RTT))
}

func TestAckFrequencyImmediateCarrierJoinsLateRange(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	now := monotime.Now()
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(4+2*i), protocol.ECNNon, protocol.Encryption1RTT, now, false))
	}
	h.QueueImmediateAck()
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	// Before the writer runs, close one gap and extend the oldest live
	// range until it touches the retained one-shot carrier.
	for _, pn := range []protocol.PacketNumber{5, 3, 2, 1} {
		require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, false))
	}
	require.True(t, h.CanFitAppDataAck(150, now, protocol.Version1))
	ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges-1)
	require.Equal(t, wire.AckRange{Smallest: 0, Largest: 6}, ack.AckRanges[len(ack.AckRanges)-1])
	_, err := ack.Append(nil, protocol.Version1)
	require.NoError(t, err)
}

func TestAckFrequencyActivationReportsDisplacedRangeAfterSubmission(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	now := monotime.Now()
	for i := range protocol.MaxNumAckRanges {
		pn := protocol.PacketNumber(4 * (i + 1))
		require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, pn == 4))
	}
	h.QueueImmediateAck()
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	// The first negotiated request extends the oldest regular range. The
	// prompt one-shot ACK has room for its own carrier or that range.
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond, AckElicitingThreshold: 127}))
	require.NoError(t, h.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	var reported [257]bool
	for _, accepted := range []bool{false, true} {
		ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
		require.NotNil(t, ack)
		require.Equal(t, protocol.PacketNumber(256), ack.LargestAcked())
		require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
		for pn := range reported {
			got := ack.AcksPacket(protocol.PacketNumber(pn))
			require.Equal(t, pn == 0 || (pn >= 8 && pn%4 == 0), got, "prompt ACK, packet %d", pn)
			if accepted {
				reported[pn] = got
			}
		}
		receipt := h.TakeAckSubmission(0)
		require.NotNil(t, receipt)
		require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
		receipt.Complete(accepted, now)
	}
	// Only the successful socket write releases the second ACK, even if
	// there is no more network or application activity.
	require.Equal(t, now, h.GetAlarmTimeout())
	ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	require.Equal(t, protocol.PacketNumber(256), ack.LargestAcked())
	require.True(t, ack.AcksPacket(4))
	require.True(t, ack.AcksPacket(5))
	for pn, first := range reported {
		require.Equal(t, pn%4 == 0 || pn == 5, first || ack.AcksPacket(protocol.PacketNumber(pn)), "submitted coverage, packet %d", pn)
	}
	h.TakeAckSubmission(0).Complete(true, now)
	require.Zero(t, h.GetAlarmTimeout())
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, false))
}

func TestAckFrequencyLateNonElicitingRangeAtCapacity(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	h.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}))
	now := monotime.Now()
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(2+4*i), protocol.ECNNon, protocol.Encryption1RTT, now, true))
	}
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	receipt := h.TakeAckSubmission(0)
	require.NotNil(t, receipt)
	allow, needsEliciting := h.AckRangeAdmission(1)
	require.True(t, allow)
	require.False(t, needsEliciting)
	require.NoError(t, h.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, now, false))
	receipt.Complete(true, now)
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, false))
	allow, _ = h.AckRangeAdmission(300)
	require.True(t, allow, "a late ACK-only extension must leave room for disjoint data")
	require.NoError(t, h.ReceivedPacket(300, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	require.True(t, ack.AcksPacket(1))
	require.True(t, ack.AcksPacket(300))
}

func TestAckFrequencyNativeLateExtensionsReserveProgress(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	rtt := utils.NewRTTStats()
	h.EnableAckFrequency(time.Millisecond, rtt)
	sent, err := NewLocalSentPacketHandler(0, 1200, rtt, &utils.ConnectionStats{}, true, false, h.IgnorePacketsBelowOnPath, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	require.NoError(t, err)
	h.TrackLocalAckSubmission(sent)
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}))
	now := monotime.Now()
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(4*i+2), protocol.ECNNon, protocol.Encryption1RTT, now, true))
	}
	ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	token, err := sent.RegisterLocalPacket(PacketContext{}, now, 0, ack.LargestAcked(), nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 200)
	require.NoError(t, err)
	// Extend every range that would be retired. The last one needs either
	// an eliciting packet to prompt a new report or a gap-closing arrival.
	for i := range protocol.MaxNumAckRanges / 2 {
		pn := protocol.PacketNumber(4*i + 1)
		allow, needsEliciting := h.AckRangeAdmission(pn)
		require.True(t, allow)
		if i == protocol.MaxNumAckRanges/2-1 {
			require.True(t, needsEliciting)
			continue
		}
		require.False(t, needsEliciting)
		require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, now, false))
	}
	require.NoError(t, sent.CompleteLocalPacket(token, LocalPacketAccepted, now))
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
	allow, needsEliciting := h.AckRangeAdmission(300)
	require.True(t, allow)
	require.True(t, needsEliciting)
	require.NoError(t, h.ReceivedPacket(300, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	ack = h.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
	for i := range protocol.MaxNumAckRanges/2 - 1 {
		require.True(t, ack.AcksPacket(protocol.PacketNumber(4*i+1)))
	}
	require.True(t, ack.AcksPacket(300))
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
	require.False(t, received.IsPotentiallyDuplicateOnPath(0, 130))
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
	for pn := range protocol.PacketNumber(4) {
		ack := received.GetAckFrame(protocol.Encryption1RTT, now, true)
		require.NotNil(t, ack)
		require.True(t, ack.AcksPacket(0))
		if pn == 0 {
			continue
		}
		token, err := sent.RegisterLocalPacket(PacketContext{}, now, pn-1, ack.LargestAcked(), nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 100)
		require.NoError(t, err)
		var outcome LocalPacketOutcome
		switch pn {
		case 1:
			outcome = LocalPacketUnsubmitted
		case 2:
			outcome = LocalPacketUncertain
		case 3:
			outcome = LocalPacketAccepted
		}
		require.NoError(t, sent.CompleteLocalPacket(token, outcome, now))
	}
	require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, true))
	require.NoError(t, received.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, true), "ordinary pre-request timing resumes")
}

func TestAckFrequencyFreshFeedbackAroundPeerConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		proofFirst   bool
		wantAfterPTO time.Duration
	}{
		{"proof before arrival", true, 0},
		{"arrival before proof", false, 23 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewReceivedPacketHandler(utils.DefaultLogger)
			rtt := utils.NewRTTStats()
			h.EnableAckFrequency(time.Millisecond, rtt)
			require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: 25 * time.Millisecond, AckElicitingThreshold: 15}))
			start := monotime.Now()
			pto := start.Add(rtt.PTO(true))
			h.QueueImmediateAck()
			receive := func(pn protocol.PacketNumber, at monotime.Time) {
				t.Helper()
				require.NoError(t, h.ReceivedPacket(pn, protocol.ECNNon, protocol.Encryption1RTT, at, true))
			}
			selectAck := func(at monotime.Time) *wire.AckFrame { return h.GetAckFrame(protocol.Encryption1RTT, at, true) }
			receive(1, start)
			carrier := selectAck(start)
			require.NotNil(t, carrier)
			require.Equal(t, []wire.AckRange{{Smallest: 1, Largest: 1}}, carrier.AckRanges)
			h.TakeAckSubmission(7).Uncertain(start)
			receive(4, pto.Add(-30*time.Millisecond))
			ordinary := selectAck(pto.Add(-5 * time.Millisecond))
			require.NotNil(t, ordinary)
			require.True(t, ordinary.AcksPacket(4))
			require.Nil(t, h.TakeAckSubmission(8))

			arrival := pto.Add(-2 * time.Millisecond)
			regularDeadline := arrival.Add(25 * time.Millisecond)
			confirm := func(at monotime.Time) {
				t.Helper()
				require.True(t, h.AcknowledgeAckSubmission(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 7, Largest: 7}}}, at))
				// Exercise a cumulative watermark beyond packet 4. Only packet 1
				// was covered by carrier 7, so packet 4 must survive settlement.
				h.IgnorePacketsBelow(5)
				h.GetAlarmTimeout() // settle the old receipt before processing the next event
			}
			if tc.proofFirst {
				confirm(arrival.Add(-time.Nanosecond))
			}
			receive(5, arrival)
			if !tc.proofFirst {
				confirm(arrival.Add(time.Nanosecond))
			}
			due := h.GetAlarmTimeout()
			require.Equal(t, tc.wantAfterPTO, due.Sub(pto))
			require.Nil(t, selectAck(pto.Add(-time.Nanosecond)))
			if due.After(pto) {
				require.Nil(t, selectAck(pto))
				require.Nil(t, selectAck(due.Add(-time.Nanosecond)))
			}
			ack := selectAck(due)
			require.NotNil(t, ack)
			require.Equal(t, []wire.AckRange{{Smallest: 4, Largest: 5}}, ack.AckRanges)
			ping := h.SelectedAckSubmissionNeedsPing()
			require.Equal(t, tc.proofFirst, ping)
			t.Logf("PTO %s, fresh deadline %s, follow-up selected %s, PING %t", pto.Sub(start), regularDeadline.Sub(start), due.Sub(start), ping)
			h.TakeAckSubmission(9).Complete(true, due)
			require.Zero(t, h.GetAlarmTimeout())
			require.Nil(t, selectAck(regularDeadline))
		})
	}
}

func TestAckFrequencySizeRefusalKeepsFreshDeadline(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	rtt := utils.NewRTTStats()
	h.EnableAckFrequency(time.Millisecond, rtt)
	require.NoError(t, h.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond, AckElicitingThreshold: 15}))
	start := monotime.Now()
	h.QueueImmediateAck()
	require.NoError(t, h.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, start, true))
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, start, true))
	publishTestSizeRefusal(h.TakeAckSubmission(0), start)
	require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, start, true))
	refusedAt := start.Add(time.Millisecond)
	publishTestSizeRefusal(h.TakeAckSubmission(1), refusedAt)
	require.Equal(t, refusedAt.Add(rtt.PTO(true)), h.GetAlarmTimeout())
	arrival := start.Add(5 * time.Millisecond)
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, arrival, false))
	require.NoError(t, h.ReceivedPacket(2, protocol.ECNNon, protocol.Encryption1RTT, arrival, true))
	deadline := arrival.Add(time.Millisecond)
	require.Equal(t, deadline, h.GetAlarmTimeout())
	require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, deadline.Add(-time.Nanosecond), false))
	ack := h.GetAckFrame(protocol.Encryption1RTT, deadline, true)
	require.NotNil(t, ack)
	require.True(t, ack.AcksPacket(1))
	require.True(t, ack.AcksPacket(2))
	require.False(t, h.SelectedAckSubmissionNeedsPing())
	h.TakeAckSubmission(2).Complete(true, deadline)
	require.Zero(t, h.GetAlarmTimeout())
}

func TestAckFrequencyRefusedCoverageDisplacedDuringWait(t *testing.T) {
	h := NewReceivedPacketHandler(utils.DefaultLogger)
	rtt := utils.NewRTTStats()
	h.EnableAckFrequency(time.Millisecond, rtt)
	start := monotime.Now()
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(4+2*i), protocol.ECNNon, protocol.Encryption1RTT, start, false))
	}
	h.QueueImmediateAck()
	require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, start, true))
	require.NoError(t, h.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, start, false))
	selectAck := func(at monotime.Time) *wire.AckFrame {
		ack := h.GetAckFrame(protocol.Encryption1RTT, at, true)
		require.NotNil(t, ack)
		return ack
	}
	for pn := range protocol.PacketNumber(2) {
		ack := selectAck(start)
		require.True(t, ack.AcksPacket(0) && ack.AcksPacket(4))
		publishTestSizeRefusal(h.TakeAckSubmission(pn), start)
	}
	require.Equal(t, start.Add(rtt.PTO(true)), h.GetAlarmTimeout())
	at := start.Add(time.Millisecond)
	require.NoError(t, h.ReceivedPacket(200, protocol.ECNNon, protocol.Encryption1RTT, at, true))
	at = h.GetAlarmTimeout()
	ack := selectAck(at)
	require.True(t, ack.AcksPacket(200) && ack.AcksPacket(0))
	require.False(t, ack.AcksPacket(4))
	h.TakeAckSubmission(2).Complete(true, at)
	for _, accepted := range []bool{false, true} {
		ack := selectAck(at)
		for pn := protocol.PacketNumber(4); pn <= 6; pn++ {
			require.True(t, ack.AcksPacket(pn))
		}
		receipt := h.TakeAckSubmission(3)
		require.NotNil(t, receipt)
		receipt.Complete(accepted, at)
	}
	require.Zero(t, h.GetAlarmTimeout())
}

func TestAckFrequencyPeerProofOfUnsubmittedCarrier(t *testing.T) {
	for _, outcome := range []string{"size refusal", "discard"} {
		t.Run(outcome, func(t *testing.T) {
			for _, proofFirst := range []bool{true, false} {
				h := NewReceivedPacketHandler(utils.DefaultLogger)
				rtt := utils.NewRTTStats()
				h.EnableAckFrequency(time.Millisecond, rtt)
				now := monotime.Now()
				h.QueueImmediateAck()
				require.NoError(t, h.ReceivedPacket(4, protocol.ECNNon, protocol.Encryption1RTT, now, true))
				require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
				publishTestSizeRefusal(h.TakeAckSubmission(1), now)
				require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
				receipt := h.TakeAckSubmission(2)
				proof := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 2, Largest: 2}}}
				if proofFirst {
					require.True(t, h.AcknowledgeAckSubmission(proof, now))
				}
				if outcome == "discard" {
					receipt.Discarded(now)
				} else {
					publishTestSizeRefusal(receipt, now)
				}
				require.False(t, h.AcknowledgeAckSubmission(proof, now))
				if outcome == "discard" {
					ack := h.GetAckFrame(protocol.Encryption1RTT, now, true)
					require.NotNil(t, ack)
					require.True(t, ack.AcksPacket(4))
					next := h.TakeAckSubmission(3)
					require.NotNil(t, next)
					publishTestSizeRefusal(next, now)
				}
				deadline := now.Add(rtt.PTO(true))
				require.Equal(t, deadline, h.GetAlarmTimeout())
				ack := h.GetAckFrame(protocol.Encryption1RTT, deadline, true)
				require.NotNil(t, ack)
				require.True(t, ack.AcksPacket(4))
			}
		})
	}
}

func publishTestSizeRefusal(receipt *AckSubmission, at monotime.Time) {
	receipt.RecordSizeRefusal(at)
	receipt.PublishSizeRefusal()
}
