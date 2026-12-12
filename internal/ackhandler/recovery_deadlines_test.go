package ackhandler

import (
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/testutils/events"
	"github.com/stretchr/testify/require"
)

func TestSentPacketHandlerRecoveryDeadlines(t *testing.T) {
	const rtt = 100 * time.Millisecond
	start := monotime.Time(time.Second)
	probeAt := start.Add(pathProbePacketLossTimeout)
	// The 112.5 ms loss threshold lands 7.5 ms after the probe deadline because
	// the ordinary packets are sent 105 ms before it.
	lossAt := probeAt.Add(7500 * time.Microsecond)
	newHandler := func(ackDelay time.Duration, recorder *events.Recorder) *sentPacketHandler {
		stats := utils.NewRTTStats()
		for range 20 {
			stats.UpdateRTT(rtt, 0)
		}
		stats.SetMaxAckDelay(ackDelay)
		h := NewSentPacketHandler(0, 1280, stats, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, recorder, utils.DefaultLogger).(*sentPacketHandler)
		h.DropPackets(protocol.EncryptionInitial, start)
		h.DropPackets(protocol.EncryptionHandshake, start)
		return h
	}
	send := func(root, path *sentPacketHandler, tracker *packetTracker, at monotime.Time, probe bool) protocol.PacketNumber {
		pn := path.PopPacketNumber(protocol.Encryption1RTT)
		root.SentPacketWithContext(PacketContext{PathID: path.pathID}, at, pn, protocol.InvalidPacketNumber, nil, []Frame{tracker.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, probe)
		return pn
	}
	armLoss := func(t *testing.T, h *sentPacketHandler, tracker *packetTracker) monotime.Time {
		t.Helper()
		sentAt := probeAt.Add(-rtt - 5*time.Millisecond)
		send(h, h, tracker, sentAt, false)
		acked := send(h, h, tracker, sentAt, false)
		ackAt := sentAt.Add(rtt)
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(acked)}, protocol.Encryption1RTT, ackAt)
		require.NoError(t, err)
		return ackAt
	}

	t.Run("path-probe expires before PTO on nonzero path", func(t *testing.T) {
		var recorder events.Recorder
		h := newHandler(500*time.Millisecond, &recorder)
		stats := utils.NewRTTStats()
		stats.UpdateRTT(rtt, 0)
		require.NoError(t, h.AddPathWithRTT(1, 1200, stats, false))
		stats.SetMaxAckDelay(0)
		path := h.path(1)
		var tracker packetTracker
		probe := send(h, path, &tracker, start, true)
		send(h, path, &tracker, probeAt.Add(-rtt), false)
		ptoAt := probeAt.Add(2 * rtt) // first RTT sample gives a PTO of three RTTs
		var rootPackets packetTracker
		send(h, h, &rootPackets, probeAt.Add(-time.Millisecond), false)
		rootAlarm := h.PathLossDetectionTimeout(0)
		require.Greater(t, rootAlarm, ptoAt)
		require.Equal(t, probeAt, h.GetLossDetectionTimeout())
		outcome, err := h.OnLossDetectionTimeout(probeAt)
		require.NoError(t, err)
		require.Equal(t, []protocol.PacketNumber{probe}, tracker.Lost)
		require.Empty(t, rootPackets.Lost)
		require.Equal(t, rootAlarm, h.PathLossDetectionTimeout(0))
		require.Equal(t, SendAny, h.SendMode(probeAt))
		require.Zero(t, outcome, "path probe expiry must not report a recovery PTO")
		require.Equal(t, SendAny, path.SendMode(probeAt))
		require.Equal(t, ptoAt, h.GetLossDetectionTimeout())
		outcome, err = h.OnLossDetectionTimeout(ptoAt)
		require.NoError(t, err)
		require.Equal(t, TimeoutOutcome{PTO: true, EncLevel: protocol.Encryption1RTT, PathID: 1}, outcome)
		require.Empty(t, rootPackets.Lost)
	})

	t.Run("path-probe expiry does not report future loss timer expired", func(t *testing.T) {
		var recorder events.Recorder
		h := newHandler(10*time.Millisecond, &recorder)
		var tracker packetTracker
		probe := send(h, h, &tracker, start, true)
		armLoss(t, h, &tracker)
		require.Equal(t, probeAt, h.GetLossDetectionTimeout())
		recorder.Clear()
		outcome, err := h.OnLossDetectionTimeout(probeAt)
		require.NoError(t, err)
		require.Zero(t, outcome)
		require.Equal(t, []protocol.PacketNumber{probe}, tracker.Lost)
		for _, recorded := range recorder.Events(qlog.LossTimerUpdated{}) {
			event := recorded.(qlog.LossTimerUpdated)
			if event.Type == qlog.LossTimerUpdateTypeExpired {
				require.Equal(t, qlog.TimerTypePathProbe, event.TimerType, "only the path-probe deadline has passed")
			}
		}
		require.Equal(t, lossAt, h.GetLossDetectionTimeout())
		outcome, err = h.OnLossDetectionTimeout(lossAt)
		require.NoError(t, err)
		require.Zero(t, outcome)
		require.Len(t, tracker.Lost, 2)
	})

	t.Run("pending time-threshold loss suppresses earlier PTO", func(t *testing.T) {
		var recorder events.Recorder
		h := newHandler(0, &recorder)
		var tracker packetTracker
		send(h, h, &tracker, start, true)
		armLoss(t, h, &tracker)
		require.Equal(t, probeAt, h.GetLossDetectionTimeout(), "pending loss suppresses the PTO")
	})

	t.Run("discovery probe retains its pending loss deadline", func(t *testing.T) {
		var recorder events.Recorder
		h := newHandler(0, &recorder)
		var tracker packetTracker
		probe := send(h, h, &tracker, start, true)
		sentAt := probeAt.Add(-rtt - 5*time.Millisecond)
		mtu := h.PopPacketNumber(protocol.Encryption1RTT)
		h.SentPacket(sentAt, mtu, protocol.InvalidPacketNumber, nil, []Frame{tracker.NewPingFrame(mtu)}, protocol.Encryption1RTT, protocol.ECNNon, 1280, true, false)
		acked := send(h, h, &tracker, sentAt, false)
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(acked)}, protocol.Encryption1RTT, sentAt.Add(rtt))
		require.NoError(t, err)
		require.Equal(t, probeAt, h.GetLossDetectionTimeout())
		outcome, err := h.OnLossDetectionTimeout(probeAt)
		require.NoError(t, err)
		require.Zero(t, outcome)
		require.Equal(t, []protocol.PacketNumber{probe}, tracker.Lost)
		require.Equal(t, lossAt, h.GetLossDetectionTimeout())
		outcome, err = h.OnLossDetectionTimeout(lossAt)
		require.NoError(t, err)
		require.Zero(t, outcome)
		require.Equal(t, []protocol.PacketNumber{probe, mtu}, tracker.Lost)
	})

	t.Run("path probes can be registered out of timestamp order", func(t *testing.T) {
		var recorder events.Recorder
		h := newHandler(0, &recorder)
		var tracker packetTracker
		send(h, h, &tracker, start.Add(20*time.Millisecond), true)
		earlier := send(h, h, &tracker, start, true)
		armLoss(t, h, &tracker)
		require.Equal(t, probeAt, h.GetLossDetectionTimeout())
		outcome, err := h.OnLossDetectionTimeout(probeAt)
		require.NoError(t, err)
		require.Zero(t, outcome)
		require.Equal(t, []protocol.PacketNumber{earlier}, tracker.Lost)
		require.Equal(t, lossAt, h.GetLossDetectionTimeout())
	})

	for _, tc := range []struct {
		name  string
		reset func(*sentPacketHandler, monotime.Time)
		pto   time.Duration
	}{
		{
			name:  "migration clears the application loss deadline",
			reset: func(h *sentPacketHandler, now monotime.Time) { h.MigratedPath(now, 1200) },
			pto:   200 * time.Millisecond, // two initial RTTs after migration resets RTT
		},
		{
			name:  "MTU reduction clears the application loss deadline",
			reset: func(h *sentPacketHandler, now monotime.Time) { ResetForMTUReduction(h, now, 1200, nil) },
			pto:   101 * time.Millisecond, // the measured RTT plus timer granularity
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var recorder events.Recorder
			h := newHandler(0, &recorder)
			var tracker packetTracker
			ackAt := armLoss(t, h, &tracker)
			require.Equal(t, lossAt, h.GetLossDetectionTimeout())
			tc.reset(h, ackAt)
			send(h, h, &tracker, ackAt, false)
			ptoAt := ackAt.Add(tc.pto)
			require.Equal(t, ptoAt, h.GetLossDetectionTimeout(), "fresh flight must use its PTO deadline")
			outcome, err := h.OnLossDetectionTimeout(ptoAt)
			require.NoError(t, err)
			require.Equal(t, TimeoutOutcome{PTO: true, EncLevel: protocol.Encryption1RTT}, outcome)
		})
	}
}
