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

func sendFrequencyRequest(t *testing.T, h *sentPacketHandler, sender *AckFrequencySender, at monotime.Time) (protocol.PacketNumber, *wire.AckFrequencyFrame) {
	t.Helper()
	f := sender.AppendRequest(at, 1200, protocol.Version1)
	request, ok := f.Frame.(*wire.AckFrequencyFrame)
	require.True(t, ok)
	pn := h.PopPacketNumber(protocol.Encryption1RTT)
	h.SentPacket(at, pn, protocol.InvalidPacketNumber, nil, []Frame{f}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	return pn, request
}

func TestAckFrequencySparseAndAggregatedFeedback(t *testing.T) {
	for _, controller := range []string{"Reno", "BBRv3"} {
		t.Run(controller, func(t *testing.T) {
			h := newSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger, nil)
			var reports *teeSink
			if controller == "BBRv3" {
				b := EnableBBR(h, 1200, func() protocol.ByteCount { return 0 })
				reports = &teeSink{inner: b}
				h.congestionEvents.sink = reports
			}
			now := monotime.Now()
			// One handshake window establishes RTT and BBR's delivery baseline.
			var warmup []protocol.PacketNumber
			for range 10 {
				warmup = append(warmup, sendCongestionTestPacket(h, now, protocol.EncryptionHandshake, 1200))
			}
			acknowledgeRecoveryPacket(t, h, protocol.EncryptionHandshake, now.Add(20*time.Millisecond), warmup...)
			h.DropPackets(protocol.EncryptionInitial, now.Add(20*time.Millisecond))
			h.DropPackets(protocol.EncryptionHandshake, now.Add(20*time.Millisecond))
			h.rttStats.SetMaxAckDelay(25 * time.Millisecond)
			sender := EnableAckFrequency(h, 4, time.Millisecond, func() protocol.ByteCount { return 1200 })
			now = now.Add(30 * time.Millisecond)
			before := h.congestion.GetCongestionWindow()
			single, req := sendFrequencyRequest(t, h, sender, now)
			require.Equal(t, uint64(3), req.AckElicitingThreshold)
			// Fill the window so each Reno delivery is eligible for slow-start growth.
			var packets []protocol.PacketNumber
			for flight := protocol.ByteCount(1200); flight < before; flight += 1200 {
				packets = append(packets, sendCongestionTestPacket(h, now, protocol.Encryption1RTT, 1200))
			}
			acknowledgeRecoveryPacket(t, h, protocol.Encryption1RTT, now.Add(20*time.Millisecond), single)
			require.Equal(t, 5*time.Millisecond, h.rttStats.MaxAckDelay())
			require.Equal(t, before+1200, h.congestion.GetCongestionWindow())
			if reports != nil {
				s := reports.feedback[len(reports.feedback)-1].Delivery
				require.True(t, s.Valid)
				require.EqualValues(t, 13200, s.Delivered)
				require.EqualValues(t, 60000, s.BytesPerSecond)
			}
			batch := &wire.AckFrame{AckRanges: ackRanges(packets[:4]...), DelayTime: 5 * time.Millisecond}
			_, err := h.ReceivedAck(batch, protocol.Encryption1RTT, now.Add(25*time.Millisecond))
			require.NoError(t, err)
			require.Equal(t, before+5*1200, h.congestion.GetCongestionWindow())
			require.Equal(t, before-5*1200, h.bytesInFlight)
			if reports != nil {
				s := reports.feedback[len(reports.feedback)-1].Delivery
				require.True(t, s.Valid)
				require.EqualValues(t, 18000, s.Delivered)
				// Five delivered packets over 25 ms, including the first individual ACK.
				require.Equal(t, 25*time.Millisecond, s.Interval)
				require.EqualValues(t, 240000, s.BytesPerSecond)
			}
			_, err = h.ReceivedAck(batch, protocol.Encryption1RTT, now.Add(26*time.Millisecond))
			require.NoError(t, err)
			require.Equal(t, before+5*1200, h.congestion.GetCongestionWindow(), "duplicate confirmation adds no delivery growth")
		})
	}
}

func TestAckFrequencyPersistentCongestionUsesConfirmedDelay(t *testing.T) {
	for _, tc := range []struct {
		name       string
		span       time.Duration
		persistent bool
	}{
		{"below three updated PTOs", 60 * time.Millisecond, false},
		{"above three updated PTOs", 80 * time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger, nil)
			b := EnableBBR(h, 1200, func() protocol.ByteCount { return 0 })
			reports := &teeSink{inner: b}
			h.congestionEvents.sink = reports
			now := monotime.Now()
			pn := sendCongestionTestPacket(h, now, protocol.EncryptionHandshake, 1200)
			acknowledgeRecoveryPacket(t, h, protocol.EncryptionHandshake, now.Add(10*time.Millisecond), pn)
			h.DropPackets(protocol.EncryptionInitial, now.Add(10*time.Millisecond))
			h.DropPackets(protocol.EncryptionHandshake, now.Add(10*time.Millisecond))
			h.rttStats.SetMaxAckDelay(time.Second)
			sender := EnableAckFrequency(h, 2, time.Millisecond, func() protocol.ByteCount { return 1200 })
			now = now.Add(20 * time.Millisecond)
			_, request := sendFrequencyRequest(t, h, sender, now)
			require.Equal(t, 2500*time.Microsecond, request.RequestMaxAckDelay)
			sendCongestionTestPacket(h, now.Add(tc.span), protocol.Encryption1RTT, 1200)
			witness := sendCongestionTestPacket(h, now.Add(tc.span+50*time.Millisecond), protocol.Encryption1RTT, 1200)
			acknowledgeRecoveryPacket(t, h, protocol.Encryption1RTT, now.Add(tc.span+60*time.Millisecond), witness)
			e := reports.feedback[len(reports.feedback)-1]
			require.Len(t, e.Lost, 2)
			require.Zero(t, e.PersistentCongestion.EndOrdinal, "the unconfirmed reduction cannot shorten the threshold")
			require.Equal(t, time.Second, h.rttStats.MaxAckDelay())

			// The carrier was one of the two losses. Confirm its retransmission
			// and reevaluate the very same contiguous loss interval.
			retry, resent := sendFrequencyRequest(t, h, sender, now.Add(tc.span+61*time.Millisecond))
			require.Equal(t, request, resent)
			acknowledgeRecoveryPacket(t, h, protocol.Encryption1RTT, now.Add(tc.span+71*time.Millisecond), retry)
			// Three 10 ms RTT samples leave 2.812 ms deviation after rounding.
			// 3 * (10 + 4*2.812 + 2.5) ms falls between the two test spans.
			e = reports.feedback[len(reports.feedback)-1]
			require.Equal(t, tc.persistent, e.PersistentCongestion.EndOrdinal != 0)
			if tc.persistent {
				require.EqualValues(t, 2*1200, b.GetCongestionWindow(), "BBR restarts on the confirmed persistent span")
			} else {
				require.Greater(t, b.GetCongestionWindow(), protocol.ByteCount(2*1200))
			}
		})
	}
}
