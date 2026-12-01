package ackhandler

import (
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/congestion"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

func TestDeliverySamplerPacketIdentity(t *testing.T) {
	r := &congestionRecorder{}
	h := newCongestionTestHandler(r)
	now := monotime.Now()
	p0 := sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
	p1 := sendCongestionTestPacket(h, now, protocol.EncryptionHandshake, 1200)
	require.Equal(t, p0, p1)
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(p0)}, protocol.EncryptionInitial, now.Add(100*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, uint64(1000), r.feedback[0].Delivery.Delivered)
	require.Equal(t, uint64(10000), r.feedback[0].Delivery.BytesPerSecond)
	_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(p1)}, protocol.EncryptionHandshake, now.Add(200*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, uint64(2200), r.feedback[1].Delivery.Delivered)
	require.Equal(t, uint64(11000), r.feedback[1].Delivery.BytesPerSecond)
	require.Equal(t, uint64(2), r.feedback[1].Delivery.Ordinal)
	_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(p1)}, protocol.EncryptionHandshake, now.Add(300*time.Millisecond))
	require.NoError(t, err)
	require.Len(t, r.feedback, 2)
}

func TestDeliverySamplerCompressedAndLimitedAck(t *testing.T) {
	r := &congestionRecorder{}
	h := newCongestionTestHandler(r)
	now := monotime.Now()
	p0 := sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
	h.ObserveDeliveryLimitation(congestion.SendFlowControlLimited)
	p1 := sendCongestionTestPacket(h, now.Add(time.Second), protocol.EncryptionInitial, 1000)
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(p0, p1)}, protocol.EncryptionInitial, now.Add(1100*time.Millisecond))
	require.NoError(t, err)
	s := r.feedback[0].Delivery
	require.Equal(t, uint64(1818), s.BytesPerSecond)
	require.Equal(t, congestion.SendFlowControlLimited, s.Limited)
	require.Equal(t, uint64(2), s.Ordinal)
	// A newer nonmonotonic registration must invalidate the chosen anchor,
	// not let the sampler select the faster older candidate.
	p2 := sendCongestionTestPacket(h, now.Add(2*time.Second), protocol.EncryptionInitial, 1000)
	p3 := sendCongestionTestPacket(h, now.Add(1500*time.Millisecond), protocol.EncryptionInitial, 1000)
	_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(p2, p3)}, protocol.EncryptionInitial, now.Add(3*time.Second))
	require.NoError(t, err)
	require.False(t, r.feedback[1].Delivery.Valid)
	require.Equal(t, uint64(4), r.feedback[1].Delivery.Ordinal)
}

// Packet emission establishes supply limitation only once a gap costs sending
// time; until then it reports the stop alone.
func TestDeliverySamplerObservedStop(t *testing.T) {
	for _, reason := range []congestion.SendLimitation{congestion.SendApplicationLimited, congestion.SendFlowControlLimited} {
		t.Run(map[congestion.SendLimitation]string{congestion.SendApplicationLimited: "application", congestion.SendFlowControlLimited: "flow control"}[reason], func(t *testing.T) {
			r := &congestionRecorder{}
			h := newCongestionTestHandler(r)
			now := monotime.Now()
			h.ObserveDeliveryStop(reason)
			require.Equal(t, reason, h.DeliveryStats().Stop)
			require.Equal(t, reason == congestion.SendApplicationLimited, h.DeliveryIdle(), "observed application exhaustion still qualifies genuine idle")
			sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
			require.Equal(t, congestion.SendUnknown, r.sends[0].Packet.Delivery.Limited, "an observed stop sets no delivery boundary")
			h.ObserveDeliveryLimitation(reason)
			sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
			require.Equal(t, reason, r.sends[1].Packet.Delivery.Limited)
			h.ObserveDeliveryStop(congestion.SendPacingLimited)
			sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
			require.Equal(t, reason, r.sends[2].Packet.Delivery.Limited, "a later stop does not erase an established boundary")
		})
	}
}

// Diagnostics report the latest stop and, separately, the limitation a packet
// registered now would carry.
func TestDeliverySamplerDiagnostics(t *testing.T) {
	r := &congestionRecorder{}
	h := newCongestionTestHandler(r)
	EnableBBRECN(h, func(bool) (uint64, bool, bool) { return h.congestionEvents.pathGeneration, true, true })
	now := monotime.Now()
	require.Contains(t, h.BBRDiagnostics(), " stop=unknown limitation=none ")
	h.ObserveDeliveryLimitation(congestion.SendApplicationLimited)
	h.ObserveDeliveryStop(congestion.SendPacingLimited)
	require.Contains(t, h.BBRDiagnostics(), " stop=pacing limitation=application ", "a later stop does not hide an established boundary")
	pn := sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
	require.Equal(t, congestion.SendApplicationLimited, r.sends[0].Packet.Delivery.Limited)
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(100*time.Millisecond))
	require.NoError(t, err)
	require.Contains(t, h.BBRDiagnostics(), " stop=pacing limitation=none ", "delivery passed the boundary")
	sendCongestionTestPacket(h, now.Add(100*time.Millisecond), protocol.EncryptionInitial, 1000)
	require.Equal(t, congestion.SendUnknown, r.sends[1].Packet.Delivery.Limited)
	// ProbeRTT marks samples without reporting a stop.
	h.congestionEvents.sampler.markLimited(congestion.SendProbeRTTLimited)
	require.Contains(t, h.BBRDiagnostics(), " stop=pacing limitation=ProbeRTT ")
	sendCongestionTestPacket(h, now.Add(100*time.Millisecond), protocol.EncryptionInitial, 1000)
	require.Equal(t, congestion.SendProbeRTTLimited, r.sends[2].Packet.Delivery.Limited)
}

func TestDeliverySamplerLateOnlyAck(t *testing.T) {
	t.Run("compressed late ACK below measured minimum", func(t *testing.T) {
		r := &congestionRecorder{}
		h := newCongestionTestHandler(r)
		now := monotime.Now()
		pn := sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(100*time.Millisecond))
		require.NoError(t, err)
		pn = sendCongestionTestPacket(h, now.Add(100*time.Millisecond), protocol.EncryptionInitial, 1000)
		require.True(t, h.QueueProbePacketAt(protocol.EncryptionInitial, now.Add(100*time.Millisecond)))
		_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(110*time.Millisecond))
		require.NoError(t, err)
		require.Equal(t, uint64(2000), r.feedback[1].Delivery.Delivered)
		require.False(t, r.feedback[1].Delivery.Valid)
		require.Zero(t, r.feedback[1].Delivery.RawRTT)
	})
	for _, pto := range []bool{false, true} {
		t.Run(map[bool]string{false: "loss", true: "PTO"}[pto], func(t *testing.T) {
			r := &congestionRecorder{}
			h := newCongestionTestHandler(r)
			now := monotime.Now()
			pn := sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
			if pto {
				require.True(t, h.QueueProbePacket(protocol.EncryptionInitial))
			} else {
				last := sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1200)
				_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(last)}, protocol.EncryptionInitial, now.Add(100*time.Millisecond))
				require.NoError(t, err)
				_, err = h.OnLossDetectionTimeout(h.GetLossDetectionTimeout())
				require.NoError(t, err)
			}
			before := len(r.feedback)
			_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(200*time.Millisecond))
			require.NoError(t, err)
			require.Len(t, r.feedback, before+1)
			e := r.feedback[before]
			require.Zero(t, e.PriorInFlight)
			require.Zero(t, e.PostInFlight)
			require.Equal(t, uint64(map[bool]int{true: 1000, false: 2200}[pto]), e.Delivery.Delivered)
			_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(250*time.Millisecond))
			require.NoError(t, err)
			require.Len(t, r.feedback, before+1)
		})
	}
}

func TestDeliverySamplerRawRTT(t *testing.T) {
	t.Run("registration ordering is independent of rate origin", func(t *testing.T) {
		for _, backward := range []bool{false, true} {
			r := &congestionRecorder{}
			h := newCongestionTestHandler(r)
			now := monotime.Now()
			if backward {
				pn := sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
				_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(100*time.Millisecond))
				require.NoError(t, err)
				sendCongestionTestPacket(h, now.Add(200*time.Millisecond), protocol.EncryptionInitial, 1000)
			}
			h.congestionEvents.pending = func() protocol.ByteCount { return 1200 }
			pn := sendCongestionTestPacket(h, now.Add(190*time.Millisecond), protocol.EncryptionInitial, 1000)
			_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(195*time.Millisecond))
			require.NoError(t, err)
			sample := r.feedback[len(r.feedback)-1].Delivery
			if backward {
				require.Zero(t, sample.RawRTT)
				require.Equal(t, 100*time.Millisecond, h.congestionEvents.sampler.minimumRTT)
			} else {
				require.Equal(t, 5*time.Millisecond, sample.RawRTT, "missing bandwidth origin does not invalidate a monotonic RTT")
				require.False(t, sample.Valid)
			}
		}
	})
	r := &congestionRecorder{}
	h := newCongestionTestHandler(r)
	h.rttStats.SetInitialRTT(time.Second)
	now := monotime.Now()
	pn := sendCongestionTestPacket(h, now, protocol.Encryption1RTT, 1000)
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn), DelayTime: 20 * time.Millisecond}, protocol.Encryption1RTT, now.Add(50*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, 50*time.Millisecond, r.feedback[0].Delivery.RawRTT)
	require.True(t, r.feedback[0].Delivery.Valid, "restored RTT is not a measured minimum")
	mtu := h.PopPacketNumber(protocol.Encryption1RTT)
	h.SentPacket(now.Add(time.Second), mtu, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1400, true, false)
	sendCongestionTestPacket(h, now.Add(time.Second), protocol.Encryption1RTT, 1000)
	_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(mtu)}, protocol.Encryption1RTT, now.Add(2*time.Second))
	require.NoError(t, err)
	require.Zero(t, r.feedback[1].Delivery.RawRTT)
	require.False(t, r.feedback[1].Delivery.Valid)
	require.Equal(t, uint64(2400), r.feedback[1].Delivery.Delivered)
	sendCongestionTestPacket(h, now.Add(2*time.Second), protocol.Encryption1RTT, 1000)
	require.Equal(t, now.Add(2*time.Second), r.sends[3].Packet.Delivery.DeliveredTime, "MTU receipts advance the delivery clock without becoming rate anchors")
}

func TestDeliverySamplerIdleExpiry(t *testing.T) {
	t.Run("pending work prevents a new origin", func(t *testing.T) {
		r := &congestionRecorder{}
		h := newCongestionTestHandler(r)
		now := monotime.Now()
		pending := protocol.ByteCount(1200)
		h.congestionEvents.pending = func() protocol.ByteCount { return pending }
		pn := sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
		require.False(t, r.sends[0].Packet.Delivery.Valid)
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(time.Millisecond))
		require.NoError(t, err)
		require.False(t, r.feedback[0].Delivery.Valid)
		pn = sendCongestionTestPacket(h, now.Add(2*time.Millisecond), protocol.EncryptionInitial, 1000)
		require.False(t, r.sends[1].Packet.Delivery.Valid)
		pending = 0
		_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(3*time.Millisecond))
		require.NoError(t, err)
		sendCongestionTestPacket(h, now.Add(4*time.Millisecond), protocol.EncryptionInitial, 1000)
		require.True(t, r.sends[2].Packet.Delivery.Valid)
	})
	t.Run("retention is capped at thirty seconds", func(t *testing.T) {
		h := newCongestionTestHandler(&congestionRecorder{})
		now := monotime.Now()
		h.rttStats.UpdateRTT(time.Minute, 0)
		sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
		require.True(t, h.QueueProbePacketAt(protocol.EncryptionInitial, now))
		require.Equal(t, now.Add(30*time.Second), h.DeliveryExpiry())
	})
	r := &congestionRecorder{}
	h := newCongestionTestHandler(r)
	now := monotime.Now()
	pn := sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
	require.True(t, h.QueueProbePacketAt(protocol.EncryptionInitial, now))
	require.Equal(t, now.Add(600*time.Millisecond), h.DeliveryExpiry())
	h.ObserveDeliveryLimitation(congestion.SendApplicationLimited)
	require.False(t, h.DeliveryIdle(), "zero flight alone is not idle")
	h.ExpireDelivery(h.DeliveryExpiry())
	require.True(t, h.DeliveryExpiry().IsZero())
	require.False(t, h.DeliveryIdle(), "expiry is evidence loss, not proof of idle")
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(time.Second))
	require.NoError(t, err)
	require.Empty(t, r.feedback)
	next := sendCongestionTestPacket(h, now.Add(time.Second), protocol.EncryptionInitial, 1000)
	require.Greater(t, r.sends[1].Packet.SampleGeneration, r.sends[0].Packet.SampleGeneration)
	_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(next)}, protocol.EncryptionInitial, now.Add(1100*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, uint64(10000), r.feedback[0].Delivery.BytesPerSecond)
	h.ObserveDeliveryLimitation(congestion.SendApplicationLimited)
	require.True(t, h.DeliveryIdle())
	h.ObserveDeliveryLimitation(congestion.SendFlowControlLimited)
	require.False(t, h.DeliveryIdle())
}

func TestDeliverySamplerBoundedEviction(t *testing.T) {
	r := &congestionRecorder{}
	h := newCongestionTestHandler(r)
	now := monotime.Now()
	for range 4097 {
		sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1)
		require.True(t, h.QueueProbePacketAt(protocol.EncryptionInitial, now))
	}
	s := h.DeliveryStats()
	require.Equal(t, 4096, s.Retained)
	require.Equal(t, uint64(1), s.Evicted)
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(0)}, protocol.EncryptionInitial, now.Add(time.Millisecond))
	require.NoError(t, err)
	require.Empty(t, r.feedback, "the oldest ordinal no longer supplies evidence")
	_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 4096}}}, protocol.EncryptionInitial, now.Add(2*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, uint64(4096), r.feedback[0].Delivery.Delivered)
	require.Zero(t, h.DeliveryStats().Retained)
	// Direct registrations above recovery's ordinary send allowance can only
	// lose optional evidence, never mandatory frame or flight ownership.
	for range 25001 {
		sendCongestionTestPacket(h, now.Add(time.Second), protocol.EncryptionInitial, 1)
	}
	require.Equal(t, 25000, h.DeliveryStats().Live)
	require.Equal(t, uint64(1), h.DeliveryStats().Missing)
	require.Equal(t, protocol.ByteCount(25001), h.bytesInFlight)
}

func TestDeliverySamplerReleasesDiscoveryScratch(t *testing.T) {
	r := &congestionRecorder{}
	h := newCongestionTestHandler(r)
	now := monotime.Now()
	for range 10 {
		sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
	}
	for range 10 {
		require.True(t, h.QueueProbePacketAt(protocol.EncryptionInitial, now))
	}
	require.Equal(t, 10, h.DeliveryStats().Retained)
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(0)}, protocol.EncryptionInitial, now.Add(time.Millisecond))
	require.NoError(t, err)
	// Descending ranges discover 3, 2, 1 and then no retained records, since
	// packet 0 has already been acknowledged.
	ack := ackFrame(ackRange(7, 9), ackRange(4, 5), ackRange(2, 2), ackRange(0, 0))
	_, err = h.ReceivedAck(ack, protocol.EncryptionInitial, now.Add(2*time.Millisecond))
	require.NoError(t, err)
	var acked []protocol.PacketNumber
	for _, p := range r.feedback[len(r.feedback)-1].Acked {
		acked = append(acked, p.PacketNumber)
	}
	require.Equal(t, []protocol.PacketNumber{2, 4, 5, 7, 8, 9}, acked)
	require.Equal(t, 3, h.DeliveryStats().Retained)

	d := h.congestionEvents
	require.GreaterOrEqual(t, cap(d.discovered), 3)
	for i, rec := range d.discovered[:cap(d.discovered)] {
		require.Nil(t, rec, "discovery scratch slot %d still references a removed record", i)
	}
	h.MigratedPath(now.Add(3*time.Millisecond), 1200)
	require.Nil(t, d.discovered, "a capture reset releases the discovery scratch")
}

func TestDeliverySamplerPTOAndLossRetirement(t *testing.T) {
	for _, mtu := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "MTU"}[mtu], func(t *testing.T) {
			r := &congestionRecorder{}
			h := newCongestionTestHandler(r)
			now := monotime.Now()
			pn := h.PopPacketNumber(protocol.EncryptionInitial)
			h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.EncryptionInitial, protocol.ECNNon, 1400, mtu, false)
			last := sendCongestionTestPacket(h, now.Add(90*time.Millisecond), protocol.EncryptionInitial, 1000)
			_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(last)}, protocol.EncryptionInitial, now.Add(100*time.Millisecond))
			require.NoError(t, err)
			_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(110*time.Millisecond))
			require.NoError(t, err)
			e := r.feedback[len(r.feedback)-1]
			require.Equal(t, congestion.DeliveryLost, e.Acked[0].Retirement)
			require.Equal(t, uint64(map[bool]int{false: 1400, true: 0}[mtu]), e.Delivery.Lost)
			require.Equal(t, uint64(2400), e.Delivery.Delivered)
			if mtu {
				require.False(t, e.Delivery.Valid)
			}
		})
	}
	r := &congestionRecorder{}
	h := newCongestionTestHandler(r)
	now := monotime.Now()
	pn := sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
	require.True(t, h.QueueProbePacketAt(protocol.EncryptionInitial, now))
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, congestion.DeliveryPTO, r.feedback[0].Acked[0].Retirement)
	require.Zero(t, r.feedback[0].Delivery.Lost)
}

func TestDeliverySamplerSpaceRetryAndPathDisposal(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(map[bool]string{false: "overlapping 0RTT rejection", true: "Retry with pending credit"}[retry], func(t *testing.T) {
			r := &congestionRecorder{}
			h := newCongestionTestHandler(r)
			now := monotime.Now()
			pending := protocol.ByteCount(0)
			h.congestionEvents.pending = func() protocol.ByteCount { return pending }
			level := protocol.Encryption1RTT
			if retry {
				level = protocol.EncryptionInitial
				sendCongestionTestPacket(h, now, level, 1000)
				h.ResetForRetry(now.Add(time.Millisecond))
				pending = 1200
				sendCongestionTestPacket(h, now.Add(2*time.Millisecond), level, 1000)
				pending = 0
			} else {
				sendCongestionTestPacket(h, now, protocol.Encryption0RTT, 1000)
				sendCongestionTestPacket(h, now, level, 1000)
				h.DropPackets(protocol.Encryption0RTT, now.Add(time.Millisecond))
			}
			pn := sendCongestionTestPacket(h, now.Add(3*time.Millisecond), level, 1200)
			_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, level, now.Add(4*time.Millisecond))
			require.NoError(t, err)
			require.True(t, r.feedback[0].Delivery.Valid, "a new-generation sample must not require draining old recovery")
			require.Equal(t, uint64(1200), r.feedback[0].Delivery.Delivered)
			require.Positive(t, h.DeliveryStats().Live+h.DeliveryStats().Retained, "the old transmission remains available to recovery/retirement")
			pn = sendCongestionTestPacket(h, now.Add(5*time.Millisecond), level, 1200)
			_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, level, now.Add(6*time.Millisecond))
			require.NoError(t, err)
			require.True(t, r.feedback[1].Delivery.Valid)
		})
	}
	for _, tc := range []struct {
		name    string
		level   protocol.EncryptionLevel
		dispose func(*sentPacketHandler, monotime.Time)
	}{
		{"Initial", protocol.EncryptionInitial, func(h *sentPacketHandler, t monotime.Time) { h.DropPackets(protocol.EncryptionInitial, t) }},
		{"Handshake", protocol.EncryptionHandshake, func(h *sentPacketHandler, t monotime.Time) { h.DropPackets(protocol.EncryptionHandshake, t) }},
		{"0RTT", protocol.Encryption0RTT, func(h *sentPacketHandler, t monotime.Time) { h.DropPackets(protocol.Encryption0RTT, t) }},
		{"Retry", protocol.EncryptionInitial, func(h *sentPacketHandler, t monotime.Time) { h.ResetForRetry(t) }},
		{"path", protocol.Encryption1RTT, func(h *sentPacketHandler, t monotime.Time) { h.MigratedPath(t, 1200) }},
		{"close", protocol.Encryption1RTT, func(h *sentPacketHandler, _ monotime.Time) { h.CloseDelivery() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &congestionRecorder{}
			h := newCongestionTestHandler(r)
			now := monotime.Now()
			sendCongestionTestPacket(h, now, tc.level, 1000)
			require.True(t, h.QueueProbePacketAt(tc.level, now))
			sendCongestionTestPacket(h, now, tc.level, 1000)
			tc.dispose(h, now.Add(time.Millisecond))
			require.Zero(t, h.DeliveryStats().Live)
			require.Zero(t, h.DeliveryStats().Retained)
			require.Zero(t, h.DeliveryStats().Outstanding)
			require.Empty(t, r.feedback)
		})
	}
	t.Run("rejected generation cannot update model", func(t *testing.T) {
		r := &congestionRecorder{}
		h := newCongestionTestHandler(r)
		now := monotime.Now()
		sendCongestionTestPacket(h, now, protocol.Encryption0RTT, 1000)
		pn := sendCongestionTestPacket(h, now, protocol.Encryption1RTT, 1200)
		h.DropPackets(protocol.Encryption0RTT, now)
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, now.Add(time.Millisecond))
		require.NoError(t, err)
		require.Zero(t, r.feedback[0].Delivery.Delivered)
		require.Zero(t, r.feedback[0].Delivery.RawRTT)
		require.False(t, r.feedback[0].Delivery.Valid)
		require.Zero(t, h.bytesInFlight, "stale evidence still permits recovery ACK actions")
	})
}

func TestDeliverySamplerRenoHasNoSidecar(t *testing.T) {
	t.Run("pending authority is explicit", func(t *testing.T) {
		for _, authority := range []bool{false, true} {
			r := &congestionRecorder{}
			h := newSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger, r)
			if authority {
				h.congestionEvents.pending = func() protocol.ByteCount { return 0 }
			}
			h.ObserveDeliveryLimitation(congestion.SendApplicationLimited)
			require.Equal(t, authority, h.DeliveryIdle())
			sendCongestionTestPacket(h, monotime.Now(), protocol.EncryptionInitial, 1000)
			require.Equal(t, authority, r.sends[0].Packet.Delivery.Valid)
		}
	})
	h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger).(*sentPacketHandler)
	now := monotime.Now()
	pn := sendCongestionTestPacket(h, now, protocol.EncryptionInitial, 1000)
	require.Nil(t, h.congestionEvents)
	require.True(t, h.QueueProbePacketAt(protocol.EncryptionInitial, now))
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(time.Millisecond))
	require.NoError(t, err)
	require.Nil(t, h.congestionEvents)
	require.True(t, h.DeliveryExpiry().IsZero())
}

func TestSentPacketHandlerCloseReleasesFrameHandlers(t *testing.T) {
	t.Run("root spaces and path probes", func(t *testing.T) {
		h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
		now := monotime.Now()

		ctrlHandler := &mockFrameHandler{}
		streamHandler := &mockFrameHandler{}
		h.SentPacket(now, 0, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}, Handler: ctrlHandler}}, protocol.EncryptionInitial, protocol.ECNNon, 1200, false, false)
		h.SentPacket(now, 1, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}, Handler: ctrlHandler}}, protocol.EncryptionHandshake, protocol.ECNNon, 1200, false, false)

		// App-data packet carrying both a STREAM frame handler and a RESET_STREAM control handler.
		sf := StreamFrame{Frame: &wire.StreamFrame{StreamID: 4, Data: []byte("out")}, Handler: streamHandler}
		rf := Frame{Frame: &wire.ResetStreamFrame{StreamID: 4, ErrorCode: 1, FinalSize: 3}, Handler: ctrlHandler}
		h.SentPacket(now, 2, protocol.InvalidPacketNumber, []StreamFrame{sf}, []Frame{rf}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)

		// Path probe packet carrying a frame handler.
		h.SentPacket(now, 3, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PathChallengeFrame{}, Handler: ctrlHandler}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, true)

		var allPkts []*packet
		for _, ps := range []*packetNumberSpace{h.initialPackets, h.handshakePackets, h.appDataPackets} {
			for _, p := range ps.history.Packets() {
				allPkts = append(allPkts, p)
			}
			for _, p := range ps.history.PathProbes() {
				allPkts = append(allPkts, p)
			}
		}
		require.Len(t, allPkts, 5)

		h.Close()

		require.Nil(t, h.initialPackets)
		require.Nil(t, h.handshakePackets)
		require.False(t, h.appDataPackets.history.HasOutstandingPackets())
		require.False(t, h.appDataPackets.history.HasOutstandingPathProbes())
		require.Zero(t, h.bytesInFlight)
		for _, p := range allPkts {
			require.Nil(t, p.Frames)
			require.Nil(t, p.StreamFrames)
		}
	})

	t.Run("child path", func(t *testing.T) {
		h := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger).(*sentPacketHandler)
		now := monotime.Time(time.Second)
		h.DropPackets(protocol.EncryptionInitial, now)
		h.DropPackets(protocol.EncryptionHandshake, now)
		require.NoError(t, h.AddPath(1, 1200))
		childHandler := h.RecoveryOnPath(1).(*sentPacketHandler)

		ctrlHandler := &mockFrameHandler{}
		streamHandler := &mockFrameHandler{}
		sf := StreamFrame{Frame: &wire.StreamFrame{StreamID: 4, Data: []byte("out")}, Handler: streamHandler}
		rf := Frame{Frame: &wire.ResetStreamFrame{StreamID: 4, ErrorCode: 1, FinalSize: 3}, Handler: ctrlHandler}
		h.SentPacketWithContext(PacketContext{PathID: 1}, now, 0, protocol.InvalidPacketNumber, []StreamFrame{sf}, []Frame{rf}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)

		var childPkts []*packet
		for _, p := range childHandler.appDataPackets.history.Packets() {
			childPkts = append(childPkts, p)
		}
		require.Len(t, childPkts, 1)

		h.Close()

		require.False(t, childHandler.appDataPackets.history.HasOutstandingPackets())
		require.Zero(t, childHandler.bytesInFlight)
		for _, p := range childPkts {
			require.Nil(t, p.Frames)
			require.Nil(t, p.StreamFrames)
		}
	})
}

type mockFrameHandler struct{}

func (*mockFrameHandler) OnAcked(wire.Frame) {}
func (*mockFrameHandler) OnLost(wire.Frame)  {}
