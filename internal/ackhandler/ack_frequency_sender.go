package ackhandler

import (
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/quicvarint"
)

// AckFrequencySender owns one connection's outbound ACK_FREQUENCY sequence.
// Packing, delivery callbacks and recovery all run on the connection goroutine.
type AckFrequencySender struct {
	recovery     *sentPacketHandler
	packetSize   func() protocol.ByteCount
	packetCap    int
	minDelay     time.Duration
	peerMaxDelay time.Duration
	current      *wire.AckFrequencyFrame
	retired      []ackFrequencyCarrier
	lastCheck    monotime.Time
	outstanding  bool
	retry        bool
	applyDelay   bool
	refresh      bool
}

// A lost or PTO-retired packet can still be acknowledged. Receipts belong
// only to the current sequence and do not retain packet/frame storage.
type ackFrequencyCarrier struct {
	pn    protocol.PacketNumber
	local *localRegistration
}

// EnableAckFrequency binds the policy to the active controller and the live peer
// parameters after handshake confirmation. Restore never calls this method.
func EnableAckFrequency(handler SentPacketHandler, packetCap int, minDelay time.Duration, packetSize func() protocol.ByteCount) *AckFrequencySender {
	h := handler.(*sentPacketHandler)
	h.ackFrequency = &AckFrequencySender{
		recovery: h, packetSize: packetSize, packetCap: packetCap,
		minDelay: minDelay, peerMaxDelay: h.rttStats.MaxAckDelay(),
	}
	return h.ackFrequency
}

// AppendRequest supplies a request only when it fits the available 1-RTT space.
func (s *AckFrequencySender) AppendRequest(now monotime.Time, available protocol.ByteCount, v protocol.Version) Frame {
	rtt := s.recovery.rttStats
	if !rtt.HasMeasurement() {
		return Frame{}
	}
	if s.outstanding {
		if !s.retry {
			return Frame{}
		}
		request := s.current
		if len(s.retired) == maxRetiredAckCarriers {
			// Start a new sequence with the same policy before its receipts
			// exceed the recovery carrier limit. No PTO bound changes here.
			if request.SequenceNumber == quicvarint.Max {
				return Frame{}
			}
			next := *request
			next.SequenceNumber++
			request = &next
		}
		if request.Length(v) > available {
			return Frame{}
		}
		if request != s.current {
			s.retired = nil
			s.current = request
		}
		s.retry = false
		s.lastCheck = now
		return Frame{Frame: s.current, Handler: s}
	}
	if s.current != nil && now.Sub(s.lastCheck) < rtt.SmoothedRTT() {
		return Frame{}
	}
	quarterWindow := s.recovery.congestion.GetCongestionWindow() / s.packetSize() / 4
	count := 2
	for count*2 <= s.packetCap && protocol.ByteCount(count*2) <= quarterWindow {
		count *= 2
	}
	delay := max(s.minDelay, min(s.peerMaxDelay, 25*time.Millisecond, rtt.SmoothedRTT()/4)).Truncate(time.Microsecond)
	var sequence uint64
	if prior := s.current; prior != nil {
		old := prior.RequestMaxAckDelay
		materialDelay := delay != old && (delay >= 2*old || old >= 2*delay)
		if !s.refresh && uint64(count-1) == prior.AckElicitingThreshold && !materialDelay {
			// Revisit the controller window and timer at most once per RTT.
			s.lastCheck = now
			return Frame{}
		}
		if prior.SequenceNumber == quicvarint.Max {
			return Frame{}
		}
		sequence = prior.SequenceNumber + 1
	}
	request := &wire.AckFrequencyFrame{SequenceNumber: sequence, AckElicitingThreshold: uint64(count - 1), RequestMaxAckDelay: delay, ReorderingThreshold: 1}
	if request.Length(v) > available {
		return Frame{}
	}
	s.current = request
	s.lastCheck = now
	s.outstanding = true
	s.refresh = false
	// The peer can adopt the requested delay as soon as it receives this
	// packet. Protect increases before recovery registers the carrier.
	rtt.SetNegotiatedMaxAckDelay(max(rtt.MaxAckDelay(), delay))
	return Frame{Frame: request, Handler: s}
}

func (s *AckFrequencySender) retainCarrier(pn protocol.PacketNumber, p *packet) {
	if !s.outstanding {
		return
	}
	for _, f := range p.Frames {
		if f.Frame == s.current {
			s.retired = append(s.retired, ackFrequencyCarrier{pn: pn, local: p.local})
			return
		}
	}
}

func (s *AckFrequencySender) acknowledgeRetired(ack *wire.AckFrame) {
	for _, c := range s.retired {
		if ack.AcksPacket(c.pn) && c.local.acknowledgeRetiredCarrier() {
			s.OnAcked(s.current)
		}
	}
}

func (s *AckFrequencySender) OnAcked(f wire.Frame) {
	if f == s.current && s.outstanding {
		s.outstanding = false
		s.retry = false
		s.applyDelay = true
	}
}

func (s *AckFrequencySender) OnLost(f wire.Frame) {
	if f == s.current && s.outstanding {
		s.retry = true
	}
}

// The confirming ACK can itself have used the previous delay. Consume this
// confirmation after RTT and spurious-loss sampling and before arming the PTO.
func (s *AckFrequencySender) applyConfirmedDelay() bool {
	if !s.applyDelay {
		return false
	}
	s.applyDelay = false
	s.retired = nil
	s.recovery.rttStats.SetMaxAckDelay(s.current.RequestMaxAckDelay)
	return true
}
