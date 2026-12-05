package ackhandler

import (
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

// ackFrequencyReceiver is allocated only for connections that advertise min_ack_delay.
type ackFrequencyReceiver struct {
	minDelay         time.Duration
	rtt              *utils.RTTStats
	request          wire.AckFrequencyFrame
	active           bool
	largestEliciting protocol.PacketNumber
	lastAckTime      monotime.Time
	previousCE       bool
	lowestUnreported protocol.PacketNumber
	confirmedBelow   protocol.PacketNumber
	rangesAtLastAck  int
	drainingRanges   bool
}

func (f *ackFrequencyReceiver) protectsRanges() bool {
	return f != nil && (f.active || f.drainingRanges)
}

// Draft-14 §6.2 asks for feedback when a gap first becomes large enough for
// loss detection, and again when a packet that could have been declared lost arrives.
func (h *appDataReceivedPacketTracker) reorderedBeyondThreshold(pn protocol.PacketNumber) bool {
	threshold := h.frequency.request.ReorderingThreshold
	if threshold == 0 {
		return false
	}
	reportedThrough := protocol.InvalidPacketNumber
	if h.lastAck != nil {
		reportedThrough = max(reportedThrough, h.lastAck.LargestAcked()-threshold)
		if pn <= reportedThrough {
			return true
		}
	}
	lastCandidate := h.frequency.largestEliciting - threshold
	return lastCandidate > reportedThrough && h.packetHistory.HighestMissingUpTo(lastCandidate) > reportedThrough
}

// EnableAckFrequency records the advertised minimum and the connection's RTT estimator.
// An advertisement alone leaves the current ACK policy in force.
func (h *ReceivedPacketHandler) EnableAckFrequency(localMinDelay time.Duration, rtt *utils.RTTStats) {
	h.appDataPackets.frequency = &ackFrequencyReceiver{
		minDelay: localMinDelay, rtt: rtt,
		lowestUnreported: protocol.InvalidPacketNumber,
	}
}

// HandleAckFrequency updates the application receive policy before the carrier is recorded.
func (h *ReceivedPacketHandler) HandleAckFrequency(frame *wire.AckFrequencyFrame) error {
	tr := &h.appDataPackets
	frequency := tr.frequency
	if frequency.active && frame.SequenceNumber <= frequency.request.SequenceNumber {
		return nil
	}
	if err := frequency.validateDelay(frame); err != nil {
		return err
	}
	if !frequency.active && len(tr.packetHistory.ranges) > 0 {
		// The ordinary packer may have truncated its last ACK. Preserve everything
		// still present at the transition until the first full negotiated report.
		frequency.lowestUnreported = tr.packetHistory.ranges[0].Start
	}
	frequency.active = true
	frequency.request = *frame
	tr.updateFrequencyAlarm()
	return nil
}

func (f *ackFrequencyReceiver) validateDelay(frame *wire.AckFrequencyFrame) error {
	if frame.RequestMaxAckDelay < f.minDelay || frame.RequestMaxAckDelay >= (1<<14)*time.Millisecond {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			FrameType:    uint64(wire.FrameTypeAckFrequency),
			ErrorMessage: "invalid requested maximum ACK delay",
		}
	}
	return nil
}

// QueueImmediateAck requests an ACK of the 1-RTT packet containing IMMEDIATE_ACK.
// The connection records that ack-eliciting packet before composing its ACK.
func (h *ReceivedPacketHandler) QueueImmediateAck() {
	h.appDataPackets.ackQueued = true
	h.appDataPackets.ackAlarm = 0
}

func (h *appDataReceivedPacketTracker) updateFrequencyAlarm() {
	count := h.ackElicitingPacketsReceivedSinceLastAck
	ranges := len(h.packetHistory.ranges)
	// Leave space for another receive batch while this ACK is being scheduled.
	pressure := ranges-h.frequency.rangesAtLastAck >= protocol.MaxNumAckRanges/2 || ranges >= protocol.MaxNumAckRanges-1
	if count > h.frequency.request.AckElicitingThreshold || (count > 0 && pressure) {
		h.ackQueued = true
	}
	if h.ackQueued {
		h.ackAlarm = 0
	} else if count > 0 {
		h.ackAlarm = h.oldestUnackedRcvdTime.Add(h.frequency.request.RequestMaxAckDelay)
	}
}

// AckRangeAdmission runs before processing an authenticated, nonduplicate Application Data
// packet. At capacity, processing another disjoint packet would discard an unreported
// range. With only non-eliciting packets pending, reserve the last slot for a packet that
// can elicit an ACK, so that the peer can release the pressure.
func (h *ReceivedPacketHandler) AckRangeAdmission(pn protocol.PacketNumber) (allow, needsAckEliciting bool) {
	tr := &h.appDataPackets
	ranges := tr.packetHistory.ranges
	if !tr.frequency.protectsRanges() || len(ranges) < protocol.MaxNumAckRanges-1 || tr.packetHistory.extendsRange(pn) {
		return true, false
	}
	if len(ranges) == protocol.MaxNumAckRanges {
		return false, false
	}
	return true, !tr.hasNewAck
}

func (h *receivedPacketHistory) extendsRange(pn protocol.PacketNumber) bool {
	for _, r := range h.ranges {
		if pn >= r.Start-1 && pn <= r.End+1 {
			return true
		}
	}
	return false
}

// NeedsAckFrequencyScan identifies the one transition that requires a look at the
// disjoint 1-RTT carrier before handling any of its frames. An ordinary packet still
// follows the ordinary history policy, even when the endpoint advertised min_ack_delay.
func (h *ReceivedPacketHandler) NeedsAckFrequencyScan(pn protocol.PacketNumber) bool {
	tr := &h.appDataPackets
	return tr.frequency != nil && !tr.frequency.protectsRanges() && len(tr.packetHistory.ranges) == protocol.MaxNumAckRanges && !tr.packetHistory.extendsRange(pn)
}

// DeferAckFrequencyAtCapacity drains the previous history before the peer retries
// a first request whose carrier would need a 65th range. Nothing in that carrier is
// processed or acknowledged. Its ack-eliciting arrival permits reporting earlier
// ACK-only packets even when no other ack-eliciting packet was pending.
func (h *ReceivedPacketHandler) DeferAckFrequencyAtCapacity(frame *wire.AckFrequencyFrame) error {
	tr := &h.appDataPackets
	f := tr.frequency
	if err := f.validateDelay(frame); err != nil {
		return err
	}
	f.drainingRanges = true
	f.lowestUnreported = tr.packetHistory.ranges[0].Start
	tr.hasNewAck = true
	h.QueueImmediateAck()
	return nil
}

// CanFitAppDataAck keeps the tracker pending if the packer's remaining space would
// truncate a range before its first report, for example in a coalesced handshake datagram.
func (h *ReceivedPacketHandler) CanFitAppDataAck(maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) bool {
	tr := &h.appDataPackets
	if !tr.frequency.protectsRanges() || !tr.hasNewAck {
		return true
	}
	rangeCount := len(tr.packetHistory.ranges)
	// Type and range count use one byte, the other fields and each gap / range can use eight.
	if maxSize >= protocol.ByteCount(2+8*6+16*(rangeCount-1)) {
		return true
	}
	var ranges [protocol.MaxNumAckRanges]wire.AckRange
	ack := wire.AckFrame{AckRanges: ranges[:0], DelayTime: max(0, now.Sub(tr.largestObservedRcvdTime))}
	tr.appendAckRanges(&ack)
	return ack.Length(v) <= maxSize
}

func (h *appDataReceivedPacketTracker) applyConfirmedBelow() {
	f := h.frequency
	cutoff := f.confirmedBelow
	if f.lowestUnreported != protocol.InvalidPacketNumber {
		cutoff = min(cutoff, f.lowestUnreported)
	}
	h.deleteBelow(cutoff)
}

func (h *appDataReceivedPacketTracker) frequencyAckSent(now monotime.Time) {
	f := h.frequency
	f.lastAckTime = now
	if !f.protectsRanges() {
		return
	}
	f.drainingRanges = false
	f.lowestUnreported = protocol.InvalidPacketNumber
	h.applyConfirmedBelow()
	ranges := h.packetHistory.ranges
	if len(ranges) >= protocol.MaxNumAckRanges-1 {
		// All these ranges have now been included in a full ACK. Keep the newest
		// half for repeat reporting and free space for a batch of fresh arrivals.
		h.deleteBelow(ranges[len(ranges)-protocol.MaxNumAckRanges/2].Start)
	}
	f.rangesAtLastAck = len(h.packetHistory.ranges)
}
