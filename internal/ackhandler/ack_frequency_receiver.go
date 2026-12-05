package ackhandler

import (
	"sort"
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
	largestReported  protocol.PacketNumber
	local            localAckReport
	previousCE       bool
	lowestUnreported protocol.PacketNumber
	confirmedBelow   protocol.PacketNumber
	rangesAtLastAck  int
	drainingRanges   bool
	immediateReport  bool
	retryPing        bool
	sizeRefused      bool                  // last attempted ordinary write had a definite small size refusal
	lowestRefused    protocol.PacketNumber // lowest ordinary coverage owed by a refused one-shot
	immediateBelow   protocol.PacketNumber // one-shot carrier older than ordinary history
	savedAck         *wire.AckFrame        // reused only when regular feedback overlaps an indeterminate write
	probeAt          monotime.Time
}

func (f *ackFrequencyReceiver) protectsRanges() bool {
	return f != nil && (f.active || f.drainingRanges || f.lowestRefused != protocol.InvalidPacketNumber || f.immediateReport || !f.local.packedAt.IsZero() || !f.probeAt.IsZero())
}

// Draft-14 §6.2 asks for feedback when a gap first becomes large enough for
// loss detection, and again when a packet that could have been declared lost arrives.
func (h *appDataReceivedPacketTracker) reorderedBeyondThreshold(pn protocol.PacketNumber) bool {
	threshold := h.frequency.request.ReorderingThreshold
	if threshold == 0 {
		return false
	}
	reportedThrough := protocol.InvalidPacketNumber
	if h.frequency.largestReported != protocol.InvalidPacketNumber {
		reportedThrough = max(reportedThrough, h.frequency.largestReported-threshold)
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
		largestReported:  protocol.InvalidPacketNumber,
		immediateBelow:   protocol.InvalidPacketNumber,
		lowestRefused:    protocol.InvalidPacketNumber,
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
	tr := &h.appDataPackets
	if f := tr.frequency; f != nil && !f.active {
		if !f.protectsRanges() && len(tr.packetHistory.ranges) > 0 {
			f.lowestUnreported = tr.packetHistory.ranges[0].Start
		}
		f.immediateReport = true
	}
	tr.ackQueued = true
	tr.ackAlarm = 0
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
		h.setAckAlarm(h.oldestUnackedRcvdTime.Add(h.frequency.request.RequestMaxAckDelay))
	}
}

// AckRangeAdmission runs before processing an authenticated, nonduplicate Application Data
// packet. Duplicate detection settled any socket receipt for this packet. Leave a
// later completion pending until the packet has been processed and recorded.
// At capacity, processing another disjoint packet would discard an unreported
// range. With only non-eliciting packets pending, reserve the last slot for a packet that
// can elicit an ACK, so that the peer can release the pressure.
func (h *ReceivedPacketHandler) AckRangeAdmission(pn protocol.PacketNumber) (allow, needsAckEliciting bool) {
	tr := &h.appDataPackets
	ranges := tr.packetHistory.ranges
	if !tr.frequency.protectsRanges() || len(ranges) < protocol.MaxNumAckRanges-1 {
		return true, false
	}
	if tr.packetHistory.extendsRange(pn) {
		if len(ranges) == protocol.MaxNumAckRanges && !tr.hasNewAck && tr.wouldPinLastReportedRange(pn) {
			return true, true
		}
		return true, false
	}
	if len(ranges) == protocol.MaxNumAckRanges {
		return false, false
	}
	return true, !tr.hasNewAck
}

// While the writer owns a full ACK, at least one old range must either be
// reclaimable on submission, or have a new eliciting packet to prompt the next
// report. A non-eliciting arrival that joins two ranges already creates room.
func (h *appDataReceivedPacketTracker) wouldPinLastReportedRange(pn protocol.PacketNumber) bool {
	limit := h.frequency.local.retireBelow
	if limit == 0 || pn > limit {
		return false
	}
	touched := 0
	wouldPin := false
	for _, r := range h.packetHistory.ranges {
		if r.Start > limit+1 {
			break
		}
		adjacent := r.Start == pn+1 || r.End == pn-1
		if adjacent {
			touched++
		}
		if r.End < limit && h.lastReportCovers(r) {
			if !adjacent {
				return false
			}
			wouldPin = true
		}
	}
	return wouldPin && touched == 1
}

func (h *appDataReceivedPacketTracker) lastReportCovers(r interval) bool {
	ranges := h.protectedAck().AckRanges
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i].Smallest <= r.Start })
	return i < len(ranges) && r.End <= ranges[i].Largest
}

func (h *appDataReceivedPacketTracker) protectedAck() *wire.AckFrame {
	if h.frequency.local.regularFeedback {
		return h.frequency.savedAck
	}
	return h.lastAck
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
	// Duplicate detection already settled any submission receipt before this
	// admission, so the ranges and cutoff here belong to the same state.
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
	if tr.frequency == nil {
		return true
	}
	if !tr.readyForLocalAck(now) {
		return false
	}
	if !tr.frequency.protectsRanges() || !tr.hasNewAck {
		return true
	}
	rangeCount := len(tr.packetHistory.ranges)
	if tr.frequency.immediateBelow != protocol.InvalidPacketNumber {
		rangeCount = min(rangeCount+1, protocol.MaxNumAckRanges)
	}
	// Type and range count use one byte, the other fields and each gap / range can use eight.
	if maxSize >= protocol.ByteCount(2+8*6+16*(rangeCount-1)) {
		return true
	}
	var ranges [protocol.MaxNumAckRanges]wire.AckRange
	ack := wire.AckFrame{AckRanges: ranges[:0], DelayTime: max(0, now.Sub(tr.largestObservedRcvdTime))}
	tr.appendAckRanges(&ack)
	tr.includeImmediateBelow(&ack)
	return ack.Length(v) <= maxSize
}

// Ordinary history can immediately evict a reordered one-shot carrier when all
// 64 ranges are newer. Include it in the wire budget until the write succeeds.
// Any range displaced in this ACK stays in receive history.
func (h *appDataReceivedPacketTracker) includeImmediateBelow(ack *wire.AckFrame) protocol.PacketNumber {
	pn := h.frequency.immediateBelow
	if pn == protocol.InvalidPacketNumber {
		return protocol.InvalidPacketNumber
	}
	if n := len(ack.AckRanges); n > 0 && ack.AckRanges[n-1].Smallest == pn+1 {
		ack.AckRanges[n-1].Smallest = pn
		return protocol.InvalidPacketNumber
	}
	omitted := protocol.InvalidPacketNumber
	if len(ack.AckRanges) == protocol.MaxNumAckRanges {
		omitted = ack.LowestAcked()
		ack.AckRanges = ack.AckRanges[:len(ack.AckRanges)-1]
	}
	ack.AckRanges = append(ack.AckRanges, wire.AckRange{Smallest: pn, Largest: pn})
	return omitted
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
	if !f.protectsRanges() {
		f.noteAck(now, h.lastAck.LargestAcked())
		return
	}
	if !f.probeAt.IsZero() {
		// A pre-request follow-up stays protected on a failed write.
		f.immediateReport = f.immediateReport || !f.active
		f.retryPing = !now.Before(f.probeAt)
		f.probeAt = 0
	}
	var retireBelow protocol.PacketNumber
	ranges := h.packetHistory.ranges
	if (f.active || f.drainingRanges) && len(ranges) >= protocol.MaxNumAckRanges-1 {
		retireBelow = ranges[len(ranges)-protocol.MaxNumAckRanges/2].Start
	}
	omitted := h.includeImmediateBelow(h.lastAck)
	f.local = localAckReport{
		packedAt: now, retireBelow: retireBelow, lowestSincePack: omitted,
		immediate: f.immediateReport, displacedRange: omitted != protocol.InvalidPacketNumber,
	}
	f.immediateReport = false
}

func (f *ackFrequencyReceiver) noteAck(at monotime.Time, largest protocol.PacketNumber) {
	if f.lastAckTime.IsZero() || f.lastAckTime.Before(at) {
		f.lastAckTime = at
	}
	f.largestReported = max(f.largestReported, largest)
}

func (h *appDataReceivedPacketTracker) finishFrequencyAck(at monotime.Time, retireBelow protocol.PacketNumber) {
	f := h.frequency
	f.noteAck(at, h.protectedAck().LargestAcked())
	f.drainingRanges = false
	// Keep the newest half under range pressure, and preserve any arrivals
	// since packing that the just-submitted carrier could not have reported.
	f.confirmedBelow = max(f.confirmedBelow, retireBelow)
	if cutoff := f.confirmedBelow; f.lowestUnreported != protocol.InvalidPacketNumber && f.lowestUnreported < cutoff {
		// A late extension can pin the very oldest range. Discard other
		// reported ranges below the duplicate cutoff and keep every range
		// with any packet missing from the submitted frame.
		ranges := h.packetHistory.ranges
		kept := ranges[:0]
		for _, r := range ranges {
			if r.End >= cutoff || !h.lastReportCovers(r) {
				kept = append(kept, r)
			}
		}
		h.packetHistory.ranges = kept
		h.packetHistory.deletedBelow = max(h.packetHistory.deletedBelow, cutoff)
		h.ignoreBelow = max(h.ignoreBelow, cutoff)
	} else if len(h.packetHistory.ranges) > 0 && h.packetHistory.ranges[0].Start < cutoff {
		// A previously spared range may now be reported even though the
		// duplicate cutoff itself did not advance.
		h.pruneBelow(max(cutoff, h.ignoreBelow))
	} else {
		h.deleteBelow(cutoff)
	}
	f.rangesAtLastAck = len(h.packetHistory.ranges)
}
