package ackhandler

import (
	"fmt"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

const reorderingThreshold = 1

// The receivedPacketTracker tracks packets for the Initial and Handshake packet number space.
// Every received packet is acknowledged immediately.
type receivedPacketTracker struct {
	ect0, ect1, ecnce uint64

	packetHistory receivedPacketHistory

	lastAck   *wire.AckFrame
	hasNewAck bool // true as soon as we received an ack-eliciting new packet
}

func newReceivedPacketTracker() *receivedPacketTracker {
	return &receivedPacketTracker{packetHistory: *newReceivedPacketHistory()}
}

func (h *receivedPacketTracker) ReceivedPacket(pn protocol.PacketNumber, ecn protocol.ECN, ackEliciting bool) error {
	if isNew := h.packetHistory.ReceivedPacket(pn); !isNew {
		return fmt.Errorf("receivedPacketTracker BUG: ReceivedPacket called for old / duplicate packet %d", pn)
	}

	//nolint:exhaustive // Only need to count ECT(0), ECT(1) and ECN-CE.
	switch ecn {
	case protocol.ECT0:
		h.ect0++
	case protocol.ECT1:
		h.ect1++
	case protocol.ECNCE:
		h.ecnce++
	}
	if !ackEliciting {
		return nil
	}
	h.hasNewAck = true
	return nil
}

func (h *receivedPacketTracker) GetAckFrame() *wire.AckFrame {
	if !h.hasNewAck {
		return nil
	}

	// This function always returns the same ACK frame struct, filled with the most recent values.
	ack := h.lastAck
	if ack == nil {
		ack = &wire.AckFrame{}
	}
	ack.Reset()
	h.appendAckRanges(ack)
	h.lastAck = ack
	h.hasNewAck = false
	return ack
}

func (h *receivedPacketTracker) appendAckRanges(ack *wire.AckFrame) {
	ack.ECT0 = h.ect0
	ack.ECT1 = h.ect1
	ack.ECNCE = h.ecnce
	for r := range h.packetHistory.Backward() {
		ack.AckRanges = append(ack.AckRanges, wire.AckRange{Smallest: r.Start, Largest: r.End})
	}
}

func (h *receivedPacketTracker) IsPotentiallyDuplicate(pn protocol.PacketNumber) bool {
	return h.packetHistory.IsPotentiallyDuplicate(pn)
}

// number of ack-eliciting packets received before sending an ACK
const packetsBeforeAck = 2

// MinAckThreshold and MaxAckThreshold bound the opt-in acknowledgment
// threshold. Below 2 the mode would acknowledge more often than
// packetsBeforeAck. Above 32, the initial congestion window in packets, a new
// connection's first flight could never reach the threshold, so every early
// round trip would wait for ackGroupMaxDelay.
const (
	MinAckThreshold = 2
	MaxAckThreshold = 32
)

// ackGroupMaxDelay bounds how long two or more unacknowledged ack-eliciting
// packets wait in the opt-in threshold mode. At up to 1,000 packets a second
// the second packet arrives after this delay, so slower flows are acknowledged
// as often as with packetsBeforeAck.
const ackGroupMaxDelay = time.Millisecond

// The appDataReceivedPacketTracker tracks packets received in the Application Data packet number space.
// It waits until at least 2 packets were received before queueing an ACK, or until the max_ack_delay was reached.
type appDataReceivedPacketTracker struct {
	receivedPacketTracker

	largestObservedRcvdTime monotime.Time

	largestObserved protocol.PacketNumber
	ignoreBelow     protocol.PacketNumber

	maxAckDelay time.Duration
	ackQueued   bool // true if we need send a new ACK

	ackElicitingPacketsReceivedSinceLastAck uint64
	ackAlarm                                monotime.Time
	frequency                               *ackFrequencyReceiver

	// ackThreshold, when nonzero, replaces packetsBeforeAck. The delay alarm
	// then runs from oldestUnackedRcvdTime, the earliest receive time of the
	// ack-eliciting packets since the last ACK, and is never restarted.
	ackThreshold          int
	oldestUnackedRcvdTime monotime.Time

	// passedOver is this target's one service-order fact: the selection, by the
	// receive owner's count, in which another target first took a PATH_ACK slot
	// this one could have ridden. Zero is unmarked. Consumption clears it.
	passedOver uint64

	logger utils.Logger
}

func newAppDataReceivedPacketTracker(logger utils.Logger) *appDataReceivedPacketTracker {
	h := &appDataReceivedPacketTracker{
		receivedPacketTracker: *newReceivedPacketTracker(),
		maxAckDelay:           protocol.MaxAckDelay,
		logger:                logger,
	}
	return h
}

func (h *appDataReceivedPacketTracker) ReceivedPacket(pn protocol.PacketNumber, ecn protocol.ECN, rcvTime monotime.Time, ackEliciting bool) error {
	if err := h.receivedPacketTracker.ReceivedPacket(pn, ecn, ackEliciting); err != nil {
		return err
	}
	if pn >= h.largestObserved {
		h.largestObserved = pn
		h.largestObservedRcvdTime = rcvTime
	}
	var expediteCE bool
	if f := h.frequency; f != nil {
		if f.immediateReport && pn < h.packetHistory.deletedBelow {
			f.immediateBelow = pn
		}
		if f.protectsRanges() {
			if f.lowestUnreported == protocol.InvalidPacketNumber || pn < f.lowestUnreported {
				f.lowestUnreported = pn
			}
			if report := &f.local; !report.packedAt.IsZero() && (report.lowestSincePack == protocol.InvalidPacketNumber || pn < report.lowestSincePack) {
				report.lowestSincePack = pn
			}
			h.applyConfirmedBelow()
		}
		ce := ecn == protocol.ECNCE
		expediteCE = ce && (!f.previousCE || f.request.AckElicitingThreshold == 1)
		f.previousCE = ce
	}
	if !ackEliciting {
		// Expedite feedback already owed for ack-eliciting data without
		// creating an ACK-only exchange in response to an ACK-only packet.
		if f := h.frequency; f != nil && f.active && expediteCE && h.hasNewAck {
			h.ackQueued = true
			h.ackAlarm = 0
		}
		return nil
	}
	h.ackElicitingPacketsReceivedSinceLastAck++
	// Buffered 0-RTT and undecryptable packets can be processed after packets
	// received later, so the oldest is the earliest receive time.
	if (h.ackThreshold != 0 || h.frequency != nil) && (h.ackElicitingPacketsReceivedSinceLastAck == 1 || rcvTime.Before(h.oldestUnackedRcvdTime)) {
		h.oldestUnackedRcvdTime = rcvTime
	}
	if h.frequency != nil {
		f := h.frequency
		f.largestEliciting = max(f.largestEliciting, pn)
		if f.active {
			afterIdle := !f.lastAckTime.IsZero() && rcvTime.Sub(f.lastAckTime) > f.rtt.SmoothedRTT()
			h.ackQueued = h.ackQueued || expediteCE || afterIdle || h.reorderedBeyondThreshold(pn)
			h.updateFrequencyAlarm()
			return nil
		}
	}
	isMissing := h.isMissing(pn)
	if !h.ackQueued && h.shouldQueueACK(pn, ecn, rcvTime, isMissing) {
		h.ackQueued = true
		h.ackAlarm = 0 // cancel the ack alarm
	}
	if !h.ackQueued {
		if h.ackThreshold != 0 {
			h.setThresholdAlarm()
			return nil
		}
		// No ACK queued, but we'll need to acknowledge the packet after max_ack_delay.
		h.setAckAlarm(rcvTime.Add(h.maxAckDelay))
		if h.logger.Debug() {
			h.logger.Debugf("\tSetting ACK timer to max ack delay: %s", h.maxAckDelay)
		}
	}
	return nil
}

// A newly scheduled ACK must respect any earlier deadline for proving a report.
func (h *appDataReceivedPacketTracker) setAckAlarm(deadline monotime.Time) {
	if f := h.frequency; f != nil && !f.probeAt.IsZero() {
		deadline = min(deadline, f.probeAt)
	}
	h.ackAlarm = deadline
}

// setThresholdAlarm times the alarm from the oldest unacknowledged
// ack-eliciting packet: max_ack_delay for a lone packet, ackGroupMaxDelay for
// two or more. Later packets never push it back.
func (h *appDataReceivedPacketTracker) setThresholdAlarm() {
	delay := h.maxAckDelay
	if h.ackElicitingPacketsReceivedSinceLastAck >= 2 {
		delay = min(delay, ackGroupMaxDelay)
	}
	h.setAckAlarm(h.oldestUnackedRcvdTime.Add(delay))
	if h.logger.Debug() {
		h.logger.Debugf("\tSetting ACK timer to %s after the oldest unacknowledged packet", delay)
	}
}

// IgnoreBelow sets a lower limit for acknowledging packets.
// Packets with packet numbers smaller than p will not be acked.
func (h *appDataReceivedPacketTracker) IgnoreBelow(pn protocol.PacketNumber) {
	if f := h.frequency; f.protectsRanges() {
		// The ACK that confirms this watermark may itself be in a late packet
		// that has passed duplicate detection but hasn't entered the history yet.
		f.confirmedBelow = max(f.confirmedBelow, pn)
		return
	}
	h.deleteBelow(pn)
}

func (h *appDataReceivedPacketTracker) IsPotentiallyDuplicate(pn protocol.PacketNumber) bool {
	if h.frequency != nil {
		h.readyForLocalAck(0)
		if h.frequency.protectsRanges() {
			h.applyConfirmedBelow()
		}
	}
	return h.receivedPacketTracker.IsPotentiallyDuplicate(pn)
}

func (h *appDataReceivedPacketTracker) deleteBelow(pn protocol.PacketNumber) {
	if pn <= h.ignoreBelow {
		return
	}
	h.pruneBelow(pn)
}

func (h *appDataReceivedPacketTracker) pruneBelow(pn protocol.PacketNumber) {
	h.ignoreBelow = pn
	h.packetHistory.DeleteBelow(pn)
	// A carrier acknowledged on another path can remove the last pending
	// range without a new packet replenishing this target's receive history.
	if len(h.packetHistory.ranges) == 0 {
		h.hasNewAck = false
		h.ackQueued = false
		h.ackAlarm = 0
		h.ackElicitingPacketsReceivedSinceLastAck = 0
		h.oldestUnackedRcvdTime = 0
		h.passedOver = 0
	}
	if h.logger.Debug() {
		h.logger.Debugf("\tIgnoring all packets below %d.", pn)
	}
}

// isMissing says if a packet was reported missing in the last ACK.
func (h *appDataReceivedPacketTracker) isMissing(p protocol.PacketNumber) bool {
	if h.lastAck == nil || p < h.ignoreBelow {
		return false
	}
	return p < h.lastAck.LargestAcked() && !h.lastAck.AcksPacket(p)
}

func (h *appDataReceivedPacketTracker) hasNewMissingPackets() bool {
	if h.lastAck == nil {
		return false
	}
	if h.largestObserved < reorderingThreshold {
		return false
	}
	highestMissing := h.packetHistory.HighestMissingUpTo(h.largestObserved - reorderingThreshold)
	if highestMissing == protocol.InvalidPacketNumber {
		return false
	}
	if highestMissing < h.lastAck.LargestAcked() {
		// the packet was already reported missing in the last ACK
		return false
	}
	return highestMissing > h.lastAck.LargestAcked()-reorderingThreshold
}

func (h *appDataReceivedPacketTracker) shouldQueueACK(pn protocol.PacketNumber, ecn protocol.ECN, rcvTime monotime.Time, wasMissing bool) bool {
	// Send an ACK if this packet was reported missing in an ACK sent before.
	// Ack decimation with reordering relies on the timer to send an ACK, but if
	// missing packets we reported in the previous ACK, send an ACK immediately.
	if wasMissing {
		if h.logger.Debug() {
			h.logger.Debugf("\tQueueing ACK because packet %d was missing before.", pn)
		}
		return true
	}

	// send an ACK every 2 ack-eliciting packets, or every ackThreshold
	threshold := packetsBeforeAck
	if h.ackThreshold != 0 {
		threshold = h.ackThreshold
	}
	if h.ackElicitingPacketsReceivedSinceLastAck >= uint64(threshold) {
		if h.logger.Debug() {
			h.logger.Debugf("\tQueueing ACK because packet %d packets were received after the last ACK (using threshold: %d).", h.ackElicitingPacketsReceivedSinceLastAck, threshold)
		}
		return true
	}

	// with the threshold mode, a group of two or more waits at most ackGroupMaxDelay
	if h.ackThreshold != 0 && h.ackElicitingPacketsReceivedSinceLastAck >= 2 && rcvTime.Sub(h.oldestUnackedRcvdTime) >= ackGroupMaxDelay {
		if h.logger.Debug() {
			h.logger.Debugf("\tQueueing ACK because the oldest of %d unacknowledged packets is %s old.", h.ackElicitingPacketsReceivedSinceLastAck, ackGroupMaxDelay)
		}
		return true
	}

	// queue an ACK if there are new missing packets to report
	if h.hasNewMissingPackets() {
		h.logger.Debugf("\tQueuing ACK because there's a new missing packet to report.")
		return true
	}

	// queue an ACK if the packet was ECN-CE marked
	if ecn == protocol.ECNCE {
		h.logger.Debugf("\tQueuing ACK because the packet was ECN-CE marked.")
		return true
	}
	return false
}

// due is the one rule that an onlyIfQueued read consumes by: an ACK is queued,
// or its max_ack_delay alarm has expired. Emission's due read uses it too.
func (h *appDataReceivedPacketTracker) due(now monotime.Time) bool {
	return h.ackQueued || (!h.ackAlarm.IsZero() && !h.ackAlarm.After(now))
}

// takes reports whether a packet under the given piggyback rule would carry
// this target's acknowledgment.
func (h *appDataReceivedPacketTracker) takes(now monotime.Time, onlyIfQueued bool) bool {
	return h.hasNewAck && len(h.packetHistory.ranges) != 0 && (!onlyIfQueued || h.due(now))
}

func (h *appDataReceivedPacketTracker) GetAckFrame(now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	if h.frequency != nil && !h.readyForLocalAck(now) {
		return nil
	}
	if onlyIfQueued && !h.ackQueued {
		if !h.due(now) {
			return nil
		}
		if h.logger.Debug() {
			h.logger.Debugf("Sending ACK because the ACK timer expired.")
		}
	}
	f := h.frequency
	if f != nil && f.local.socket != nil && !f.local.regularFeedback {
		// Freeze the carrier's exact wire coverage until proof or PTO.
		// Subsequent regular ACKs keep reusing the other frame.
		h.lastAck, f.savedAck = f.savedAck, h.lastAck
		f.local.regularFeedback = true
	}
	ack := h.receivedPacketTracker.GetAckFrame()
	if ack == nil {
		return nil
	}
	if f != nil {
		if f.local.regularFeedback {
			h.includeImmediateBelow(ack)
			f.noteAck(now, ack.LargestAcked())
		} else {
			h.frequencyAckSent(now)
		}
	}
	ack.DelayTime = max(0, now.Sub(h.largestObservedRcvdTime))
	h.ackQueued = false
	h.ackAlarm = 0
	h.ackElicitingPacketsReceivedSinceLastAck = 0
	h.oldestUnackedRcvdTime = 0
	h.passedOver = 0
	return ack
}

func (h *appDataReceivedPacketTracker) GetAlarmTimeout() monotime.Time {
	if h.frequency != nil && !h.readyForLocalAck(0) {
		return h.pendingAckDeadline()
	}
	return h.ackAlarm
}
