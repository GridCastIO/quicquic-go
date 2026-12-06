package ackhandler

import (
	"sync/atomic"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

// localAckReport holds one selected ACK until its socket write completes. Native
// scalar and batch writes publish through the recovery registration instead.
type localAckReport struct {
	carrier         *localRegistration
	socket          *AckSubmission
	packedAt        monotime.Time
	retryAt         monotime.Time
	retireBelow     protocol.PacketNumber
	lowestSincePack protocol.PacketNumber
	immediate       bool
	displacedRange  bool
	regularFeedback bool
}

// AckSubmission identifies a single ACK handed to the UDP writer. A fresh
// receipt prevents a delayed completion from settling a different ACK.
type AckSubmission struct {
	state  atomic.Uint32
	at     monotime.Time
	pn     protocol.PacketNumber
	peerAt monotime.Time // connection-owned
}

const (
	ackWritePending uint32 = iota
	ackWriteCompleting
	ackWriteAccepted
	ackWriteFailed
	ackWriteIndeterminate
	ackWriteSizeRefused
	ackWriteJumboSizeRefused
	ackWriteJumboRefusalPublished
	ackWriteRefusalHeld
	ackWriteDiscarded
)

// A definite local non-submission rules out peer proof for that carrier.
func ackWritePermitsPeerProof(state uint32) bool {
	switch state {
	case ackWriteSizeRefused, ackWriteJumboSizeRefused, ackWriteJumboRefusalPublished, ackWriteRefusalHeld, ackWriteDiscarded:
		return false
	default:
		return true
	}
}

// Complete publishes the socket outcome from the writer to the connection.
// The first outcome wins. at is the nonzero socket completion time.
func (s *AckSubmission) Complete(accepted bool, at monotime.Time) {
	if accepted {
		s.complete(ackWriteAccepted, at)
	} else {
		s.complete(ackWriteFailed, at)
	}
}

// RecordSizeRefusal rules out peer confirmation as soon as the writer knows
// the carrier was refused. Selection waits for the queue's size feedback.
func (s *AckSubmission) RecordSizeRefusal(at monotime.Time) {
	if s.state.CompareAndSwap(ackWritePending, ackWriteRefusalHeld) {
		s.at = at
	}
}

// PublishSizeRefusal makes the recorded refusal eligible for retry. The same
// writer calls it after RecordSizeRefusal and publication of queue feedback.
func (s *AckSubmission) PublishSizeRefusal() {
	s.state.CompareAndSwap(ackWriteRefusalHeld, ackWriteSizeRefused)
}

// PublishJumboSizeRefusal tells the connection that queue feedback has been
// published. The report stays held until the connection processes that feedback.
func (s *AckSubmission) PublishJumboSizeRefusal() {
	s.state.CompareAndSwap(ackWriteRefusalHeld, ackWriteJumboRefusalPublished)
}

// ReleaseJumboSizeRefusal makes the captured receipt eligible for an immediate
// retry. The connection calls this after its MTU feedback pass.
func (s *AckSubmission) ReleaseJumboSizeRefusal() {
	s.state.CompareAndSwap(ackWriteJumboRefusalPublished, ackWriteJumboSizeRefused)
}

// Discarded releases a carrier that did not reach its socket submission.
func (s *AckSubmission) Discarded(at monotime.Time) {
	s.complete(ackWriteDiscarded, at)
}

// Uncertain records a wrapper return that supplies no evidence of submission.
func (s *AckSubmission) Uncertain(at monotime.Time) {
	s.complete(ackWriteIndeterminate, at)
}

func (s *AckSubmission) complete(state uint32, at monotime.Time) {
	if !s.state.CompareAndSwap(ackWritePending, ackWriteCompleting) {
		return
	}
	s.at = at
	s.state.Store(state)
}

// TakeAckSubmission binds the selected protected ACK to its ordinary UDP
// packet. It returns nil for other ACKs or if the selection already has an owner.
func (h *ReceivedPacketHandler) TakeAckSubmission(pn protocol.PacketNumber) *AckSubmission {
	f := h.appDataPackets.frequency
	if f == nil || f.local.packedAt.IsZero() || f.local.carrier != nil || f.local.socket != nil {
		return nil
	}
	f.local.socket = &AckSubmission{pn: pn}
	return f.local.socket
}

// JumboAckRefusalAwaitingMTU returns the current receipt if the writer has
// published its jumbo refusal. Capture it before processing MTU feedback so a
// refusal published during processing stays held until the next pass.
func (h *ReceivedPacketHandler) JumboAckRefusalAwaitingMTU() *AckSubmission {
	f := h.appDataPackets.frequency
	if f != nil && f.local.socket != nil && f.local.socket.state.Load() == ackWriteJumboRefusalPublished {
		return f.local.socket
	}
	return nil
}

// AcknowledgeAckSubmission reports whether this validated ACK supplies the first
// peer proof of submission. Settle the report after processing the incoming packet.
func (h *ReceivedPacketHandler) AcknowledgeAckSubmission(ack *wire.AckFrame, at monotime.Time) bool {
	f := h.appDataPackets.frequency
	if f == nil || f.local.socket == nil {
		return false
	}
	socket := f.local.socket
	state := socket.state.Load()
	if !ackWritePermitsPeerProof(state) || !socket.peerAt.IsZero() || !ack.AcksPacket(socket.pn) {
		return false
	}
	socket.peerAt = at
	return true
}

// NeedsAckSubmissionPing reserves a byte before selection, since an outstanding
// writer may publish an indeterminate result during packing.
func (h *ReceivedPacketHandler) NeedsAckSubmissionPing() bool {
	f := h.appDataPackets.frequency
	return f != nil && (f.retryPing || f.local.socket != nil || !f.probeAt.IsZero())
}

// SelectedAckSubmissionNeedsPing requests peer proof for a PTO retry. Regular
// feedback sent while an older report awaits proof keeps its usual wire shape.
func (h *ReceivedPacketHandler) SelectedAckSubmissionNeedsPing() bool {
	f := h.appDataPackets.frequency
	return f != nil && f.retryPing && f.local.socket == nil
}

// Fresh feedback can become due before an idle retry of an indeterminate
// write or a repeatedly refused small datagram.
func (h *appDataReceivedPacketTracker) pendingAckDeadline() monotime.Time {
	pending := &h.frequency.local
	if !pending.retryAt.IsZero() && h.hasNewAck {
		if h.ackQueued {
			return pending.packedAt
		}
		if !h.ackAlarm.IsZero() {
			return min(pending.retryAt, h.ackAlarm)
		}
	}
	return pending.retryAt
}

// TrackLocalAckSubmission connects the native packet registration owner to the
// receive tracker before packet processing.
func (h *ReceivedPacketHandler) TrackLocalAckSubmission(sent LocalSentPacketHandler) {
	f := h.appDataPackets.frequency
	if f == nil {
		return
	}
	sent.(*sentPacketHandler).local.ackReport = &f.local
}

// Only the oldest ordinary range can be displaced by the one-shot packet.
func (h *appDataReceivedPacketTracker) rememberRefusedCoverage() {
	f := h.frequency
	if f.active || !f.local.immediate || f.immediateBelow == protocol.InvalidPacketNumber {
		return
	}
	ranges := h.protectedAck().AckRanges
	oldest := ranges[len(ranges)-1]
	if oldest.Largest == f.immediateBelow {
		if len(ranges) == 1 {
			return
		}
		oldest = ranges[len(ranges)-2]
	}
	if f.lowestRefused == protocol.InvalidPacketNumber || oldest.Largest < f.lowestRefused {
		f.lowestRefused = oldest.Largest
	}
}

// readyForLocalAck resolves an earlier selection before admitting new ranges or
// selecting another ACK. A selection with no registration was discarded during
// construction. An unsubmitted registration can be retried even after recovery
// disposed of its packet. Neither case ever advertised the selected ranges.
// After consecutive small refusals the report waits for its PTO or for fresh
// feedback to become independently due.
func (h *appDataReceivedPacketTracker) readyForLocalAck(now monotime.Time) bool {
	f := h.frequency
	if f == nil || f.local.packedAt.IsZero() {
		return true
	}
	pending := &f.local
	at := pending.packedAt
	var accepted bool
	sizeRefused := f.sizeRefused // An unattempted selection leaves the last write outcome intact.
	if r := pending.carrier; r != nil {
		if !r.acked && r.outcome == localPacketPending {
			return false
		}
		if !r.eligibleAt.IsZero() {
			at = r.eligibleAt
		}
		accepted = r.acked || r.outcome == LocalPacketAccepted
		sizeRefused = false
	} else if socket := pending.socket; socket != nil {
		state := socket.state.Load()
		sizeRefused = f.sizeRefused && state == ackWriteDiscarded
		switch {
		case state == ackWriteRefusalHeld || state == ackWriteJumboRefusalPublished:
			return false
		case !socket.peerAt.IsZero() && ackWritePermitsPeerProof(state):
			accepted = true
			if state >= ackWriteAccepted {
				at = socket.at
			}
		case state < ackWriteAccepted:
			return false
		case state == ackWriteSizeRefused || state == ackWriteJumboSizeRefused:
			sizeRefused = state == ackWriteSizeRefused
			at = socket.at
			if sizeRefused && f.sizeRefused {
				if pending.retryAt.IsZero() {
					pending.retryAt = at.Add(f.rtt.PTO(true))
				}
				freshAckDue := h.hasNewAck && h.due(now)
				if now.IsZero() || (now.Before(pending.retryAt) && !freshAckDue) {
					return false
				}
			}
			h.rememberRefusedCoverage()
		case state == ackWriteIndeterminate:
			if pending.retryAt.IsZero() {
				pending.retryAt = socket.at.Add(f.rtt.PTO(true))
			}
			if now.IsZero() {
				return false
			}
			if now.Before(pending.retryAt) {
				return h.hasNewAck && h.due(now)
			}
			f.retryPing = true
			at = now
		default:
			accepted = state == ackWriteAccepted
			at = socket.at
		}
	}
	f.sizeRefused = !accepted && sizeRefused
	if !accepted {
		h.hasNewAck, h.ackQueued = true, true
		f.immediateReport = f.immediateReport || pending.immediate
	} else {
		f.retryPing = false
		f.lowestUnreported = pending.lowestSincePack
		f.immediateBelow = protocol.InvalidPacketNumber
		owesDisplaced := f.lowestRefused != protocol.InvalidPacketNumber && pending.displacedRange && !h.protectedAck().AcksPacket(f.lowestRefused)
		if !owesDisplaced {
			f.lowestRefused = protocol.InvalidPacketNumber
		}
		h.finishFrequencyAck(at, pending.retireBelow)
		if owesDisplaced || (pending.displacedRange && f.active) {
			// A refused one-shot or an activating request can owe two ACKs.
			// Finish their split report now that the one-shot reached the
			// socket and the next ACK has room for the displaced range.
			h.hasNewAck, h.ackQueued = true, true
		} else if pending.regularFeedback && !h.hasNewAck {
			// A regular copy could also have been suppressed. Give newer
			// feedback its own protected report on the original PTO if
			// another packet doesn't elicit one sooner.
			h.hasNewAck = true
			h.ackAlarm = pending.retryAt
			f.probeAt = pending.retryAt
		}
	}
	*pending = localAckReport{}
	if h.ackQueued {
		// The local completion can be consumed before the connection next
		// selects on its wakeups. Keep the ready ACK visible to its timer too.
		h.ackAlarm = at
	}
	return true
}
