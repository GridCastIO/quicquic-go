package ackhandler

import (
	"iter"
	"slices"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

type lostPacket struct {
	position     lossPosition
	PacketNumber protocol.PacketNumber
	SendTime     monotime.Time
	length       protocol.ByteCount
	received     bool // local Reno receipt held while a possible CE delta is unresolved
}

// Native Reno can retain a received packet for CE arbitration after its
// public charge has been reversed. Keep only the facts needed for correction.
// Native completion has already established submission eligibility.
type localLossCharge struct {
	pn     protocol.PacketNumber
	sent   monotime.Time
	length protocol.ByteCount
}

type lostPacketTracker struct {
	localCharges []localLossCharge
	maxLength    int
	lostPackets  []lostPacket
}

func newLostPacketTracker(maxLength int) *lostPacketTracker {
	return &lostPacketTracker{
		maxLength: maxLength,
		// Preallocate a small slice only.
		// Hopefully we won't lose many packets.
		lostPackets: make([]lostPacket, 0, 4),
	}
}

// The correction history follows the same path budget as policy history,
// but never affects path admission, loss detection or congestion response.
func (t *lostPacketTracker) setLimit(limit int) {
	t.maxLength = limit
	if len(t.localCharges) > limit {
		t.localCharges = t.localCharges[len(t.localCharges)-limit:]
	}
}

// ECN can first become available with losses already outstanding. Split
// the histories before the first loss or ACK with local Reno ECN enabled.
// An empty non-nil slice stays independent until the next history reset.
func (t *lostPacketTracker) splitLocalCharges() {
	if t.localCharges != nil {
		return
	}
	t.localCharges = make([]localLossCharge, 0, max(4, len(t.lostPackets)))
	for _, p := range t.lostPackets {
		t.chargeLocal(p.PacketNumber, p.SendTime, p.length)
	}
}

func (t *lostPacketTracker) chargeLocal(pn protocol.PacketNumber, sent monotime.Time, length protocol.ByteCount) {
	if len(t.localCharges) == t.maxLength {
		t.localCharges = t.localCharges[1:]
	}
	t.localCharges = append(t.localCharges, localLossCharge{pn, sent, length})
}

func (t *lostPacketTracker) Add(p protocol.PacketNumber, sendTime monotime.Time, length protocol.ByteCount, pos lossPosition) {
	if t.localCharges != nil {
		t.chargeLocal(p, sendTime, length)
	}
	if len(t.lostPackets) == t.maxLength {
		t.lostPackets[0] = lostPacket{}
		t.lostPackets = t.lostPackets[1:]
	}
	t.lostPackets = append(t.lostPackets, lostPacket{
		PacketNumber: p,
		SendTime:     sendTime,
		length:       length,
		position:     pos,
	})
}

// Delete deletes a packet from the lost packet tracker.
// This function is not optimized for performance if many packets are lost,
// but it is only used when a spurious loss is detected, which is rare.
func (t *lostPacketTracker) Delete(pn protocol.PacketNumber) {
	t.lostPackets = slices.DeleteFunc(t.lostPackets, func(p lostPacket) bool {
		return p.PacketNumber == pn
	})
}

func (t *lostPacketTracker) All() iter.Seq2[protocol.PacketNumber, monotime.Time] {
	return func(yield func(protocol.PacketNumber, monotime.Time) bool) {
		for _, p := range t.lostPackets {
			if !yield(p.PacketNumber, p.SendTime) {
				return
			}
		}
	}
}

func (t *lostPacketTracker) DeleteBefore(ti monotime.Time) {
	if len(t.lostPackets) == 0 {
		return
	}
	if !t.lostPackets[0].SendTime.Before(ti) {
		return
	}
	var idx int
	for ; idx < len(t.lostPackets); idx++ {
		if !t.lostPackets[idx].SendTime.Before(ti) {
			break
		}
	}
	t.lostPackets = slices.Delete(t.lostPackets, 0, idx)
}

func (t *lostPacketTracker) Reset() {
	t.localCharges = nil
	clear(t.lostPackets)
	t.lostPackets = t.lostPackets[:0]
}

// Retired ACK carriers retain only target watermarks. This bounded history is
// separate from spurious-loss evidence: a PTO or migration retirement must not
// train Reno loss adaptation merely because it carried an ACK.
type retiredAckCarrier struct {
	local   *localRegistration // completion identity only; no packet or native storage
	pn      protocol.PacketNumber
	expires monotime.Time
	targets ackTargets
}

// A late peer receipt can precede the local completion for a retired carrier.
// Remember the proof for contradiction checking, unless local I/O has already
// established that the packet was never submitted.
func (r *localRegistration) acknowledgeRetiredCarrier() bool {
	if r != nil {
		if r.outcome == LocalPacketUnsubmitted {
			return false
		}
		r.acked = true
	}
	return true
}

type ackCarrierHistory struct {
	retirements []retirementCarrier
	carriers    []retiredAckCarrier
	limit       int
	epoch       uint64 // distinguishes replacement populations during callbacks
}

const maxRetiredAckCarriers = 64

func (h *ackCarrierHistory) add(pn protocol.PacketNumber, expires monotime.Time, targets ackTargets, local *localRegistration) {
	if targets.count == 0 {
		return
	}
	limit := h.limit
	if limit == 0 {
		limit = maxRetiredAckCarriers
	}
	if len(h.carriers) == limit {
		h.carriers = slices.Delete(h.carriers, 0, 1)
	}
	h.carriers = append(h.carriers, retiredAckCarrier{pn: pn, expires: expires, targets: targets, local: local})
}

// reset invalidates an in-progress traversal while preserving the configured cap.
func (h *ackCarrierHistory) reset() {
	h.carriers = nil
	h.retirements = nil
	h.epoch++
}

func (h *ackCarrierHistory) acknowledge(ack *wire.AckFrame, now monotime.Time, apply func(protocol.PathID, protocol.PacketNumber)) {
	if len(h.retirements) > 0 {
		h.acknowledgeRetirements(ack, now)
	}
	if len(h.carriers) == 0 {
		return
	}
	h.acknowledgeRetained(ack, now, apply)
}

func (h *ackCarrierHistory) acknowledgeRetained(ack *wire.AckFrame, now monotime.Time, apply func(protocol.PathID, protocol.PacketNumber)) {
	// Callbacks may reset, append to, or recursively acknowledge this history.
	// Visit only the original population, removing a carrier before calling out.
	// A reset must also distinguish an identical replacement from the old record.
	var original [maxRetiredAckCarriers]retiredAckCarrier
	count := copy(original[:], h.carriers)
	epoch := h.epoch
	for _, c := range original[:count] {
		if h.epoch != epoch {
			return
		}
		expired := !now.Before(c.expires)
		if !expired && !ack.AcksPacket(c.pn) {
			continue
		}
		index := slices.Index(h.carriers, c)
		if index < 0 {
			continue // an earlier callback already removed or evicted this carrier
		}
		h.carriers = slices.Delete(h.carriers, index, index+1)
		if !expired && c.local.acknowledgeRetiredCarrier() {
			c.targets.apply(apply)
		}
	}
}

// Only RETIRE_CONNECTION_ID opts into late acknowledgment. The identity
// survives retransmission without retaining the lost frame or packet.
type retirementReceipt interface {
	AcknowledgeRetirement()
}

type retirementCarrier struct {
	pn       protocol.PacketNumber
	expires  monotime.Time
	local    *localRegistration
	receipts []retirementReceipt
}

// Keep retirement-only packets out of the ACK watermark history, whose
// occupancy also controls admission of additional paths.
func (h *ackCarrierHistory) retainRetirements(pn protocol.PacketNumber, now, expires monotime.Time, p *packet) {
	var receipts []retirementReceipt
	for _, f := range p.Frames {
		if _, ok := f.Frame.(*wire.RetireConnectionIDFrame); !ok {
			continue
		}
		if r, ok := f.Handler.(retirementReceipt); ok {
			receipts = append(receipts, r)
		}
	}
	if len(receipts) == 0 {
		return
	}
	h.retirements = append(h.retirements, retirementCarrier{pn: pn, expires: expires, local: p.local, receipts: receipts})
	h.trimRetirements(now)
}

func (h *ackCarrierHistory) trimRetirements(now monotime.Time) {
	limit := h.limit
	if limit == 0 {
		limit = maxRetiredAckCarriers
	}
	// Without capacity pressure, leave expiry to the ACK's receive time.
	// An ACK already queued can predate this insertion or path admission.
	if len(h.retirements) <= limit {
		return
	}
	// PTO snapshots can shrink, so expiration order can differ from FIFO order.
	h.retirements = slices.DeleteFunc(h.retirements, func(c retirementCarrier) bool { return !now.Before(c.expires) })
	if excess := len(h.retirements) - limit; excess > 0 {
		h.retirements = slices.Delete(h.retirements, 0, excess)
	}
}

func (h *ackCarrierHistory) acknowledgeRetirements(ack *wire.AckFrame, now monotime.Time) {
	// Retirement callbacks only update the CID manager under its lock.
	h.retirements = slices.DeleteFunc(h.retirements, func(c retirementCarrier) bool {
		if !now.Before(c.expires) {
			return true
		}
		if !ack.AcksPacket(c.pn) {
			return false
		}
		if c.local.acknowledgeRetiredCarrier() {
			for _, r := range c.receipts {
				r.AcknowledgeRetirement()
			}
		}
		return true
	})
}
