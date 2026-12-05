package ackhandler

import (
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
)

// localAckReport holds the range history in place while a single native ACK is
// awaiting submission. The immutable registration identity supplies scalar,
// batched, and late outcomes, including for an ACK-only packet without frames.
type localAckReport struct {
	carrier         *localRegistration
	packedAt        monotime.Time
	retireBelow     protocol.PacketNumber
	lowestSincePack protocol.PacketNumber
	immediate       bool
}

// TrackLocalAckSubmission connects the native packet registration owner to the
// receive tracker before packet processing. Ordinary sockets complete ACK selection
// synchronously. Connections without the extension retain their existing behavior.
func (h *ReceivedPacketHandler) TrackLocalAckSubmission(sent LocalSentPacketHandler) {
	f := h.appDataPackets.frequency
	if f == nil {
		return
	}
	f.local = &localAckReport{}
	sent.(*sentPacketHandler).local.ackReport = f.local
}

// readyForLocalAck resolves an earlier selection before admitting new ranges or
// selecting another ACK. A selection with no registration was discarded during
// construction. An unsubmitted registration can be retried even after recovery
// disposed of its packet. Neither case ever advertised the selected ranges.
func (h *appDataReceivedPacketTracker) readyForLocalAck() bool {
	f := h.frequency
	if f == nil || f.local == nil || f.local.packedAt.IsZero() {
		return true
	}
	pending := f.local
	r := pending.carrier
	if r != nil && !r.acked && r.outcome == localPacketPending {
		return false
	}
	at := pending.packedAt
	if r != nil && !r.eligibleAt.IsZero() {
		at = r.eligibleAt
	}
	if r == nil || r.outcome == LocalPacketUnsubmitted {
		h.hasNewAck, h.ackQueued = true, true
		f.immediateReport = f.immediateReport || pending.immediate
	} else {
		f.lowestUnreported = pending.lowestSincePack
		h.finishFrequencyAck(at, pending.retireBelow)
	}
	*pending = localAckReport{}
	if h.ackQueued {
		// The local completion can be consumed before the connection next
		// selects on its wakeups. Keep the ready ACK visible to its timer too.
		h.ackAlarm = at
	}
	return true
}
