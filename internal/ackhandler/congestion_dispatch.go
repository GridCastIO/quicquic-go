package ackhandler

import (
	"cmp"
	"slices"

	"github.com/GridCastIO/quicquic-go/internal/congestion"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

// congestionEventSink is internal constructor plumbing. Recovery owns transport
// facts; a selected rich controller owns its model from these value records.
type congestionEventSink interface {
	Sent(congestion.SendEvent)
	Feedback(congestion.FeedbackEvent)
}

// EnableDeliverySampling is internal constructor plumbing for the private rich
// path. Installation after registration
// is forbidden: a partial history cannot become authoritative evidence.
func EnableDeliverySampling(handler SentPacketHandler, sink interface {
	Sent(congestion.SendEvent)
	Feedback(congestion.FeedbackEvent)
}, pending func() protocol.ByteCount,
) {
	h, ok := handler.(*sentPacketHandler)
	if !ok || h.bytesSent != 0 || h.pathRoot != nil || len(h.paths) != 0 || h.congestionEvents != nil || sink == nil || pending == nil {
		panic("invalid delivery sampler installation")
	}
	h.congestionEvents = &congestionDispatch{sink: sink, pending: pending, localRoute: h.local != nil}
}

type congestionPacketKey struct {
	space  protocol.EncryptionLevel
	number protocol.PacketNumber
}

func congestionKey(level protocol.EncryptionLevel, pn protocol.PacketNumber) congestionPacketKey {
	if level == protocol.Encryption0RTT {
		level = protocol.Encryption1RTT
	}
	return congestionPacketKey{space: level, number: pn}
}

type congestionDispatch struct {
	localRoute bool
	// crossPath marks the current ACK's feedback as ineligible for timing: it
	// was carried on another path, or its carrier is unknown.
	crossPath bool
	// root is the rich root once it has rich paths; every context's delivery
	// stores then share one aggregate ceiling.
	root             *sentPacketHandler
	pending          func() protocol.ByteCount
	sampler          deliverySampler
	recovery         recoveryEvidence
	ordinal          uint64
	registrationTime monotime.Time
	pathGeneration   uint64
	sampleGeneration uint64
	sink             congestionEventSink
	packets          deliveryRecords
	event            congestion.FeedbackEvent
	// scratch backs feedback events; on a rich path it stays nil because the
	// path's events use the root's (see scratchOwner).
	scratch    []congestion.PacketInfo
	discovered []*retainedDelivery
}

func (h *sentPacketHandler) captureCongestionSend(pn protocol.PacketNumber, p *packet, ecn protocol.ECN, prior protocol.ByteCount) {
	h.captureCongestionSendWithAckEliciting(pn, p, ecn, prior, p.IsAckEliciting())
}

func (h *sentPacketHandler) captureCongestionSendWithAckEliciting(pn protocol.PacketNumber, p *packet, ecn protocol.ECN, prior protocol.ByteCount, isAckEliciting bool) {
	d := h.congestionEvents
	if d == nil {
		return
	}
	d.ordinal++
	key := congestionKey(p.EncryptionLevel, pn)
	// 0-RTT shares the application space. Retain its actual unmarked
	// ordinal even after recovery disposal; it never adds testing marks.
	if h.bbrECN != nil && key.space == protocol.Encryption1RTT {
		h.bbrECN.sentPacket(pn, d.ordinal, d.pathGeneration, ecn)
	}
	d.expire(p.SendTime)
	registrationValid := !p.SendTime.IsZero() && !p.SendTime.Before(d.registrationTime)
	info := congestion.PacketInfo{
		Space:             key.space,
		Ordinal:           d.ordinal,
		PathGeneration:    d.pathGeneration,
		PacketNumber:      pn,
		EncryptionLevel:   p.EncryptionLevel,
		SendTime:          p.SendTime,
		RegistrationValid: registrationValid,
		TimingExcluded:    p.local != nil,
		Length:            p.Length,
		AckEliciting:      isAckEliciting,
		InFlight:          p.includedInBytesInFlight,
		PathProbe:         p.isPathProbePacket,
		MTUProbe:          p.IsPathMTUProbePacket,
		ECN:               ecn,
	}
	if p.local != nil {
		p.local.richOrdinal = info.Ordinal
	}
	d.recovery.sentLocal(&info, key, d.pathGeneration, p.local)
	if p.local != nil {
		d.advanceLocalQualification()
	}
	// Cursor advancement can fence timing during registration (for example
	// after eviction). Establish the origin and snapshot only after that fence.
	// The pending-bytes authority takes the local credit lock; ask it last.
	if registrationValid && isAckEliciting && !p.isPathProbePacket &&
		(d.sampler.sendOrigin.IsZero() || (prior == 0 && d.sampler.outstanding == 0)) && d.pendingBytes() == 0 {
		// A genuine idle restart and the legacy route retain their lifecycle
		// semantics. Local origin restoration fences timing only: intervening
		// registrations still belong to the current logical delivery generation.
		// A timing fence restores the same way on either route.
		fenced := d.localRoute || d.sampler.timingFenced
		if !d.sampler.sendOrigin.IsZero() || (!fenced && d.sampler.originlessRegistrations) {
			d.sampleGeneration++
		} else if fenced && d.sampler.originlessRegistrations {
			d.sampler.fenceTiming()
		}
		d.sampler.sendOrigin, d.sampler.deliveredTime = p.SendTime, p.SendTime
		d.sampler.evidenceLost = false
		d.sampler.originlessRegistrations = false
		d.sampler.timingFenced = false
	}
	info.SampleGeneration = d.sampleGeneration
	info.TimingGeneration = d.sampler.timingGeneration
	d.registrationTime = max(d.registrationTime, p.SendTime)

	if live, _ := d.deliveryUse(); live < maxDeliveryLive {
		if b, ok := h.congestion.(*congestion.BBRSender); ok && b.InProbeRTT() {
			d.sampler.markLimited(congestion.SendProbeRTTLimited)
		}
		d.sampler.sent(&info, prior, h.bytesInFlight)
		d.reserveRecord()
		d.packets.setPtr(key, &info)
	} else {
		d.sampler.missing++ // Optional evidence never evicts mandatory recovery.
		d.sampler.evidenceLost = true
		if p.local != nil {
			p.local.timingMissing = true
			d.sampler.fenceTiming()
		}
	}
	d.sink.Sent(congestion.SendEvent{Packet: info, PriorInFlight: prior, PostInFlight: h.bytesInFlight})
}

func (h *sentPacketHandler) beginCongestionFeedback(now monotime.Time, level protocol.EncryptionLevel, prior protocol.ByteCount, acked []packetWithPacketNumber, largest protocol.PacketNumber) {
	d := h.congestionEvents
	if d == nil {
		return
	}
	// ACK values grow from the front and losses from the back of one bounded
	// buffer. Registration cannot interleave this connection-owned event.
	o := d.scratchOwner()
	if needed := d.scratchNeed(); cap(o.scratch) < needed {
		d.growScratch(needed)
	}
	scratch := o.scratch[:cap(o.scratch)]
	o.scratch = scratch
	d.event = congestion.FeedbackEvent{
		PathGeneration:   d.pathGeneration,
		SampleGeneration: d.sampleGeneration,
		Time:             now,
		Space:            congestionKey(level, 0).space,
		HasAck:           largest != protocol.InvalidPacketNumber,
		LargestAcked:     largest,
		PriorInFlight:    prior,
		Acked:            scratch[:0],
		Lost:             scratch[len(scratch):],
	}

	for _, p := range acked {
		if info, ok := d.packets.take(congestionKey(p.EncryptionLevel, p.PacketNumber)); ok {
			d.event.Acked = append(d.event.Acked, info)
		}
	}
}

func (h *sentPacketHandler) captureCongestionLoss(level protocol.EncryptionLevel, pn protocol.PacketNumber, p *packet) {
	d := h.congestionEvents
	if d == nil {
		return
	}
	key := congestionKey(level, pn)
	info, retained := d.packets.get(key)
	d.recovery.lost(key, p.includedInBytesInFlight && !p.IsPathMTUProbePacket && !p.isPathProbePacket, retained, d.ordinal)
	if retained && p.includedInBytesInFlight && !p.IsPathMTUProbePacket && !p.isPathProbePacket {
		scratch := d.scratchOwner().scratch
		start := len(scratch) - len(d.event.Lost) - 1
		scratch[start] = info
		d.event.Lost = scratch[start:]
	}
	d.retire(key, d.event.Time, h.rttStats.PTO(level == protocol.Encryption1RTT), deliveryRetiredLoss)
}

func (h *sentPacketHandler) finishCongestionFeedback() {
	d := h.congestionEvents
	if d == nil {
		return
	}
	d.event.SmoothedRTT = h.rttStats.SmoothedRTT()
	d.event.PostInFlight = h.bytesInFlight
	d.event.PendingLocal = d.pendingBytes()
	if h.bbrECN != nil {
		d.event.ECN.Failed = h.bbrECN.state == ecnStateFailed || h.bbrECN.evidenceLost
	}
	if d.crossPath && len(d.event.Acked) > 0 {
		// Delivery counts once below, but no interval may bridge this ACK:
		// sampling waits for a fresh path-local anchor.
		d.sampler.fenceTiming()
		d.event.RawRTT = 0
	} else if d.localRoute || d.root != nil {
		// Either route can fence timing on a rich context.
		origin := d.sampler.sendOrigin
		fence := false
		for _, p := range d.event.Acked {
			if p.TimingExcluded {
				fence, origin = true, 0
				break
			}
			if contributesDelivery(p, &d.event) && p.TimingGeneration != d.sampler.timingGeneration && (origin.IsZero() || p.SendTime.Before(origin)) {
				// This accepted delivery needs its original send-spacing bound.
				// Invalidate existing snapshots, but preserve that raw bound for
				// future registrations. A stale snapshot covered by the bound is
				// not itself another unknown interval: accepted pipelines recover.
				fence, origin = true, p.SendTime
			}
		}
		if fence {
			d.sampler.fenceTiming()
			d.sampler.sendOrigin = origin
			if !origin.IsZero() {
				// Retain a complete baseline pair for future snapshots. Excluded
				// timing still clears both until a fresh registration establishes them.
				d.sampler.deliveredTime = d.event.Time
			}
			d.event.RawRTT = 0
		}
	}
	// Invalidate timing snapshots before either the sampler or controller sees
	// feedback, without altering their registration identity or delivery totals.
	for i := range d.event.Acked {
		p := &d.event.Acked[i]
		if p.TimingExcluded || p.TimingGeneration != d.sampler.timingGeneration {
			p.Delivery.Valid = false
		}
	}
	slices.SortFunc(d.event.Lost, func(a, b congestion.PacketInfo) int { return cmp.Compare(a.Ordinal, b.Ordinal) })
	d.sampler.feedback(&d.event)
	d.recovery.feedback(&d.event, h.rttStats.PTO(true))
	// A timer scan may run early or against a stale loss deadline. Preserve
	// MTU retirement flight changes even though they are not congestion loss.
	// A delayed local ECN result also reaches the sink without replaying an ACK.
	if d.event.HasAck || d.event.ECNChecked || len(d.event.Lost) > 0 || d.event.PriorInFlight != d.event.PostInFlight {
		d.sink.Feedback(d.event)
		if b, ok := h.congestion.(*congestion.BBRSender); ok {
			if d.event.PersistentCongestion.EndOrdinal != 0 {
				// T5 emits each proven ending ordinal once. Keep recovery and retained
				// packet ownership intact while fencing all pre-restart measurements.
				d.sampleGeneration++
				d.sampler.minimumRTT = 0
				d.sampler.sendOrigin, d.sampler.deliveredTime = 0, 0
				d.sampler.originlessRegistrations = false
				d.sampler.timingFenced = false
			}
			if b.InProbeRTT() {
				d.sampler.markLimited(congestion.SendProbeRTTLimited)
			}
		}
	}
	clear(d.event.Acked)
	clear(d.event.Lost)
	d.event.Acked = d.event.Acked[:0]
	d.event.Lost = d.event.Lost[:0]
}

// Disposal is not congestion loss or delivery.
func (h *sentPacketHandler) discardCongestionPacket(level protocol.EncryptionLevel, pn protocol.PacketNumber) {
	if h.congestionEvents != nil {
		d := h.congestionEvents
		key := congestionKey(level, pn)
		d.recovery.discard(key)
		d.advanceLocalQualification()
		if p, ok := d.packets.take(key); ok {
			d.sampler.dispose(p)
		} else {
			d.removeRetained(key, true)
		}
	}
}

func (h *sentPacketHandler) discardCongestionSpace(level protocol.EncryptionLevel) {
	if d := h.congestionEvents; d != nil {
		d.recovery.discardSpace(level)
		d.advanceLocalQualification()
		// Disposal is a commutative subtraction, so visiting order is irrelevant.
		d.packets.each(func(key congestionPacketKey, p congestion.PacketInfo) {
			if p.EncryptionLevel == level {
				d.sampler.dispose(p)
				d.packets.delete(key)
			}
		})
		for key, r := range d.sampler.retained {
			if r.packet.EncryptionLevel == level {
				d.removeRetained(key, true)
			}
		}
		if level == protocol.Encryption0RTT {
			d.sampleGeneration++
			d.sampler.sendOrigin, d.sampler.deliveredTime = 0, 0
			d.sampler.originlessRegistrations = false
			d.sampler.timingFenced = false
		}
	}
}

func (h *sentPacketHandler) resetCongestionCapture(pathChanged bool) {
	if d := h.congestionEvents; d != nil {
		d.sampleGeneration++
		if pathChanged {
			d.pathGeneration++
			if h.bbrECN != nil {
				h.bbrECN.resetPath(d.pathGeneration)
			}
		}
		d.recovery.reset()
		// Release retained scratch and map capacity at restart. Connection teardown
		// needs no independent cleanup: this state owns no resources or goroutines.
		d.packets = deliveryRecords{}
		d.event = congestion.FeedbackEvent{}
		d.scratch = nil
		d.discovered = nil
		d.sampler = deliverySampler{delivered: d.sampler.delivered, lost: d.sampler.lost}
		if b, ok := h.congestion.(*congestion.BBRSender); ok {
			b.Reset(d.pathGeneration, d.sampleGeneration, d.sampler.delivered)
		}
	}
}

// Retained ACK discovery runs only after recovery has validated the decoded ACK.
// It visits indexed records in each range, never the packet numbers in an
// absent range or records outside it.
func (h *sentPacketHandler) appendRetainedAck(ack *wire.AckFrame, level protocol.EncryptionLevel) protocol.PacketNumber {
	d := h.congestionEvents
	if d == nil {
		return protocol.InvalidPacketNumber
	}
	witness := d.recovery.ack(ack, level)
	prior := beginServiceWork(serviceRetainedDiscovery)
	space := congestionKey(level, 0).space
	for _, rng := range ack.AckRanges {
		d.discovered = retainedCovered(d.sampler.covered, space, rng.Smallest, rng.Largest, d.discovered[:0])
		for _, r := range d.discovered {
			d.event.Acked = append(d.event.Acked, r.packet)
			d.removeRetained(r.key, false)
		}
		// A later range may discover fewer records, so release this range's
		// removed records before its writes fall beyond the reused length.
		clear(d.discovered)
	}
	endServiceWork(prior)
	slices.SortFunc(d.event.Acked, func(a, b congestion.PacketInfo) int { return cmp.Compare(a.Ordinal, b.Ordinal) })
	for _, p := range d.event.Acked {
		if currentPathRecoveryReceipt(p, d.pathGeneration) {
			witness = max(witness, p.PacketNumber)
		}
	}
	return witness
}

func (h *sentPacketHandler) confirmPTOOutcomes(level protocol.EncryptionLevel, witness protocol.PacketNumber, now monotime.Time) {
	if d := h.congestionEvents; d != nil {
		d.recovery.confirmPTO(congestionKey(level, 0).space, witness, now.Add(-h.lossDelay(level)))
	}
}

func (h *sentPacketHandler) captureDeliveryRTT(p packetWithPacketNumber, now monotime.Time) {
	d := h.congestionEvents
	if d == nil || p.IsPathMTUProbePacket || p.isPathProbePacket || !now.After(p.SendTime) {
		return
	}
	for _, info := range d.event.Acked {
		if info.PacketNumber == p.PacketNumber && info.EncryptionLevel == p.EncryptionLevel && info.PathGeneration == d.pathGeneration && info.SampleGeneration == d.sampleGeneration && info.RegistrationValid && !info.TimingExcluded && info.TimingGeneration == d.sampler.timingGeneration {
			d.event.RawRTT = now.Sub(p.SendTime)
			return
		}
	}
}

func (h *sentPacketHandler) captureBBRECN(ack *wire.AckFrame, level protocol.EncryptionLevel, priorInFlight protocol.ByteCount) {
	if h.local != nil && h.local.ecn != nil && level == protocol.Encryption1RTT {
		h.local.ecn.feedback(h, ack, priorInFlight)
		return
	}
	if h.bbrECN != nil && h.congestionEvents != nil && level == protocol.Encryption1RTT {
		e := h.bbrECN.feedback(ack)
		h.congestionEvents.event.ECN = e
		h.congestionEvents.event.ECNChecked = e.Eligible
		h.congestionEvents.event.Congested = e.Eligible && e.Delta.CE > 0
	}
}

// EnableBBR installs the built-in controller before the first registration.
// Its caller must install bounded emission and BBR ECN validation.
func EnableBBR(handler SentPacketHandler, size protocol.ByteCount, pending func() protocol.ByteCount) *congestion.BBRSender {
	return EnableBBRWithPacketCeiling(handler, size, protocol.MaxPacketBufferSize, pending)
}

// EnableBBRWithPacketCeiling installs BBR with the connection-owned packet ceiling.
func EnableBBRWithPacketCeiling(handler SentPacketHandler, size, ceiling protocol.ByteCount, pending func() protocol.ByteCount) *congestion.BBRSender {
	h, ok := handler.(*sentPacketHandler)
	if !ok || h.bytesSent != 0 || h.congestionEvents != nil || h.pathRoot != nil || len(h.paths) != 0 {
		panic("invalid BBR installation")
	}
	b := congestion.NewBBRSenderWithPacketCeiling(size, ceiling)
	EnableDeliverySampling(h, b, pending)
	h.congestion = b
	return b
}

// PrepareBBRSend keeps idle authority with the sampler and recovery. Emission
// calls it before taking the current controller outputs for admission.
func (h *sentPacketHandler) PrepareBBRSend(now monotime.Time) {
	if b, ok := h.congestion.(*congestion.BBRSender); ok {
		b.BeforeSend(now, h.DeliveryIdle())
	}
}
