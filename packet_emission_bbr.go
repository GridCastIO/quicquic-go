package quic

import (
	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/congestion"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
)

// boundedRecovery is internal module plumbing, not a controller plugin API.
// The real recovery owner supplies every gate; emission owns byte quantization.
type boundedRecovery interface {
	PrepareBBRSend(monotime.Time)
	SendAllowance(monotime.Time) (ackhandler.SendMode, protocol.ByteCount)
}

func (e *packetEmission) handoff(buf *packetBuffer, gso uint16, ecn protocol.ECN, metadata sendMetadata, protection *nativeProtectionConstruction) {
	// The run loop stamps every handoff, including Reno and discovery probes.
	metadata.pathGeneration = e.policy.sendPathGeneration()
	if e.route != nil {
		metadata.connIDPermit = e.route.permit
	} else {
		metadata.connIDPermit = e.policy.activeConnIDPermit()
	}

	if e.bbr != nil {
		if e.reservation == nil {
			panic("BBR handoff without reservation")
		}
		p := e.grantor(e.reservation)
		e.reservation.resize(buf.Len())
		if e.reservation.isolated {
			p.sentProbe(buf.Len(), e.reservationTime)
		} else if e.paceReservation {
			p.sent(e.pacingBytes, e.reservationTime)
		}
		metadata.credit = e.reservation
		if p == e.bbr {
			// Only path zero's credit generation is the connection's path generation.
			metadata.pathGeneration = e.reservation.generation
		}
		e.reservation = nil
	}
	if e.pathCredit != nil {
		e.pathCredit.noteScheduled(e.route, buf.Len())
	}
	metadata.terminalReceipts = e.terminalReceipts
	e.terminalReceipts = nil
	if protection != nil && protection.hasPlan() {
		protection.send(e, buf, gso, ecn, metadata)
		return
	}
	e.queue.Send(buf, gso, ecn, metadata)
}

func (e *packetEmission) localBlocked() emissionResult {
	return e.localBlockedOn(e.routePolicy())
}

func (e *packetEmission) localBlockedOn(p *bbrSendPolicy) emissionResult {
	return emissionResult{stop: emissionQueueFull, blocked: blockModeHardBlocked, available: p.credit.available}
}

// reserveLocal takes construction allowance from the selected route's credit.
func (e *packetEmission) reserveLocal(n protocol.ByteCount, ordinary, isolated bool, now monotime.Time) bool {
	return e.reserveOn(e.routePolicy(), n, ordinary, isolated, now)
}

func (e *packetEmission) reserveOn(p *bbrSendPolicy, n protocol.ByteCount, ordinary, isolated bool, now monotime.Time) bool {
	e.reservation = p.credit.reserve(n, p.creditLimit(), ordinary, isolated)
	e.paceReservation, e.reservationTime, e.pacingBytes = ordinary, now, 0
	return e.reservation != nil
}

// boundedGSOOn applies Reno's route rule to the opportunity's capability: a
// target transport or a tuple's own fallback disables segmentation, as does a
// terminal control datagram awaiting its receipt.
func (e *packetEmission) boundedGSOOn(r *pathRoute) bool {
	if e.pathCredit != nil && e.pathCredit.needsReceipt() {
		return false
	}
	if r != nil && (r.transport != nil || r.writeState.gsoDisabled.Load()) {
		return false
	}
	return e.opportunityCapabilities().GSO
}

// pathTurn is how a multipath connection's path turns ended an opportunity.
type pathTurn uint8

const (
	pathTurnNone      pathTurn = iota // the opportunity continues on the selected route
	pathTurnHeld                      // the selected route's opportunity, holding ordinary work
	pathTurnSignaling                 // an admission probe or announcement, which isn't the selected route's opportunity
)

// boundedPathTurns gives a multipath connection Reno's turns in Reno's order:
// admission probes, route selection, the announcement a cutover owes, an ACK turn
// and the held opportunity. Each packet charges the credit and pacing of the route that
// carries it.
func (e *packetEmission) boundedPathTurns(now monotime.Time, confirmed bool) (emissionResult, pathTurn) {
	if sent, err := e.pathProbeOpportunity(now); err != nil || sent {
		return emissionResult{err: err, retry: err == nil}, pathTurnSignaling
	}
	e.selectRoute(now)
	if m := e.pathCredit.nextAnnouncement(now); m != nil {
		route := e.pathCredit.routeOf(m.id)
		size := e.policy.maxPacketSize()
		if route != nil {
			size = route.mtu.CurrentSize()
		}
		// The announcement never waits on pacing. Its payload is the announced
		// route's ordinary paced work; when that route's pacing or ordinary credit
		// refuses a whole packet, it is a PING alone, exempt as ACKs are.
		p := e.policyOn(route)
		paced := p.deadline(size, now) == 0 && e.reserveOn(p, size, true, false, now)
		if !paced && !e.reserveOn(p, size, false, false, now) {
			// Like a full endpoint, local credit is no reason to hold the
			// selected route's work; the announcement retries after backoff.
			e.pathCredit.noteAnnounced(m, now)
		} else {
			if sent, err := e.announce(m, now, !paced); err != nil || sent {
				return emissionResult{err: err, retry: err == nil}, pathTurnSignaling
			}
			e.reservation.completeLocal()
			e.reservation = nil
		}
	}
	if sent, err := e.ackTurn(now); err != nil || sent {
		return emissionResult{err: err, retry: err == nil}, pathTurnSignaling
	}
	if e.held {
		if !e.reserveLocal(e.packetSize(), false, false, now) {
			return e.localBlocked(), pathTurnHeld
		}
		return e.heldOpportunity(now, confirmed), pathTurnHeld
	}
	return emissionResult{}, pathTurnNone
}

func (e *packetEmission) resetLocalPath(generation uint64, now monotime.Time) {
	if e.bbr == nil {
		return
	}
	e.bbr.resetGeneration(generation, now)
}

func (p *bbrSendPolicy) resetGeneration(generation uint64, now monotime.Time) {
	p.credit.resetGeneration(generation)
	p.tokens = int64(p.quantum) * 1e9
	p.updated, p.refilledAt = now, now
	// An open supply gap belongs to the old path's samples.
	p.supplyGap = congestion.SendUnknown
}

// sendBounded performs at most one owned handoff per opportunity. Continuation
// goes through the connection loop, which services receive, timer and close
// events on every pass.
// ACK/PTO exemptions bypass only ordinary pacing, never local byte ownership.
func (e *packetEmission) sendBounded(now monotime.Time, confirmed bool) emissionResult {
	e.inOpportunity = true
	result, turn := e.sendBoundedStep(now, confirmed)
	e.reservation.completeLocal() // unused construction allowance / packing failure
	e.reservation = nil
	if result.err == nil {
		// The opportunity's route, before capacity selects again.
		route := e.route
		if available := e.capacity(); available != nil {
			result.stop, result.available, result.deadline = emissionQueueFull, available, 0
			result.blocked, result.retry = blockModeHardBlocked, false
		}
		// A signaling turn says nothing about any route's supply: the probe
		// or announcement can leave on a route other than the selected one.
		if turn != pathTurnSignaling {
			e.observeDeliveryResult(route, result, now)
		}
	}
	e.inOpportunity, e.capsTaken = false, false
	return result
}

func (e *packetEmission) sendBoundedStep(now monotime.Time, confirmed bool) (emissionResult, pathTurn) {
	turn := pathTurnNone
	if len(e.pendingPathResponses) > 0 {
		if idx := e.findPendingPathResponse(false); idx >= 0 {
			sent, blocked, err := e.sendOldTuplePathResponse(idx, now)
			if err != nil {
				return emissionResult{err: err}, turn
			}
			if blocked {
				return emissionResult{stop: emissionQueueFull, available: e.queue.Available(), blocked: blockModeHardBlocked}, turn
			}
			if sent {
				return emissionResult{progress: true, retry: true}, pathTurnSignaling
			}
		}
	}
	if e.queue.WouldBlock() {
		return emissionResult{stop: emissionQueueFull, available: e.queue.Available(), blocked: blockModeHardBlocked}, turn
	}
	if !confirmed {
		e.policy.applyHandshakeMTUFallback()
	}
	if e.pathCredit != nil {
		var turnResult emissionResult
		if turnResult, turn = e.boundedPathTurns(now, confirmed); turn != pathTurnNone {
			return turnResult, turn
		}
		// Selection can move the opportunity off the route whose native
		// construction capacity the first check reserved, so take it again.
		if e.queue.WouldBlock() {
			return emissionResult{stop: emissionQueueFull, available: e.queue.Available(), blocked: blockModeHardBlocked}, turn
		}
	}
	if e.route == nil && !e.policy.hasActiveDestConnID() {
		return emissionResult{stop: emissionHardBlocked, blocked: blockModeHardBlocked}, turn
	}
	if intent := e.policy.preparePacketSizeRecovery(now); intent.probe != nil {
		return e.packetSizeRecovery(intent, now), turn
	}
	// Emission selects the chosen route's policy; it never chooses the route.
	p := e.routePolicy()
	recovery := e.selected().(boundedRecovery)
	size := e.packetSize()
	if b := p.controller; b != nil {
		if b.GetCongestionWindow() == 0 {
			return emissionResult{stop: emissionHardBlocked, blocked: blockModeHardBlocked}, turn
		}
		recovery.PrepareBBRSend(now)
		b.SetMaxDatagramSize(size)
		p.update(b.PacingRate(), size, now)
	}
	// An MTU change changes future quantization, never historical pending bytes.
	p.budget(now)
	p.quantum = max(2*size, protocol.ByteCount(min(uint64(65536), p.rate/1000)))
	p.tokens = min(p.tokens, int64(p.quantum)*1e9)
	mode, allowance := recovery.SendAllowance(now)
	var intent emissionIntent
	if mode == ackhandler.SendAny {
		intent = e.policy.prepareEmission(now)
		if intent.transport != nil {
			err := e.clientProbe(intent.connID, intent.frame, intent.transport, intent.addr, now)
			return emissionResult{err: err, retry: err == nil}, turn
		}
	}
	plan := e.planBounded(e.route, p, mode, allowance, size, intent.mtu, e.steered, confirmed, now)
	switch plan.step {
	case stepSend:
	case stepHardBlocked:
		return emissionResult{stop: emissionHardBlocked, blocked: blockModeHardBlocked}, turn
	case stepAck:
		// ACKs retain their exemption when the remaining window cannot fit M.
		if !e.reserveLocal(size, false, false, now) {
			return e.localBlocked(), turn
		}
		progress, err := e.maybeSendAckOnlyPacket(now, confirmed)
		return emissionResult{progress: progress, err: err, stop: emissionCongestionLimited, blocked: blockModeCongestionLimited}, turn
	case stepProbe:
		if !e.reserveLocal(size, false, false, now) {
			return e.localBlocked(), turn
		}
		err := e.sendProbePacket(mode, now)
		return emissionResult{progress: err == nil, retry: err == nil, err: err}, turn
	case stepPaced, stepMTUPaced:
		if !e.reserveLocal(size, false, false, now) {
			return e.localBlocked(), turn
		}
		progress, err := e.maybeSendAckOnlyPacket(now, confirmed)
		return emissionResult{progress: progress, err: err, stop: emissionPaced, deadline: plan.deadline}, turn
	case stepMTUProbe:
		if !e.reserveLocal(plan.request, false, true, now) {
			return e.waitForReservation(now, confirmed, size, plan.request, false, true), turn
		}
		result := e.mtuProbe(intent.mtu, now)
		result.retry = result.progress
		return result, turn
	case stepSteered:
		e.confirmSupplyGap(now)
		// The steered DATAGRAM leaves alone, so no stream data follows it off
		// the primary; selection then runs again for whatever is next.
		if !e.reserveLocal(size, true, false, now) {
			return e.waitForReservation(now, confirmed, size, size, true, false), turn
		}
		result := e.steeredDatagram(now)
		result.retry = result.progress
		return result, turn
	}
	e.confirmSupplyGap(now)
	if len(e.pendingPathResponses) > 0 {
		if idx := e.findPendingPathResponse(true); idx >= 0 {
			if !e.reserveLocal(protocol.MinInitialPacketSize, true, false, now) {
				return e.waitForReservation(now, confirmed, size, protocol.MinInitialPacketSize, true, false), turn
			}
			return e.sendActivePathResponse(idx, now), turn
		}
	}
	request := plan.request
	if confirmed && e.largeNativeBBRGSO(e.route, size) {
		e.reservation = p.credit.reserveUpTo(request, p.creditLimit(), size)
		e.paceReservation, e.reservationTime, e.pacingBytes = true, now, 0
		if e.reservation == nil {
			// The ordinary request permits any whole-packet portion. Rearming
			// its former maximum could lose a completion that makes M fit.
			return e.waitForReservation(now, confirmed, size, size, true, false), turn
		}
		request = e.reservation.bytes
	} else if !e.reserveLocal(request, true, false, now) {
		return e.waitForReservation(now, confirmed, size, request, true, false), turn
	}
	if !confirmed {
		result := e.coalesced(now)
		result.deadline = 0 // legacy recovery pacing does not govern this policy
		result.retry = result.progress
		return result, turn
	}
	return e.boundedDatagrams(now, size, request, plan.segmented), turn
}

// boundedStep is the work a BBR opportunity does once its path turns are done.
type boundedStep uint8

const (
	stepSend        boundedStep = iota // an ordinary batch
	stepHardBlocked                    // recovery allows nothing
	stepAck                            // congestion-limited: ACKs only
	stepProbe                          // a PTO probe
	stepMTUPaced                       // a due MTU probe waits for pacing; ACKs only
	stepMTUProbe                       // the isolated MTU probe
	stepPaced                          // ordinary work waits for pacing; ACKs only
	stepSteered                        // the steered DATAGRAM alone
)

// boundedPlan is an opportunity's step and its maximum local reservation.
// Ordinary native standard-size sends may reserve a whole-packet portion.
type boundedPlan struct {
	step                          boundedStep
	request                       protocol.ByteCount // zero for a step that sends only ACKs or a probe
	ordinary, isolated, segmented bool
	deadline                      monotime.Time // a paced step's wake
	// ceiling is request before the congestion allowance bounds it. Send-time
	// preparation can raise the window, never the pacing budget of a route with
	// pending bytes, so the request the opportunity takes never exceeds it.
	ceiling protocol.ByteCount
}

// planBounded decides a BBR opportunity on route from recovery's mode and
// allowance, the route's pacing p, a due MTU probe and GSO capability. It
// spends and reserves nothing. sendBounded executes the plan, and a path's
// readiness consumes the same plan, so readiness can't promise a reservation
// the opportunity won't get.
func (e *packetEmission) planBounded(route *pathRoute, p *bbrSendPolicy, mode ackhandler.SendMode, allowance, size protocol.ByteCount, mtu *mtuFinder, steered, confirmed bool, now monotime.Time) boundedPlan {
	switch mode {
	case ackhandler.SendNone:
		return boundedPlan{step: stepHardBlocked}
	case ackhandler.SendAck:
		return boundedPlan{step: stepAck}
	case ackhandler.SendPTOInitial, ackhandler.SendPTOHandshake, ackhandler.SendPTOAppData:
		return boundedPlan{step: stepProbe}
	case ackhandler.SendAny:
		// Continue below, preserving recovery's flight and anti-amplification gates.
	case ackhandler.SendPacingLimited:
		panic("invalid unpaced recovery mode")
	}
	if mtu != nil {
		if deadline := p.deadline(min(mtu.probeSize(), p.quantum), now); deadline != 0 {
			return boundedPlan{step: stepMTUPaced, deadline: deadline}
		}
		return boundedPlan{step: stepMTUProbe, request: mtu.probeSize(), ceiling: mtu.probeSize(), isolated: true}
	}
	if allowance < size {
		return boundedPlan{step: stepAck}
	}
	if deadline := p.deadline(size, now); deadline != 0 {
		return boundedPlan{step: stepPaced, deadline: deadline}
	}
	if steered {
		return boundedPlan{step: stepSteered, request: size, ceiling: size, ordinary: true}
	}
	limit, ceiling := size, size
	var segmented bool
	if confirmed {
		if e.pathCredit == nil && route == nil && e.local == nil {
			segmented = e.opportunityCapabilities().GSO
		} else {
			segmented = e.boundedSegmentsOn(route, size)
		}
	}
	if segmented {
		ceiling = min(p.budget(now), e.boundedGSOSendLimit(route, size))
		ceiling -= ceiling % size
		limit = min(ceiling, allowance-allowance%size)
	}
	return boundedPlan{step: stepSend, request: limit, ceiling: ceiling, ordinary: true, segmented: segmented}
}

func (e *packetEmission) boundedDatagrams(now monotime.Time, size, limit protocol.ByteCount, segmented bool) emissionResult {
	exhausted := false
	// Nonzero routes can disable GSO asynchronously after planning; recheck
	// live route fallback before committing a segmented buffer.
	if segmented && e.route != nil {
		segmented = e.boundedSegmentsOn(e.route, size)
	}
	var buf *packetBuffer
	if segmented {
		if e.largeNativeBBRGSO(e.route, size) && limit > protocol.MaxLargePacketBufferSize {
			buf = getCoalescedPacketBuffer()
		} else if size <= protocol.MaxPacketBufferSize {
			buf = getLargePacketBuffer()
		} else {
			buf = getGSOPacketBuffer(size)
		}
	} else if size <= protocol.MaxPacketBufferSize {
		buf = getPacketBuffer()
	} else {
		buf = getPacketBufferForCeiling(packetCeiling(size))
	}
	if !e.reserveNativeBuffer(buf) {
		buf.Release()
		return emissionResult{stop: emissionQueueFull, available: e.queue.Available()}
	}
	var protection *nativeProtectionConstruction
	if e.local != nil {
		var localProtection nativeProtectionConstruction
		localProtection.begin(e, buf)
		protection = &localProtection
	}
	recovery := e.selected()
	ecn := recovery.ECNMode(true)
	// The reservation covers whole maximum-size packets; handoff resizes it to
	// the physical bytes, so shorter segments release the remainder.
	batch := newGSOBatch(size, e.shortSegments)
	for {
		next, datagramOnly := batch.next()
		receipt, err := e.appendPacketProtected(buf, next, datagramOnly, ecn, now, protection)
		if err != nil {
			if err != errNothingToPack || buf.Len() == 0 {
				protection.discard()
				buf.Release()
				if err == errNothingToPack {
					err = nil
					exhausted = true
				}
				return emissionResult{err: err, supplyExhausted: exhausted}
			}
			// A DATAGRAM-only continuation that finds no DATAGRAM of the
			// segment size only ends the batch, like a short packet does.
			exhausted = !datagramOnly
			break
		}
		more := batch.add(receipt.size, receipt.frames)
		if !segmented || !more || !e.localPacketRoom() || !batch.fits(buf.Len(), limit) {
			break
		}
		mode, allowance := recovery.(boundedRecovery).SendAllowance(now)
		if mode != ackhandler.SendAny || allowance < size || recovery.ECNMode(true) != ecn || e.rotatesConnID() {
			break
		}
	}
	e.handoff(buf, batch.gsoSize(), ecn, sendMetadata{}, protection)
	// Continue as Reno's receive-yield stop does: the connection makes its next
	// full pass (close, receive, timers, capacity) without a scheduling token,
	// timer re-arm or select between consecutive datagrams.
	return emissionResult{progress: true, deadline: deadlineSendImmediately, supplyExhausted: exhausted}
}

// opportunityCapabilities queries the connection once per BBR opportunity and
// reuses that snapshot within it; a concurrent change (a GSO error, managed ECN
// or receive state, lease DF) is seen by the next opportunity. Outside an
// opportunity it queries live.
func (e *packetEmission) opportunityCapabilities() connCapabilities {
	if e.inOpportunity && e.capsTaken {
		return e.caps
	}
	caps := (*e.conn).capabilities()
	if e.inOpportunity {
		e.caps, e.capsTaken = caps, true
	}
	return caps
}

// A refused ordinary or isolated-probe request must not suppress control
// traffic or its timers. If no ACK is due, rearm under the completion lock after
// releasing the unused ACK reservation; otherwise that release would spin the
// connection on its own stale wakeup. A concurrent completion cannot be lost.
func (e *packetEmission) waitForReservation(now monotime.Time, confirmed bool, size, requested protocol.ByteCount, ordinary, isolated bool) emissionResult {
	if !e.reserveLocal(size, false, false, now) {
		return e.localBlocked()
	}
	progress, err := e.maybeSendAckOnlyPacket(now, confirmed)
	if err != nil || progress {
		return emissionResult{progress: progress, retry: progress, err: err}
	}
	e.reservation.completeLocal()
	e.reservation = nil
	p := e.routePolicy()
	result := e.localBlockedOn(p)
	if p.credit.waitForReservation(requested, p.creditLimit(), size, ordinary, isolated) {
		result.blocked = blockModeCongestionLimited
	}
	return result
}
