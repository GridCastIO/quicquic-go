package quic

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"
)

var errActiveDestConnIDUnavailable = errors.New("active destination connection ID unavailable")

type pinnedPathResponseKind uint8

const (
	// pathResponseActive was queued while its tuple was the active path.
	pathResponseActive pinnedPathResponseKind = iota
	// pathResponseCandidate was queued for a validated unpromoted candidate path.
	pathResponseCandidate
	// pathResponseDisplaced was queued on an active tuple that has since been
	// replaced by promotion. Recording displacement explicitly keeps it distinct
	// from the promoted active tuple even when local metadata was empty or
	// displacedLease is zero (e.g. zero-length CID or withdrawn active CID).
	pathResponseDisplaced
)

type pathResponseCIDStatus uint8

const (
	// pathResponseCIDReady means an eligible destination CID is currently
	// available for this response's receiving tuple.
	pathResponseCIDReady pathResponseCIDStatus = iota
	// pathResponseCIDWithhold means the response belongs to a live candidate
	// whose nonzero CID is currently exhausted; keep it queued and skip it.
	pathResponseCIDWithhold
	// pathResponseCIDOmit means no eligible destination CID remains for this
	// response (e.g. dead candidate or exhausted displaced tuple); drop it.
	pathResponseCIDOmit
)

type pinnedPathResponse struct {
	data           [8]byte
	addr           net.Addr
	info           packetInfo
	kind           pinnedPathResponseKind
	candidateID    pathID
	displacedLease displacedCIDID
}

// packetEmission owns packet construction, registration, output handoff and
// temporary storage. The closed handler retains an immutable close payload.
type packetEmission struct {
	pathCredit           *pathCreditRegistry
	pendingPathResponses []pinnedPathResponse
	route                *pathRoute // the current opportunity's; nil is path zero
	steered              bool       // the route was chosen to carry the next DATAGRAM
	held                 bool       // no path may carry ordinary work now
	terminalReceipts     []*pathAbandonReceipt
	ackReportSource      *ackhandler.ReceivedPacketHandler
	ackReportWake        chan<- struct{}
	bbr                  *bbrSendPolicy
	reservation          *sendReservation // connection-owned until handoff
	paceReservation      bool
	pacingBytes          protocol.ByteCount
	reservationTime      monotime.Time
	// One capability snapshot per BBR opportunity, taken on first use.
	inOpportunity, capsTaken bool
	caps                     connCapabilities

	// acks is this call's acknowledgment carriage: the home targets, each held to
	// its own path until a refusal releases it. It is zero outside a call.
	acks ackhandler.AckCarriage
	// ackTurnSent is the alternation fact: the last call sent an ACK turn. The next
	// call takes it into ackTurnSkip, runs no turn, and clears both.
	ackTurnSent, ackTurnSkip bool

	packer   *packetPacker
	recovery *ackhandler.SentPacketHandler
	queue    sender
	refusals *packetSizeFeedback
	local    localPacketSender
	version  protocol.Version

	policy emissionPolicy
	conn   *sendConn
	// shortSegments lets a short DATAGRAM packet set a segmented send's
	// segment size (see gsoBatch); fixed at construction.
	shortSegments bool
	// softwareSegments lets advance use withSoftwareSegments on this platform:
	// Linux, where wire GSO can be unavailable, and Darwin, which has none
	// (#1589). The constructor's own guard (confirmed primary Reno, ordinary or,
	// per softwarePathZeroCredit, multipath path zero) still selects the
	// connections; fixed at construction.
	softwareSegments bool
	// softwarePathZeroCredit admits a multipath connection's path zero into that
	// domain while no terminal control datagram awaits its receipt: Darwin only
	// (#1592), where path-credit Reno otherwise writes one datagram per member.
	// nativeOrdinarySender.softwareCreditAllowed owns the rule; fixed at construction.
	softwarePathZeroCredit bool
	// softwareBBRSegments lets an ordinary native BBR opportunity without wire
	// GSO build the multi-packet member largeNativeBBRGSO selects, as software
	// segments the writer submits as separate datagrams: Darwin, which has no
	// wire GSO (#1590). Linux keeps one packet per opportunity without GSO;
	// fixed at construction.
	softwareBBRSegments bool
	// authority gates queued work and the close submission; nil is ungrouped.
	authority *connAuthority
	// sendQoS is the connection's send thread QoS, bound to every queue; nil
	// is off.
	sendQoS *sendThreadQoS

	// The connection goroutine is the only writer of *conn. It may read the
	// slot directly; application inspection must take a snapshot via activeConn.
	// This lock publishes both the interface and the initialized replacement.
	connMutex sync.Mutex
}

// This interface exposes only the synchronous connection-owned policy effects.
// Binding the receiver once avoids allocating one method-value closure per hook.
type emissionPolicy interface {
	applyHandshakeMTUFallback()
	prepareEmission(monotime.Time) emissionIntent
	preparePacketSizeRecovery(monotime.Time) packetSizeRecoveryIntent
	maxPacketSize() protocol.ByteCount
	logPathProbe(shortHeaderPacket, net.Addr, protocol.ByteCount, qlog.DatagramPayloadChecksum)
	shouldLogShortHeader() bool
	logShortHeaderPacket(shortHeaderPacket, protocol.ECN, protocol.ByteCount)
	logPreparedShortHeaderPacket(ackhandler.PreparedPacketView, nativeHeaderFacts, protocol.ECN, protocol.ByteCount)
	noteEmissionActivity(bool, monotime.Time)
	notePreparedEmissionActivity(ackhandler.PreparedPacketView, monotime.Time)
	noteEmissionRegistration()
	emissionReceivePending() bool
	logCoalescedPacket(*coalescedPacket, protocol.ECN)
	noteFirstEmission()
	noteCoalescedActivity(bool, monotime.Time)
	noteCoalescedRegistration(protocol.EncryptionLevel, monotime.Time)
	coalescedSendMetadata(bool) sendMetadata
	sendPathGeneration() uint64
	isActivePathTuple(net.Addr, packetInfo) bool
	hasActiveDestConnID() bool
	activeConnIDPermit() connIDPermit
	pathConnIDPermit(pathID) connIDPermit
	checkOldTuplePathResponseCID(pinnedPathResponse) pathResponseCIDStatus
	acquireOldTuplePathResponseCID(pinnedPathResponse) (protocol.ConnectionID, connIDPermit, bool)
	releaseDisplacedPathResponseCID(displacedCIDID)
}

type emissionStop uint8

const (
	emissionNoData emissionStop = iota
	emissionQueueFull
	emissionHardBlocked
	emissionPaced
	emissionReceivePending
	emissionCongestionLimited
	emissionProbePending
	emissionSendAny
	emissionProbeSent
)

type emissionResult struct {
	supplyExhausted bool // set only by an otherwise-permitted ordinary pack
	progress        bool
	stop            emissionStop
	blocked         blockMode
	retry           bool
	available       <-chan struct{}
	deadline        monotime.Time
	err             error
}

type emissionIntent struct {
	transport *Transport
	connID    protocol.ConnectionID
	frame     ackhandler.Frame
	addr      net.Addr
	mtu       *mtuFinder
}

func (e *packetEmission) setToken(token []byte) { e.packer.SetToken(token) }
func (e *packetEmission) run() error            { return e.queue.Run() }

func (e *packetEmission) drain() {
	clear(e.pendingPathResponses)
	e.pendingPathResponses = e.pendingPathResponses[:0]
	if e.local != nil {
		e.local.drain()
		return
	}
	e.queue.Close()
}

// queuePathResponse records an ordinary server active-path PATH_RESPONSE with
// its receiving (peer, local) tuple so later rebinding cannot redirect it.
// At the global cap, it reclaims an obsolete entry or evicts the oldest
// withheld candidate entry so active-tuple responses are not starved.
func (e *packetEmission) queuePathResponse(data [8]byte, addr net.Addr, info packetInfo) {
	if len(e.pendingPathResponses) >= maxPathResponses && !e.reclaimPendingPathResponseForActive() {
		return
	}
	e.pendingPathResponses = append(e.pendingPathResponses, pinnedPathResponse{
		data: data,
		addr: addr,
		info: info,
		kind: pathResponseActive,
	})
}

func (e *packetEmission) isActivePendingPathResponse(resp pinnedPathResponse) bool {
	if resp.kind == pathResponseDisplaced {
		return false
	}
	return e.policy.isActivePathTuple(resp.addr, resp.info)
}

func (e *packetEmission) reclaimPendingPathResponseForActive() bool {
	withheldIdx := -1
	for i, resp := range e.pendingPathResponses {
		if e.isActivePendingPathResponse(resp) {
			continue
		}
		switch e.policy.checkOldTuplePathResponseCID(resp) {
		case pathResponseCIDReady:
			continue
		case pathResponseCIDOmit:
			e.removePendingPathResponse(i)
			return true
		case pathResponseCIDWithhold:
			if withheldIdx < 0 {
				withheldIdx = i
			}
		}
	}
	if withheldIdx >= 0 {
		e.removePendingPathResponse(withheldIdx)
		return true
	}
	return false
}

// queueCandidatePathResponse records a validated, unpromoted server candidate's
// PATH_RESPONSE with its candidate identity so emission selects a CID valid for
// that candidate tuple.
func (e *packetEmission) queueCandidatePathResponse(data [8]byte, addr net.Addr, info packetInfo, candidateID pathID) {
	if len(e.pendingPathResponses) >= maxPathResponses {
		return
	}
	e.pendingPathResponses = append(e.pendingPathResponses, pinnedPathResponse{
		data:        data,
		addr:        addr,
		info:        info,
		kind:        pathResponseCandidate,
		candidateID: candidateID,
	})
}

func (e *packetEmission) hasActivePendingPathResponses() bool {
	return slices.ContainsFunc(e.pendingPathResponses, e.isActivePendingPathResponse)
}

// bindActivePendingPathResponses marks every queued response on the outgoing
// active tuple as displaced and attaches lease before rebinding to a replacement.
func (e *packetEmission) bindActivePendingPathResponses(lease displacedCIDID) {
	var oldLeases []displacedCIDID
	for i := range e.pendingPathResponses {
		resp := &e.pendingPathResponses[i]
		if !e.isActivePendingPathResponse(*resp) {
			continue
		}
		if resp.displacedLease != 0 && resp.displacedLease != lease {
			oldLeases = append(oldLeases, resp.displacedLease)
		}
		resp.kind = pathResponseDisplaced
		resp.candidateID = 0
		resp.displacedLease = lease
	}
	for _, old := range oldLeases {
		if !e.hasDisplacedLease(old) {
			e.policy.releaseDisplacedPathResponseCID(old)
		}
	}
}

// reconcileActivePendingPathResponses promotes any displaced response whose
// explicit (non-empty) pinned tuple matches the newly active tuple back to
// active ownership and releases its displaced lease when unreferenced.
// Displaced responses with empty local metadata remain displaced so promotion
// onto an explicit local address cannot misclassify them as active.
func (e *packetEmission) reconcileActivePendingPathResponses() {
	var released []displacedCIDID
	for i := range e.pendingPathResponses {
		resp := &e.pendingPathResponses[i]
		if resp.kind != pathResponseDisplaced || !resp.info.addr.IsValid() {
			continue
		}
		if !e.policy.isActivePathTuple(resp.addr, resp.info) {
			continue
		}
		if resp.displacedLease != 0 {
			released = append(released, resp.displacedLease)
			resp.displacedLease = 0
		}
		resp.kind = pathResponseActive
	}
	for _, lease := range released {
		if !e.hasDisplacedLease(lease) {
			e.policy.releaseDisplacedPathResponseCID(lease)
		}
	}
}

func (e *packetEmission) hasDisplacedLease(lease displacedCIDID) bool {
	for _, resp := range e.pendingPathResponses {
		if resp.displacedLease == lease {
			return true
		}
	}
	return false
}

func (e *packetEmission) hasReadyOldTuplePathResponse() bool {
	for _, resp := range e.pendingPathResponses {
		if e.isActivePendingPathResponse(resp) {
			continue
		}
		if e.policy.checkOldTuplePathResponseCID(resp) == pathResponseCIDReady {
			return true
		}
	}
	return false
}

func (e *packetEmission) findPendingPathResponse(active bool) int {
	if active {
		for i, resp := range e.pendingPathResponses {
			if e.isActivePendingPathResponse(resp) {
				return i
			}
		}
		return -1
	}
	for i := 0; i < len(e.pendingPathResponses); {
		resp := e.pendingPathResponses[i]
		if e.isActivePendingPathResponse(resp) {
			i++
			continue
		}
		switch e.policy.checkOldTuplePathResponseCID(resp) {
		case pathResponseCIDReady:
			return i
		case pathResponseCIDWithhold:
			i++
		case pathResponseCIDOmit:
			e.removePendingPathResponse(i)
		}
	}
	return -1
}

func (e *packetEmission) removePendingPathResponse(idx int) {
	if idx < 0 || idx >= len(e.pendingPathResponses) {
		return
	}
	removed := e.pendingPathResponses[idx]
	copy(e.pendingPathResponses[idx:], e.pendingPathResponses[idx+1:])
	e.pendingPathResponses[len(e.pendingPathResponses)-1] = pinnedPathResponse{}
	e.pendingPathResponses = e.pendingPathResponses[:len(e.pendingPathResponses)-1]
	if removed.displacedLease != 0 && !e.hasDisplacedLease(removed.displacedLease) {
		e.policy.releaseDisplacedPathResponseCID(removed.displacedLease)
	}
}

// sendOldTuplePathResponse packs, probe-registers, and asynchronously hands off
// one pending PATH_RESPONSE whose pinned tuple is no longer active. Because it
// leaves on the old tuple, its bytes are not charged to the active path's
// congestion window or BBR credit. Capacity is reserved before packing on both
// legacy and native senders so backpressure never drops the response or wastes
// a packet number.
func (e *packetEmission) sendOldTuplePathResponse(idx int, now monotime.Time) (sent, blocked bool, err error) {
	if idx < 0 || idx >= len(e.pendingPathResponses) || !(*e.recovery).CanSendPathProbe() {
		return false, false, nil
	}
	if e.local != nil {
		e.local.finish()
	}
	if e.queue.WouldBlock() {
		return false, true, nil
	}
	resp := e.pendingPathResponses[idx]
	destConnID, permit, ok := e.policy.acquireOldTuplePathResponseCID(resp)
	if !ok {
		if e.policy.checkOldTuplePathResponseCID(resp) == pathResponseCIDOmit {
			e.removePendingPathResponse(idx)
		}
		return false, false, nil
	}
	p, buf, err := e.packer.PackPathProbePacket(
		destConnID,
		[]ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: resp.data}, Handler: emptyHandler{}}},
		e.version,
	)
	if err != nil {
		return false, false, err
	}
	e.policy.logPathProbe(p, resp.addr, buf.Len(), 0)
	if err := e.registerPacket(p, protocol.ECNNon, now); err != nil {
		buf.Release()
		return false, false, err
	}
	e.removePendingPathResponse(idx)
	e.queue.Send(buf, 0, protocol.ECNUnsupported, sendMetadata{
		pathGeneration: e.policy.sendPathGeneration(),
		target:         newSendTarget(resp.addr, resp.info),
		connIDPermit:   permit,
	})
	return true, false, nil
}

// sendActivePathResponse packs, registers in active-path congestion accounting,
// and asynchronously hands off one pending PATH_RESPONSE whose pinned tuple is
// still active. Callers invoke this only when active-path send allowance and
// pacing permit sending.
func (e *packetEmission) sendActivePathResponse(idx int, now monotime.Time) emissionResult {
	if !e.policy.hasActiveDestConnID() {
		return emissionResult{stop: emissionHardBlocked, blocked: blockModeHardBlocked}
	}
	if e.local != nil {
		e.local.finish()
	}
	if e.queue.WouldBlock() {
		return emissionResult{stop: emissionQueueFull, available: e.queue.Available(), blocked: blockModeHardBlocked}
	}
	resp := e.pendingPathResponses[idx]
	p, buf, err := e.packer.PackPathProbePacket(
		e.packer.destConnID.Get(),
		[]ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: resp.data}, Handler: emptyHandler{}}},
		e.version,
	)
	if err != nil {
		return emissionResult{err: err}
	}
	// Active-path responses are charged to the active path's in-flight bytes and
	// congestion window while still keeping their receiving tuple pinned.
	p.IsPathProbePacket = false
	e.policy.logShortHeaderPacket(p, protocol.ECNNon, buf.Len())
	if err := e.registerPacket(p, protocol.ECNNon, now); err != nil {
		buf.Release()
		return emissionResult{err: err}
	}
	e.trackSubmission(buf, p.Context, protocol.Encryption1RTT, p.PacketNumber)
	e.removePendingPathResponse(idx)
	if e.bbr != nil && e.paceReservation {
		e.pacingBytes = buf.Len()
	}
	e.handoff(buf, 0, protocol.ECNUnsupported, sendMetadata{
		target: newSendTarget(resp.addr, resp.info),
	}, nil)
	return emissionResult{progress: true, retry: true}
}

func (e *packetEmission) capacity() <-chan struct{} {
	if e.pathCredit != nil {
		e.selectRoute(monotime.Now())
		if e.held && e.route == nil && !e.pathCredit.zeroCarries() {
			return nil // nothing to wait on, and admission probes still need their turn
		}
	}
	if e.queue.WouldBlock() {
		return e.queue.Available()
	}
	return nil
}

// Finish capacity accounting here, including ACK, coalesced and final GSO batches.
func (e *packetEmission) finish(result emissionResult) emissionResult {
	if result.err == nil && (result.progress || result.stop == emissionQueueFull) {
		result.available = nil
		if available := e.capacity(); available != nil {
			result.stop, result.available, result.deadline = emissionQueueFull, available, 0
			result.blocked = blockModeHardBlocked
		} else if result.stop == emissionQueueFull && !e.queue.WouldBlock() {
			result.retry = true
			result.blocked = blockModeNone
		}
	}
	return result
}

func (e *packetEmission) send(now monotime.Time, confirmed bool) (result emissionResult) {
	if e.local != nil {
		defer e.local.finish()
	}
	if e.pathCredit != nil {
		e.beginAckCarriage()
		defer func() { e.endAckCarriage(now, &result) }()
	}
	if e.bbr != nil {
		return e.sendBounded(now, confirmed)
	}
	defer func() { result = e.finish(result) }()
	progress := false
	for {
		if !confirmed {
			e.policy.applyHandshakeMTUFallback()
		}
		if len(e.pendingPathResponses) > 0 {
			if idx := e.findPendingPathResponse(false); idx >= 0 {
				sent, blocked, err := e.sendOldTuplePathResponse(idx, now)
				if err != nil {
					return emissionResult{err: err}
				}
				if blocked {
					return emissionResult{stop: emissionQueueFull, available: e.queue.Available(), blocked: blockModeHardBlocked}
				}
				if sent {
					return emissionResult{progress: true, retry: true}
				}
			}
		}
		if e.pathCredit != nil {
			sent, err := e.pathProbeOpportunity(now)
			if err != nil || sent {
				return emissionResult{err: err, retry: err == nil, progress: progress}
			}
			e.selectRoute(now)
			if sent, err := e.announcePath(now); err != nil || sent {
				return emissionResult{err: err, retry: err == nil, progress: progress}
			}
			if sent, err := e.ackTurn(now); err != nil || sent {
				return emissionResult{err: err, retry: err == nil, progress: progress}
			}
			if e.held {
				result = e.heldOpportunity(now, confirmed)
				result.progress = result.progress || progress
				return result
			}
		}
		if e.route == nil && !e.policy.hasActiveDestConnID() {
			return emissionResult{progress: progress, stop: emissionHardBlocked, blocked: blockModeHardBlocked}
		}
		if intent := e.policy.preparePacketSizeRecovery(now); intent.probe != nil {
			return e.packetSizeRecovery(intent, now)
		}
		result = e.dispatch(now, confirmed)
		if result.err != nil {
			return result
		}
		switch result.stop {
		case emissionSendAny:
			if len(e.pendingPathResponses) > 0 {
				if idx := e.findPendingPathResponse(true); idx >= 0 {
					result = e.sendActivePathResponse(idx, now)
					result.progress = result.progress || progress
					return result
				}
			}
			result = e.sendAny(now, confirmed)
			result.progress = result.progress || progress
			return result
		case emissionProbeSent:
			progress = true
			continue
		case emissionQueueFull:
			result.retry = result.progress
		case emissionHardBlocked:
			result.blocked = blockModeHardBlocked
		case emissionCongestionLimited:
			result.blocked = blockModeCongestionLimited
		case emissionPaced, emissionNoData, emissionReceivePending, emissionProbePending:
		}
		result.progress = result.progress || progress
		return result
	}
}

func (e *packetEmission) sendAny(now monotime.Time, confirmed bool) emissionResult {
	intent := e.policy.prepareEmission(now)
	if intent.transport != nil {
		err := e.clientProbe(intent.connID, intent.frame, intent.transport, intent.addr, now)
		return emissionResult{err: err, retry: err == nil}
	}
	if intent.mtu != nil {
		result := e.mtuProbe(intent.mtu, now)
		result.retry = result.progress
		return result
	}
	if !confirmed {
		return e.coalesced(now)
	}
	return e.advance(now, (*e.conn).capabilities().GSO)
}

func (e *packetEmission) advance(now monotime.Time, gso bool) emissionResult {
	return e.advanceForPlatform(now, gso, e.softwareSegments)
}

// The platform fact is explicit so the real constructor can be characterized on
// another host without a mutable production override.
func (e *packetEmission) advanceForPlatform(now monotime.Time, gso, softwareSegments bool) emissionResult { //nolint:unparam,nolintlint // Production supplies the construction fact; tests exercise the software constructor on other hosts.
	if e.pathCredit != nil && e.pathCredit.needsReceipt() {
		gso = false // no accepted-prefix ambiguity for terminal control datagrams
	}
	// A target's capability isn't the primary's, and each tuple owns its fallback.
	if e.route != nil && (e.route.transport != nil || e.route.writeState.gsoDisabled.Load()) {
		gso = false
	}
	if e.queue.WouldBlock() {
		return emissionResult{stop: emissionQueueFull, available: e.queue.Available()}
	}
	if gso {
		return e.withGSO(now)
	}
	if softwareSegments && e.local != nil && e.route == nil && e.local.softwareCreditAllowed() && e.bbr == nil && len(e.terminalReceipts) == 0 && e.local.canSoftwareSegment() {
		return e.withSoftwareSegments(now)
	}
	return e.withoutGSO(now)
}

// Preserve the recovery owner's distinction between ordinary batches.
func emissionRecoveryStop(mode ackhandler.SendMode) emissionStop {
	//nolint:exhaustive // SendAny and pacing are consumed by the loops; remaining modes request PTO dispatch on the next opportunity.
	switch mode {
	case ackhandler.SendNone:
		return emissionHardBlocked
	case ackhandler.SendAck:
		return emissionCongestionLimited
	default:
		return emissionProbePending
	}
}

func (e *packetEmission) pacingDeadline() monotime.Time {
	deadline := e.selected().TimeUntilSend()
	if deadline.IsZero() {
		return deadlineSendImmediately
	}
	return deadline
}

// appendPacket packs, logs and registers one packet. With datagramOnly, the
// packet carries queued DATAGRAM frames (one at standard size), and errNothingToPack
// leaves a frame that doesn't fit queued.
func (e *packetEmission) appendPacket(buf *packetBuffer, maxSize protocol.ByteCount, datagramOnly bool, ecn protocol.ECN, now monotime.Time) (nativePacketReceipt, error) {
	return e.appendPacketProtected(buf, maxSize, datagramOnly, ecn, now, nil)
}

func (e *packetEmission) appendPacketProtected(buf *packetBuffer, maxSize protocol.ByteCount, datagramOnly bool, ecn protocol.ECN, now monotime.Time, protection *nativeProtectionConstruction) (nativePacketReceipt, error) {
	if e.local != nil {
		return e.appendNativePacket(buf, maxSize, datagramOnly, ecn, now, protection)
	}
	if protection != nil {
		protection.synchronous()
	}
	start := buf.Len()
	var p shortHeaderPacket
	var err error
	if datagramOnly {
		p, err = e.packer.AppendDatagramPacket(e.route, buf, maxSize, e.version)
	} else {
		err = e.packer.appendPacketInto(e.route, e.acks, buf, false, maxSize, now, e.version, &p)
	}
	if err != nil {
		return nativePacketReceipt{}, err
	}
	size := buf.Len() - start
	if e.bbr != nil && e.paceReservation && (len(p.StreamFrames) != 0 || p.IsAckEliciting()) {
		e.pacingBytes += size
	}
	if e.policy.shouldLogShortHeader() {
		e.policy.logShortHeaderPacket(p, ecn, size)
	}
	if err := e.registerShortHeaderPacket(&p, ecn, now); err != nil {
		return nativePacketReceipt{}, err
	}
	e.trackSubmission(buf, p.Context, protocol.Encryption1RTT, p.PacketNumber)
	e.bindOrdinaryAck(buf, &p)
	return nativePacketReceipt{frames: p.Frames, size: size}, nil
}

// Recovery registration stays on the connection goroutine. Only the carrier's
// submission fact crosses into the asynchronous ordinary UDP send path.
func (e *packetEmission) bindOrdinaryAck(buf *packetBuffer, p *shortHeaderPacket) {
	if e.ackReportSource == nil || p.Ack == nil || e.local != nil {
		return
	}
	if receipt := e.ackReportSource.TakeAckSubmission(p.PacketNumber); receipt != nil {
		buf.ackReport = &queuedAckReport{receipt: receipt, wake: e.ackReportWake, end: len(buf.Data)}
	}
}

func (e *packetEmission) withoutGSO(now monotime.Time) (result emissionResult) {
	for {
		maxSize := e.packetSize()
		var buf *packetBuffer
		if maxSize <= protocol.MaxPacketBufferSize {
			buf = getPacketBuffer()
		} else {
			buf = getPacketBufferForCeiling(packetCeiling(maxSize))
		}
		if !e.reserveNativeBuffer(buf) {
			buf.Release()
			result.stop, result.available = emissionQueueFull, e.queue.Available()
			return result
		}
		var protection *nativeProtectionConstruction
		if e.local != nil {
			var localProtection nativeProtectionConstruction
			localProtection.begin(e, buf)
			protection = &localProtection
		}
		ecn := e.selected().ECNMode(true)
		if _, err := e.appendPacketProtected(buf, maxSize, false, ecn, now, protection); err != nil {
			if err == errNothingToPack {
				protection.discard()
				buf.Release()
				return result
			}
			protection.discard()
			buf.Release()
			result.err = err // Storage is reclaimed; protocol registration is not refunded.
			return result
		}
		e.handoff(buf, 0, ecn, sendMetadata{}, protection)
		result.progress = true
		if e.queue.WouldBlock() {
			result.stop, result.available = emissionQueueFull, e.queue.Available()
			return result
		}
		mode := e.selected().SendMode(now)
		if mode == ackhandler.SendPacingLimited {
			result.stop, result.deadline = emissionPaced, e.pacingDeadline()
			return result
		}
		if mode != ackhandler.SendAny {
			result.stop = emissionRecoveryStop(mode)
			return result
		}
		if e.policy.emissionReceivePending() {
			result.stop, result.deadline = emissionReceivePending, deadlineSendImmediately
			return result
		}
	}
}

func (e *packetEmission) withGSO(now monotime.Time) (result emissionResult) {
	maxSize := e.packetSize()
	buf := getGSOPacketBuffer(maxSize)
	byteLimit := gsoPacketSendLimit(maxSize)
	ecn := e.selected().ECNMode(true)
	batch := newGSOBatch(maxSize, e.shortSegments)
	var protection nativeProtectionConstruction
	for {
		if buf.Len() == 0 && !e.reserveNativeBuffer(buf) {
			buf.Release()
			result.stop, result.available = emissionQueueFull, e.queue.Available()
			return result
		}
		if buf.Len() == 0 {
			protection.begin(e, buf)
		}
		var done, more bool
		limit, datagramOnly := batch.next()
		receipt, err := e.appendPacketProtected(buf, limit, datagramOnly, ecn, now, &protection)
		if err != nil {
			if err != errNothingToPack {
				protection.discard()
				buf.Release()
				result.err = err
				return result
			}
			if buf.Len() == 0 {
				protection.discard()
				buf.Release()
				return result
			}
			// A DATAGRAM-only continuation that finds no DATAGRAM of the segment
			// size only ends the batch; whatever is queued starts the next one.
			done = !datagramOnly
		} else {
			more = batch.add(receipt.size, receipt.frames)
			mode := e.selected().SendMode(now)
			if mode == ackhandler.SendPacingLimited {
				result.stop, result.deadline = emissionPaced, e.pacingDeadline()
			} else if mode != ackhandler.SendAny {
				result.stop = emissionRecoveryStop(mode)
			}
			done = mode != ackhandler.SendAny
			if !e.localPacketRoom() {
				result.stop, result.available = emissionQueueFull, e.queue.Available()
				done = true
			}
		}
		nextECN := e.selected().ECNMode(true)
		if !done && more && nextECN == ecn && batch.fits(buf.Len(), byteLimit) && !e.rotatesConnID() {
			continue
		}
		e.handoff(buf, batch.gsoSize(), ecn, sendMetadata{}, &protection)
		result.progress = true
		if done {
			return result
		}
		if e.queue.WouldBlock() {
			result.stop, result.available = emissionQueueFull, e.queue.Available()
			return result
		}
		if e.policy.emissionReceivePending() {
			result.stop, result.deadline = emissionReceivePending, deadlineSendImmediately
			return result
		}
		ecn = nextECN
		buf, batch = getGSOPacketBuffer(maxSize), newGSOBatch(maxSize, e.shortSegments)
	}
}

// rotatesConnID reports whether the next packet would leave under a different
// destination connection ID. The native endpoint revokes a segmented buffer as a
// whole, so the buffer ends there. The default queue doesn't check permits yet.
func (e *packetEmission) rotatesConnID() bool {
	if e.local == nil || e.route != nil {
		return false
	}
	_, rotates := e.packer.destConnID.Peek()
	return rotates
}

func (e *packetEmission) registerPacket(p shortHeaderPacket, ecn protocol.ECN, now monotime.Time) error {
	return e.registerShortHeaderPacket(&p, ecn, now)
}

func (e *packetEmission) registerShortHeaderPacket(p *shortHeaderPacket, ecn protocol.ECN, now monotime.Time) error {
	if e.pathCredit != nil && len(p.Frames) > 0 {
		e.captureTerminalReceipts(p.Frames)
	}
	if p.IsPathProbePacket {
		return e.register(
			p.Context,
			now,
			p.PacketNumber,
			protocol.InvalidPacketNumber,
			p.StreamFrames,
			p.Frames,
			protocol.Encryption1RTT,
			ecn,
			p.Length,
			p.IsPathMTUProbePacket,
			true,
		)
	}
	e.policy.noteEmissionActivity(len(p.StreamFrames) > 0 || ackhandler.HasAckElicitingFrames(p.Frames), now)

	largestAcked := protocol.InvalidPacketNumber
	if p.Ack != nil {
		largestAcked = p.Ack.LargestAcked()
	}
	if err := e.register(
		p.Context,
		now,
		p.PacketNumber,
		largestAcked,
		p.StreamFrames,
		p.Frames,
		protocol.Encryption1RTT,
		ecn,
		p.Length,
		p.IsPathMTUProbePacket,
		false,
	); err != nil {
		return err
	}
	e.noteContextRegistration(p.Context, p.DestConnID)
	return nil
}

// A nonzero path's CID use belongs to that path, and path zero's rotation counts
// only its own packets.
func (e *packetEmission) noteRegistration(p shortHeaderPacket) {
	e.noteContextRegistration(p.Context, p.DestConnID)
}

func (e *packetEmission) noteContextRegistration(context ackhandler.PacketContext, destConnID protocol.ConnectionID) {
	if context.PathID != 0 {
		e.pathCredit.conn.connIDManager.notePathProbe(context.PathID, destConnID)
		return
	}
	e.policy.noteEmissionRegistration()
}

// dispatch interprets recovery's opportunity before any destructive packing.
// The module consumes SendAny and PTO continuation internally.
func (e *packetEmission) dispatch(now monotime.Time, confirmed bool) emissionResult {
	mode := e.selected().SendMode(now)
	if mode != ackhandler.SendAny && e.queue.WouldBlock() {
		return emissionResult{stop: emissionQueueFull, available: e.queue.Available()}
	}
	switch mode {
	case ackhandler.SendAny:
		if e.steered {
			return e.steeredDatagram(now)
		}
		return emissionResult{stop: emissionSendAny}
	case ackhandler.SendNone:
		return emissionResult{stop: emissionHardBlocked}
	case ackhandler.SendAck, ackhandler.SendPacingLimited:
		result := emissionResult{stop: emissionCongestionLimited}
		if mode == ackhandler.SendPacingLimited {
			result.stop, result.deadline = emissionPaced, e.pacingDeadline()
		}
		result.progress, result.err = e.maybeSendAckOnlyPacket(now, confirmed)
		return result
	case ackhandler.SendPTOInitial, ackhandler.SendPTOHandshake, ackhandler.SendPTOAppData:
		if err := e.sendProbePacket(mode, now); err != nil {
			return emissionResult{err: err}
		}
		if e.queue.WouldBlock() {
			return emissionResult{progress: true, stop: emissionQueueFull, available: e.queue.Available()}
		}
		return emissionResult{progress: true, stop: emissionProbeSent}
	default:
		return emissionResult{err: fmt.Errorf("BUG: invalid send mode %d", mode)}
	}
}

func (e *packetEmission) coalesced(now monotime.Time) emissionResult {
	if e.route == nil && !e.policy.hasActiveDestConnID() {
		return emissionResult{stop: emissionHardBlocked, blocked: blockModeHardBlocked}
	}
	if e.queue.WouldBlock() {
		return emissionResult{stop: emissionQueueFull, available: e.queue.Available()}
	}
	packet, err := e.packer.PackCoalescedPacket(false, e.policy.maxPacketSize(), now, e.version)
	if err != nil || packet == nil {
		return emissionResult{err: err, supplyExhausted: err == nil}
	}
	e.policy.noteFirstEmission()
	if err := e.sendCoalesced(packet, (*e.recovery).ECNMode(packet.IsOnlyShortHeaderPacket()), now); err != nil {
		return emissionResult{err: err}
	}
	result := emissionResult{progress: true}
	//nolint:exhaustive // Preserve only the handshake flight's pacing/immediate-retry policy.
	switch (*e.recovery).SendMode(now) {
	case ackhandler.SendPacingLimited:
		result.stop, result.deadline = emissionPaced, e.pacingDeadline()
	case ackhandler.SendAny:
		result.deadline = deadlineSendImmediately
	}
	return result
}

func (e *packetEmission) maybeSendAckOnlyPacket(now monotime.Time, confirmed bool) (bool, error) {
	if e.route == nil && !e.policy.hasActiveDestConnID() {
		return false, nil
	}
	if !confirmed {
		ecn := (*e.recovery).ECNMode(false)
		packet, err := e.packer.PackCoalescedPacket(true, e.policy.maxPacketSize(), now, e.version)
		if err != nil {
			return false, err
		}
		if packet == nil {
			return false, nil
		}
		return true, e.sendCoalesced(packet, ecn, now)
	}

	ecn := e.selected().ECNMode(true)
	p, buf, err := e.packer.packAckOnlyPacket(e.route, e.acks, e.packetSize(), now, e.version)
	if err != nil {
		if err == errNothingToPack {
			return false, nil
		}
		return false, err
	}
	e.policy.logShortHeaderPacket(p, ecn, buf.Len())
	if err := e.registerPacket(p, ecn, now); err != nil {
		buf.Release()
		return false, err
	}
	e.trackSubmission(buf, p.Context, protocol.Encryption1RTT, p.PacketNumber)
	e.bindOrdinaryAck(buf, &p)
	e.handoff(buf, 0, ecn, sendMetadata{}, nil)
	return true, nil
}

func (e *packetEmission) sendProbePacket(sendMode ackhandler.SendMode, now monotime.Time) error {
	var encLevel protocol.EncryptionLevel
	//nolint:exhaustive // We only need to handle the PTO send modes here.
	switch sendMode {
	case ackhandler.SendPTOInitial:
		encLevel = protocol.EncryptionInitial
	case ackhandler.SendPTOHandshake:
		encLevel = protocol.EncryptionHandshake
	case ackhandler.SendPTOAppData:
		encLevel = protocol.Encryption1RTT
	default:
		return fmt.Errorf("connection BUG: unexpected send mode: %d", sendMode)
	}
	// Queue probe packets until we actually send out a packet,
	// or until there are no more packets to queue.
	var packet *coalescedPacket
	recovery := e.selected()
	if encLevel == protocol.Encryption1RTT && e.bareProbe(recovery) {
		// At most one extraction, as today, and never data: the PING-only history
		// has nothing to resend, and queued payload waits for the primary.
		e.queueProbe(recovery, encLevel, now)
		ping, err := e.packer.packPingPacket1RTT(e.route, e.acks, e.packetSize(), now, e.version)
		if err != nil {
			return err
		}
		return e.sendCoalesced(ping, recovery.ECNMode(true), now)
	}
	for packet == nil {
		if !e.queueProbe(recovery, encLevel, now) {
			break
		}
		var err error
		packet, err = e.packer.packPTOProbePacket(e.route, e.acks, encLevel, e.packetSize(), false, now, e.version)
		if err != nil {
			return err
		}
	}
	if packet == nil {
		var err error
		packet, err = e.packer.packPTOProbePacket(e.route, e.acks, encLevel, e.packetSize(), true, now, e.version)
		if err != nil {
			return err
		}
	}
	if packet == nil || (len(packet.longHdrPackets) == 0 && packet.shortHdrPacket == nil) {
		return fmt.Errorf("connection BUG: couldn't pack %s probe packet: %v", encLevel, packet)
	}
	return e.sendCoalesced(packet, recovery.ECNMode(packet.IsOnlyShortHeaderPacket()), now)
}

// queueProbe extracts the oldest network-eligible outstanding record for a probe.
func (e *packetEmission) queueProbe(recovery ackhandler.SentPacketHandler, encLevel protocol.EncryptionLevel, now monotime.Time) bool {
	if h, ok := recovery.(interface {
		QueueProbePacketAt(protocol.EncryptionLevel, monotime.Time) bool
	}); ok {
		return h.QueueProbePacketAt(encLevel, now)
	}
	return recovery.QueueProbePacket(encLevel)
}

func (e *packetEmission) sendCoalesced(packet *coalescedPacket, ecn protocol.ECN, now monotime.Time) error {
	if e.local != nil {
		defer e.local.finish()
	}
	handed := false
	defer func() {
		if !handed {
			packet.buffer.Release()
		}
	}()
	e.policy.logCoalescedPacket(packet, ecn)
	if e.bbr != nil && e.paceReservation {
		paced := packet.shortHdrPacket != nil && (packet.shortHdrPacket.IsAckEliciting() || len(packet.shortHdrPacket.StreamFrames) != 0)
		for _, p := range packet.longHdrPackets {
			paced = paced || p.IsAckEliciting() || len(p.streamFrames) != 0
		}
		if paced {
			e.pacingBytes = packet.buffer.Len()
		}
	}
	var hasHandshakePacket bool
	for _, p := range packet.longHdrPackets {
		if p.EncryptionLevel() == protocol.EncryptionInitial || p.EncryptionLevel() == protocol.EncryptionHandshake {
			hasHandshakePacket = true
		}
		e.policy.noteCoalescedActivity(p.IsAckEliciting(), now)
		largestAcked := protocol.InvalidPacketNumber
		if p.ack != nil {
			largestAcked = p.ack.LargestAcked()
		}
		if err := e.register(
			p.context,
			now,
			p.header.PacketNumber,
			largestAcked,
			p.streamFrames,
			p.frames,
			p.EncryptionLevel(),
			ecn,
			p.length,
			false,
			false,
		); err != nil {
			return err
		}
		e.trackSubmission(packet.buffer, p.context, p.EncryptionLevel(), p.header.PacketNumber)
		e.policy.noteCoalescedRegistration(p.EncryptionLevel(), now)
	}
	if p := packet.shortHdrPacket; p != nil {
		e.captureTerminalReceipts(p.Frames)
		e.policy.noteCoalescedActivity(p.IsAckEliciting(), now)
		largestAcked := protocol.InvalidPacketNumber
		if p.Ack != nil {
			largestAcked = p.Ack.LargestAcked()
		}
		if err := e.register(
			p.Context,
			now,
			p.PacketNumber,
			largestAcked,
			p.StreamFrames,
			p.Frames,
			protocol.Encryption1RTT,
			ecn,
			p.Length,
			p.IsPathMTUProbePacket,
			false,
		); err != nil {
			return err
		}
		e.trackSubmission(packet.buffer, p.Context, protocol.Encryption1RTT, p.PacketNumber)
		e.bindOrdinaryAck(packet.buffer, p)
	}
	if p := packet.shortHdrPacket; p != nil && p.Context.PathID != 0 {
		e.noteRegistration(*p)
	} else {
		e.policy.noteEmissionRegistration()
	}
	e.handoff(packet.buffer, 0, ecn, e.policy.coalescedSendMetadata(hasHandshakePacket), nil)
	handed = true
	return nil
}

// Direct operations borrow the destination and preserve best-effort write errors.
// Storage belongs to emission until the synchronous write has returned. On the
// private endpoint route, every commitment still precedes the offer, but storage
// transfers to the endpoint and the connection loop never waits for the write.
func (e *packetEmission) serverProbe(connID protocol.ConnectionID, frames []ackhandler.Frame, path *path, addr net.Addr, info packetInfo, checksum qlog.DatagramPayloadChecksum, now monotime.Time) error {
	return e.validationProbe(e.packer.pathZeroContext(), nil, connID, e.policy.pathConnIDPermit(path.id), frames, path, addr, info, checksum, now)
}

// admissionProbe sends the registry's selected frames on their own path and tuple.
// A refused target costs no packet number, and its challenge stays charged.
func (e *packetEmission) admissionProbe(intent *pathProbeIntent, now monotime.Time) (bool, error) {
	if intent.transport != nil {
		ready, err := e.local.probeTargetReady(intent.transport)
		if err != nil {
			return false, err
		}
		if !ready {
			intent.refused(now)
			return true, nil
		}
	}
	before := intent.probe.bytesSent
	permit := e.pathCredit.conn.connIDManager.pathPermitFor(intent.context.PathID, intent.connID)
	err := e.validationProbe(intent.context, intent.transport, intent.connID, permit, intent.frames, intent.probe, intent.addr, intent.info, 0, now)
	sent := intent.probe.bytesSent != before
	if sent {
		intent.sent()
	}
	return sent, err
}

func (e *packetEmission) validationProbe(context ackhandler.PacketContext, target *Transport, connID protocol.ConnectionID, permit connIDPermit, frames []ackhandler.Frame, path *path, addr net.Addr, info packetInfo, checksum qlog.DatagramPayloadChecksum, now monotime.Time) error {
	isChallenge := func(f ackhandler.Frame) bool {
		_, ok := f.Frame.(*wire.PathChallengeFrame)
		return ok
	}
	for len(frames) > 0 && (*e.recovery).CanSendPathProbe() {
		if !path.canProbe(monotime.Now()) {
			frames = slices.DeleteFunc(frames, isChallenge)
			if len(frames) == 0 {
				return nil
			}
		}
		prepared, buf, err := e.packer.preparePathProbePacketOn(context, connID, frames, path.sendAllowance(), e.version)
		if err != nil {
			return err
		}
		if buf == nil {
			if len(frames) == 2 {
				// Prefer the peer response when both frames cannot fit the allowance.
				frames = slices.DeleteFunc(frames, isChallenge)
				continue
			}
			return nil
		}
		// The packer shuffles control frames. Select by type, never by position.
		// Policy time is current processing time, not a queued receive timestamp.
		policyNow := monotime.Now()
		if slices.ContainsFunc(frames, isChallenge) && !path.canProbe(policyNow) {
			buf.Release()
			frames = slices.DeleteFunc(frames, isChallenge)
			continue
		}
		transferred := false
		defer func() {
			if !transferred {
				buf.Release()
			}
		}()
		if !path.reserveProbe(prepared.Length) {
			return nil
		}
		p, err := e.packer.commitShortHeaderPacket(buf, prepared)
		if err != nil {
			return err
		}
		for _, f := range frames {
			if challenge, ok := f.Frame.(*wire.PathChallengeFrame); ok {
				path.commitChallenge(challenge.Data, buf.Len(), policyNow)
			}
		}
		e.policy.logPathProbe(p, addr, buf.Len(), checksum)
		if err := e.registerPacket(p, protocol.ECNNon, now); err != nil {
			return err
		}
		if e.local != nil {
			transferred = true
			return e.local.sendProbe(buf, target, addr, info, &path.probeEpoch, permit)
		}
		return e.queue.SendProbe(buf, addr, info)
	}
	return nil
}

func (e *packetEmission) clientProbe(connID protocol.ConnectionID, frame ackhandler.Frame, tr *Transport, addr net.Addr, now monotime.Time) error {
	if !(*e.recovery).CanSendPathProbe() {
		return nil
	}
	if e.local != nil {
		// A refused target costs no packet number; the challenge stays charged.
		if ready, err := e.local.probeTargetReady(tr); !ready || err != nil {
			return err
		}
	}
	p, buf, err := e.packer.PackPathProbePacket(connID, []ackhandler.Frame{frame}, e.version)
	if err != nil {
		return err
	}
	e.policy.logPathProbe(p, nil, buf.Len(), 0)
	if err := e.registerPacket(p, protocol.ECNNon, now); err != nil {
		buf.Release()
		return err
	}
	if e.local != nil {
		var epoch *responseEpoch
		var permit connIDPermit
		if handler, ok := frame.Handler.(*pathProbeHandler); ok {
			epoch, permit = handler.epoch, e.policy.pathConnIDPermit(handler.path)
		}
		return e.local.sendProbe(buf, tr, addr, packetInfo{}, epoch, permit)
	}
	defer buf.Release()
	tr.WriteTo(buf.Data, addr)
	return nil
}

func (e *packetEmission) mtuProbe(finder *mtuFinder, now monotime.Time) emissionResult {
	if e.route == nil && !e.policy.hasActiveDestConnID() {
		return emissionResult{stop: emissionHardBlocked, blocked: blockModeHardBlocked}
	}
	if e.queue.WouldBlock() {
		return emissionResult{stop: emissionQueueFull, available: e.queue.Available()}
	}
	ping, size := finder.GetPing(now)
	p, buf, err := e.packer.packMTUProbePacket(e.route, ping, size, e.version)
	if err != nil {
		return emissionResult{err: err}
	}
	ecn := e.selected().ECNMode(true)
	e.policy.logShortHeaderPacket(p, ecn, buf.Len())
	if err := e.registerPacket(p, ecn, now); err != nil {
		buf.Release()
		return emissionResult{err: err}
	}
	if handler, ok := ping.Handler.(*mtuFinderAckHandler); ok && e.local != nil {
		e.local.registerMTUProbe(handler)
	}
	e.handoff(buf, 0, ecn, sendMetadata{mtuProbe: true}, nil)
	return emissionResult{progress: true}
}

// activeConn snapshots the path for application inspection. Mutable state inside
// sendConn (remote address and GSO fallback) provides its own synchronization.
func (e *packetEmission) activeConn() sendConn {
	e.connMutex.Lock()
	conn := *e.conn
	e.connMutex.Unlock()
	return conn
}

// beginPathDrain starts draining a legacy sendQueue worker before path cutover
// without blocking the connection loop. It returns a channel that closes when
// the worker stops, or nil when replacePath/replaceLocalPath can run immediately.
func (e *packetEmission) beginPathDrain() <-chan struct{} {
	if e.local != nil {
		return nil
	}
	if q, ok := e.queue.(*sendQueue); ok {
		return q.startClose()
	}
	return nil
}

// The connection still starts workers and owns failure/lifecycle policy. Publish
// the path as before, then drain and join the old worker before replacing its queue.
func (e *packetEmission) replacePath(conn sendConn, feedback *handshakeSendFeedback) sender {
	if e.local != nil {
		e.local.reject()
		return e.local
	}
	e.connMutex.Lock()
	*e.conn = conn
	e.connMutex.Unlock()
	e.queue.Close()
	queue := newSendQueue(conn, feedback)
	if e.refusals != nil {
		queue.(*sendQueue).refusals = e.refusals
	}
	e.queue = queue
	e.bindAuthority(e.authority)
	e.bindQueueSendQoS(queue)
	return queue
}

// replaceLocalPath publishes the target endpoint's conn. A rejected target leaves
// the path in place and fails the connection through the sender.
func (e *packetEmission) replaceLocalPath(tr *Transport, conn sendConn) sender {
	if next := e.local.replacePath(tr, conn); next != nil {
		e.connMutex.Lock()
		*e.conn = next
		e.connMutex.Unlock()
	}
	return e.local
}

// moveLocalZero publishes path zero's new tuple on another transport.
func (e *packetEmission) moveLocalZero(target *Transport, addr net.Addr, info packetInfo, conn sendConn) {
	if next := e.local.moveZero(target, addr, info, conn); next != nil {
		e.connMutex.Lock()
		*e.conn = next
		e.connMutex.Unlock()
	}
}

// rebindLocalZero publishes a peer's new address for path zero on the same endpoint.
// The rebind cancels path zero's local work that the endpoint has not taken,
// including its open builder, as unsubmitted, and restarts the tuple's first-write
// fallback.
func (e *packetEmission) rebindLocalZero(addr net.Addr, info packetInfo) {
	e.local.rebindZero(addr, info, *e.conn)
}

// leaveRoute returns any reservation before a route's tuple changes under it.
func (e *packetEmission) leaveRoute() {
	e.route = nil
	e.local.useRoute(nil)
}

// In-place rebinding retains the active queue. On legacy snapshot-aware conns,
// it atomically publishes the destination tuple together with the connection's
// current path generation (before any new-generation packet is enqueued), so
// same-generation untargeted writes follow the rebound address while superseded
// prior-generation untargeted entries are discarded before submission.
func (e *packetEmission) rebindPath(addr net.Addr, info packetInfo) {
	if e.local == nil {
		if r, ok := (*e.conn).(routeSnapshotSender); ok {
			var generation uint64
			if e.policy != nil {
				generation = e.policy.sendPathGeneration()
			}
			r.rebindRoute(addr, info, generation)
			return
		}
	}
	(*e.conn).ChangeRemoteAddr(addr, info)
}

func (e *packetEmission) close(cause error) ([]byte, error) {
	// The close owner doesn't select a retired zero. Reading its released CID state
	// would be wrong, so this still refuses for any other caller.
	if e.pathCredit != nil && e.pathCredit.zeroRetired() {
		return nil, errPathZeroRetired
	}
	if e.pathCredit == nil && !e.policy.hasActiveDestConnID() {
		return nil, errActiveDestConnIDUnavailable
	}
	var packet *coalescedPacket
	var err error
	if transportErr, ok := errors.AsType[*qerr.TransportError](cause); ok {
		packet, err = e.packer.PackConnectionClose(transportErr, e.policy.maxPacketSize(), e.version)
	} else if applicationErr, ok := errors.AsType[*qerr.ApplicationError](cause); ok {
		packet, err = e.packer.PackApplicationClose(applicationErr, e.policy.maxPacketSize(), e.version)
	} else {
		packet, err = e.packer.PackConnectionClose(&qerr.TransportError{
			ErrorCode:    qerr.InternalError,
			ErrorMessage: fmt.Sprintf("connection BUG: unspecified error type (msg: %s)", cause.Error()),
		}, e.policy.maxPacketSize(), e.version)
	}
	if err != nil {
		return nil, err
	}
	ecn := (*e.recovery).ECNMode(packet.IsOnlyShortHeaderPacket())
	e.policy.logCoalescedPacket(packet, ecn)
	if e.local != nil {
		// The endpoint owns the packet from here, and the closed handler keeps its
		// own copy. Logical destruction doesn't wait for the native write.
		retained := bytes.Clone(packet.buffer.Data)
		return retained, e.local.sendClose(packet.buffer, ecn)
	}
	defer packet.buffer.Release()
	// Close-only authority survives fencing; revocation stops this submission.
	if !e.authority.permitsClose() {
		return nil, errCandidateRevoked
	}
	retained := bytes.Clone(packet.buffer.Data)
	if w, ok := (*e.conn).(authorizedWriter); ok {
		// Each further submission, such as the permission retry, is authorized
		// with close-only authority, never with work authority.
		_, err := w.writeAuthorized(packet.buffer.Data, 0, ecn, submissionPermit{authority: e.authority, close: true}, nil)
		return retained, err
	}
	return retained, (*e.conn).Write(packet.buffer.Data, 0, ecn)
}

func (e *packetEmission) trackSubmission(buf *packetBuffer, context ackhandler.PacketContext, level protocol.EncryptionLevel, pn protocol.PacketNumber) {
	if e.local == nil {
		ackhandler.TrackSubmission(*e.recovery, context.PathID, level, pn, len(buf.Data), &buf.lossSubmission)
	}
}
