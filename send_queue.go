package quic

import (
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
)

type sender interface {
	Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN, metadata sendMetadata)
	SendProbe(*packetBuffer, net.Addr, packetInfo) error
	Run() error
	WouldBlock() bool
	Available() <-chan struct{}
	Close()
}

// sendTarget pins one queued packet to its receiving (peer, local) tuple so
// concurrent path rebinding cannot redirect it at socket submission time.
type sendTarget struct {
	addr net.Addr
	info packetInfo
	oob  []byte
}

func newSendTarget(addr net.Addr, info packetInfo) *sendTarget {
	return &sendTarget{addr: addr, info: info, oob: info.OOB()}
}

// sendMetadata is captured by the connection loop, never read from it by the worker.
type sendMetadata struct {
	terminalReceipts           []*pathAbandonReceipt // nil unless the packet carries PATH_ABANDON
	credit                     *sendReservation
	target                     *sendTarget // nil uses the active connection tuple
	connIDPermit               connIDPermit
	handshake                  bool
	mtuProbe                   bool
	shortSoftwareDatagramGroup bool
	pathGeneration             uint64
}

// handshakeSendFeedback retains the latest eligible failure without retaining buffers.
// Publishing and consuming the coalesced wakeup under the lock prevents lost wakeups.
type handshakeSendFeedback struct {
	mu         sync.Mutex
	generation uint64
	pending    bool
	wakeup     chan struct{}
}

func (f *handshakeSendFeedback) publish(generation uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.generation, f.pending = generation, true
	select {
	case f.wakeup <- struct{}{}:
	default:
	}
}

func (f *handshakeSendFeedback) take() (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	generation, pending := f.generation, f.pending
	f.pending = false
	select {
	case <-f.wakeup:
	default:
	}
	return generation, pending
}

type queueEntry struct {
	metadata sendMetadata
	buf      *packetBuffer
	gsoSize  uint16
	ecn      protocol.ECN
}

// Exactly one protected ACK can await submission on a connection. end is the
// byte immediately after its carrier, also when this buffer holds GSO segments.
type queuedAckReport struct {
	receipt *ackhandler.AckSubmission
	wake    chan<- struct{}
	end     int

	// The writer timestamps a failed attempt. The queue publishes it after
	// any size feedback, so a woken connection sees its new packet ceiling.
	failedAt    monotime.Time
	refusedSize int
}

func (b *packetBuffer) finishAckReport(accepted bool) {
	b.ackReport.receipt.Complete(accepted, monotime.Now())
	b.wakeAckReportOwner()
}

// failAckWrite settles only the ACK carrier in this socket attempt. An
// unattempted segment keeps its receipt until buffer release.
func (b *packetBuffer) failAckWrite(start, length int, gsoSize uint16, noProgress bool, err error) {
	if b == nil || b.ackReport == nil || (noProgress && errors.Is(err, errSubmissionDenied)) {
		return
	}
	end := b.ackReport.end - start
	if end <= 0 || end > length {
		return
	}
	if gsoSize != 0 {
		length = int(gsoSize) // whole-train errors cannot establish a short tail caused the refusal
	}
	report := b.ackReport
	report.failedAt = monotime.Now()
	if noProgress && isSendMsgSizeErr(err) {
		report.refusedSize = length
		report.receipt.RecordSizeRefusal(report.failedAt)
	}
}

func (b *packetBuffer) publishFailedAck() {
	report := b.ackReport
	switch {
	case report.refusedSize == 0:
		report.receipt.Complete(false, report.failedAt)
	case report.refusedSize > protocol.MaxPacketBufferSize:
		report.receipt.PublishJumboSizeRefusal()
	default:
		report.receipt.PublishSizeRefusal()
	}
	b.wakeAckReportOwner()
}

func (b *packetBuffer) uncertainAckReport() {
	b.ackReport.receipt.Uncertain(monotime.Now())
	b.wakeAckReportOwner()
}

func (b *packetBuffer) wakeAckReportOwner() {
	wake := b.ackReport.wake
	b.ackReport = nil
	select {
	case wake <- struct{}{}:
	default:
	}
}

// release retires storage before returning its local byte credit.
func (e queueEntry) release() {
	e.buf.Release()
	e.metadata.credit.complete()
}

// batchSender is an optional sendConn capability: submit several packets that
// share an ECN marking (and use no GSO segmentation) as one batched send.
// sendBatch returns how many leading packets the kernel accepted
// (0 <= accepted <= len(bufs)); accepted packets are on the wire and must
// never be resent. A nil error with accepted < len(bufs) means the kernel
// observably declined the remainder (a short count, or an errno that the
// kernel only reports when nothing was sent); the worker then retries the
// first unaccepted entry through the per-packet path, where size errors and
// handshake MTU feedback attach to the correct entry. With a non-nil error
// a valid prefix is still definitive, but progress in its suffix is unknown.
// The worker fails the send path without retrying that suffix.
type batchSender interface {
	batchSendAvailable() bool
	sendBatch(bufs [][]byte, ecn protocol.ECN) (int, error)
}

type sendQueue struct {
	queue       chan queueEntry
	closeOnce   sync.Once
	closeCalled chan struct{} // closed when drain/Close is initiated
	runStopped  chan struct{} // closed when the run loop returns
	available   chan struct{}
	conn        sendConn
	// authorized is conn when it authorizes each of several submissions.
	authorized authorizedWriter
	// targeted is conn when it authorizes submissions to an explicit tuple.
	targeted targetedAuthorizedWriter
	// routes is conn when it exposes an immutable route snapshot binding
	// untargeted generation checks and socket submissions together.
	routes   routeSnapshotSender
	feedback *handshakeSendFeedback
	refusals interface {
		publish(generation uint64, size protocol.ByteCount)
	}
	// authority is checked again before each socket submission of queued
	// work; nil is ungrouped.
	authority *connAuthority
	// qos is the connection's send thread QoS; nil leaves the thread alone.
	qos *sendThreadQoS

	// Scratch reused across batched sends; the run loop is the only user.
	batchScratch []queueEntry
	bufsScratch  [][]byte
}

var _ sender = &sendQueue{}

// sendQueueCapacity is the queue depth of every connection, whatever its
// congestion controller. It bounds how many packets the connection loop can
// queue ahead of the send worker; on a batch-capable socket the worker
// signals room only once it has finished with each batched group. It bounds
// entries only: congestion control (and, for BBR, local send credit) still
// bounds the bytes behind them.
const sendQueueCapacity = 32

// maxSendBatch caps how many queued packets one batched group coalesces. It
// follows the queue's depth, so a full queue of packets that share their
// (gsoSize, ecn) forms one group, with one room signal when the worker
// finishes it, instead of several smaller groups. It also bounds a group that
// keeps growing while the connection loop refills the queue during the drain.
const maxSendBatch = sendQueueCapacity

// authorizedWriter is a sendConn that can make several socket submissions for
// one write, and authorizes each of them. On a non-nil error it returns the
// byte length of the datagram or GSO segment whose submission failed.
type authorizedWriter interface {
	writeAuthorized(b []byte, gsoSize uint16, ecn protocol.ECN, permit submissionPermit, carrier *packetBuffer) (protocol.ByteCount, error)
}

// targetedAuthorizedWriter is a sendConn that authorizes a socket submission to
// an explicit peer address and local control-message metadata instead of the
// mutable active tuple.
type targetedAuthorizedWriter interface {
	writeAuthorizedTo(b []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN, permit submissionPermit, carrier *packetBuffer) error
}

// routeSnapshotSender is a sendConn whose active destination and path
// generation are published atomically as one immutable snapshot.
type routeSnapshotSender interface {
	routeSnapshot() *remoteAddrInfo
	rebindRoute(addr net.Addr, info packetInfo, generation uint64)
	writeAuthorizedSnapshot(b []byte, route *remoteAddrInfo, gsoSize uint16, ecn protocol.ECN, permit submissionPermit, carrier *packetBuffer) (protocol.ByteCount, error)
	batchSendAvailableForRoute(route *remoteAddrInfo) bool
	sendBatchForRoute(bufs [][]byte, ecn protocol.ECN, route *remoteAddrInfo) (int, error)
}

func newSendQueue(conn sendConn, feedback *handshakeSendFeedback) sender {
	authorized, _ := conn.(authorizedWriter)
	targeted, _ := conn.(targetedAuthorizedWriter)
	routes, _ := conn.(routeSnapshotSender)
	return &sendQueue{
		authorized:  authorized,
		targeted:    targeted,
		routes:      routes,
		conn:        conn,
		feedback:    feedback,
		runStopped:  make(chan struct{}),
		closeCalled: make(chan struct{}),
		available:   make(chan struct{}, 1),
		queue:       make(chan queueEntry, sendQueueCapacity),
	}
}

// Send consumes a packet buffer, transferring it to the worker or releasing it if stopped.
// It's guaranteed to not block. The sole producer must finish sending before calling Close.
// Callers need to make sure that there's actually space in the send queue by calling WouldBlock.
// Otherwise Send will panic.
func (h *sendQueue) Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN, metadata sendMetadata) {
	select {
	case h.queue <- queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn, metadata: metadata}:
		// clear available channel if we've reached capacity
		if len(h.queue) == cap(h.queue) {
			select {
			case <-h.available:
			default:
			}
		}
	case <-h.runStopped:
		p.Release()
		metadata.credit.complete()
	default:
		panic("sendQueue.Send would have blocked")
	}
}

// SendProbe borrows storage for one synchronous write. Network-policy failure
// reaches the connection's normal error path; ordinary I/O remains best effort.
// The emission caller releases it after this method returns.
func (h *sendQueue) SendProbe(p *packetBuffer, addr net.Addr, info packetInfo) error {
	if !h.authority.permitsWork() {
		return nil
	}
	if err := h.conn.WriteTo(p.Data, addr, info); errors.Is(err, errNetworkAdmissionDenied) {
		return err
	}
	return nil
}

func (h *sendQueue) WouldBlock() bool {
	return len(h.queue) == cap(h.queue)
}

func (h *sendQueue) Available() <-chan struct{} {
	return h.available
}

func (h *sendQueue) Run() error {
	defer close(h.runStopped)
	// Restoring the thread precedes runStopped, so Close returns only after it.
	qos := h.qos.begin()
	defer qos.release()
	var shouldClose bool
	closeCalled := h.closeCalled
	for {
		if shouldClose && len(h.queue) == 0 {
			return nil
		}
		select {
		case <-closeCalled:
			closeCalled = nil // prevent this case from being selected again
			// make sure that all queued packets are actually sent out
			shouldClose = true
		case e := <-h.queue:
			if bs, ok := h.conn.(batchSender); ok && bs.batchSendAvailable() {
				if err := h.runBatched(e, bs); err != nil {
					return err
				}
				qos.check()
				continue
			}
			if err := h.writeEntry(e); err != nil {
				e.release()
				return err
			}
			e.release()
			select {
			case h.available <- struct{}{}:
			default:
			}
			qos.check()
		}
	}
}

// writeEntry sends one entry through the per-packet path with the existing
// per-entry error attribution. The additional size-error check enables:
// 1. Checking for "datagram too large" message from the kernel, as such,
// 2. Path MTU discovery, and
// 3. Eventual detection of loss PingFrame.
// The caller keeps ownership of the entry's buffer. A fenced candidate's
// entry or an untargeted entry superseded by a newer path generation is
// discarded here, before any of its submissions. So is an entry whose
// destination connection ID the peer retired, and recovery takes its packets back.
func (h *sendQueue) writeEntry(e queueEntry) error {
	var route *remoteAddrInfo
	if e.metadata.target == nil && h.routes != nil {
		route = h.routes.routeSnapshot()
	}
	return h.writeEntryWithRoute(e, route)
}

func (h *sendQueue) writeEntryWithRoute(e queueEntry, route *remoteAddrInfo) error {
	if !h.authority.permitsWork() {
		return nil
	}
	if e.metadata.target == nil && route != nil && e.metadata.pathGeneration < route.generation {
		// Superseded before submission; the caller's release retires storage,
		// local send credit, and any unsubmitted protected ACK as discarded,
		// without publishing terminal receipts or size feedback.
		return nil
	}
	permit := submissionPermit{authority: h.authority, connID: e.metadata.connIDPermit}
	if !permit.connID.valid() {
		e.buf.finishDeniedSubmission(0, permit.connID)
		return nil
	}
	var (
		size protocol.ByteCount
		err  error
	)
	if target := e.metadata.target; target != nil {
		if h.targeted != nil {
			err = h.targeted.writeAuthorizedTo(e.buf.Data, target.addr, target.oob, e.gsoSize, e.ecn, permit, e.buf)
		} else {
			err = h.conn.WriteTo(e.buf.Data, target.addr, target.info)
		}
		if err == nil || (h.targeted == nil && uncertainWrite(err)) {
			e.buf.finishLossSubmission(len(e.buf.Data))
		} else if errors.Is(err, errSubmissionDenied) {
			e.buf.finishDeniedSubmission(0, permit.connID)
		}
		if errors.Is(err, errNetworkAdmissionDenied) {
			return err
		}
		return nil
	} else if route != nil {
		size, err = h.routes.writeAuthorizedSnapshot(e.buf.Data, route, e.gsoSize, e.ecn, permit, e.buf)
	} else if h.authorized != nil {
		size, err = h.authorized.writeAuthorized(e.buf.Data, e.gsoSize, e.ecn, permit, e.buf)
	} else {
		err = h.conn.Write(e.buf.Data, e.gsoSize, e.ecn)
		size = e.buf.Len()
		if e.gsoSize != 0 {
			size = protocol.ByteCount(e.gsoSize)
		}
		if err != nil {
			if uncertainWrite(err) {
				e.buf.finishLossSubmission(len(e.buf.Data))
			}
			e.buf.failAckWrite(0, len(e.buf.Data), e.gsoSize, errors.Is(err, errSubmissionDenied), err)
		} else if e.buf.ackReport != nil {
			e.buf.finishAckReport(true)
		}
	}
	if err == nil {
		e.buf.finishLossSubmission(len(e.buf.Data))
		for _, receipt := range e.metadata.terminalReceipts {
			if receipt != nil {
				receipt.publish(monotime.Now())
			}
		}
	}
	if err != nil {
		if errors.Is(err, errSubmissionDenied) {
			// Fenced or revoked during the write. A write that made progress has
			// already settled its receipt. The caller releases the entry.
			e.buf.finishDeniedSubmission(0, permit.connID)
			return nil
		}
		if !isSendMsgSizeErr(err) {
			return err
		}
		if h.refusals != nil && !e.metadata.mtuProbe && size > protocol.MaxPacketBufferSize {
			h.refusals.publish(e.metadata.pathGeneration, size)
		}
		if h.feedback != nil && e.metadata.handshake && e.gsoSize == 0 && e.buf.Len() > protocol.MinInitialPacketSize {
			h.feedback.publish(e.metadata.pathGeneration)
		}
	}
	if report := e.buf.ackReport; report != nil && !report.failedAt.IsZero() {
		e.buf.publishFailedAck()
	}
	return nil
}

// runBatched drains entries already queued behind e that share its
// (gsoSize, ecn, pathGeneration) into one group and sends each group through
// sendBatchEntries. An entry that differs flushes the current group and
// starts a new one, preserving submission order.
func (h *sendQueue) runBatched(e queueEntry, bs batchSender) error {
	group := append(h.batchScratch[:0], e)
	defer func() { h.batchScratch = group[:0] }()
	for len(h.queue) > 0 && len(group) < maxSendBatch {
		next := <-h.queue
		if next.gsoSize != group[0].gsoSize || next.ecn != group[0].ecn ||
			(h.routes != nil && next.metadata.pathGeneration != group[0].metadata.pathGeneration) ||
			next.metadata.hasTerminalReceipt() || group[0].metadata.hasTerminalReceipt() ||
			next.metadata.target != nil || group[0].metadata.target != nil {
			if err := h.sendBatchEntries(group, bs); err != nil {
				next.release()
				return err
			}
			group = append(group[:0], next)
			continue
		}
		group = append(group, next)
	}
	return h.sendBatchEntries(group, bs)
}

// batchable reports whether a batched call can carry the entry. The per-packet path
// handles every other entry.
func (e *queueEntry) batchable() bool {
	return e.gsoSize == 0 && e.metadata.target == nil && !e.metadata.hasTerminalReceipt()
}

// eligibleBatchPrefix returns the entries one batched call can submit now, or nil.
// They share one connection ID, so the last check here covers all of them. If that ID
// is retired, the per-packet path discards the first entry.
// The call is a single submission. An external callback may write its datagrams one
// by one, but a retirement during the call applies only to the entries after it.
func (h *sendQueue) eligibleBatchPrefix(remaining []queueEntry, route *remoteAddrInfo, bs batchSender) []queueEntry {
	if len(remaining) < 2 || !remaining[0].batchable() {
		return nil
	}
	if route != nil {
		if !h.routes.batchSendAvailableForRoute(route) {
			return nil
		}
	} else if !bs.batchSendAvailable() {
		return nil
	}
	ecn := remaining[0].ecn
	gen := remaining[0].metadata.pathGeneration
	permit := remaining[0].metadata.connIDPermit
	end := 1
	for end < len(remaining) {
		e := &remaining[end]
		if !e.batchable() || e.ecn != ecn || e.metadata.connIDPermit != permit || (route != nil && e.metadata.pathGeneration != gen) {
			break
		}
		end++
	}
	if end < 2 || !permit.valid() {
		return nil
	}
	return remaining[:end]
}

// sendBatchEntries owns every entry in the group: it releases all their
// buffers and signals availability before returning. Accepted entries are
// never resent; after every batched submission the first unaccepted entry is
// retried through the per-packet path against a fresh route snapshot so error
// attribution and generation staleness land on the correct entry, and the
// remaining tail re-enters the loop against fresh snapshots. Each iteration
// consumes at least one entry, so the loop terminates.
func (h *sendQueue) sendBatchEntries(group []queueEntry, bs batchSender) error {
	defer func() {
		for _, e := range group {
			e.release()
		}
		select {
		case h.available <- struct{}{}:
		default:
		}
	}()
	i := 0
	for i < len(group) {
		if !h.authority.permitsWork() {
			return nil // the deferred release retires the revoked remainder
		}
		if group[i].metadata.target != nil {
			if err := h.writeEntryWithRoute(group[i], nil); err != nil {
				return err
			}
			i++
			continue
		}
		var route *remoteAddrInfo
		if h.routes != nil {
			route = h.routes.routeSnapshot()
			if group[i].metadata.pathGeneration < route.generation {
				i++
				continue
			}
		}
		if batch := h.eligibleBatchPrefix(group[i:], route, bs); len(batch) >= 2 {
			bufs := h.bufsScratch[:0]
			ackIndex := -1
			for j, e := range batch {
				bufs = append(bufs, e.buf.Data)
				if e.buf.ackReport != nil {
					ackIndex = j
				}
			}
			var (
				accepted int
				err      error
			)
			if route != nil {
				accepted, err = h.routes.sendBatchForRoute(bufs, batch[0].ecn, route)
			} else {
				accepted, err = bs.sendBatch(bufs, batch[0].ecn)
			}
			clear(bufs)
			h.bufsScratch = bufs[:0]
			valid := accepted >= 0 && accepted <= len(batch)
			// An indeterminate suffix remains network-eligible. A clean
			// short count leaves the tail pending for scalar retry.
			through := accepted
			if !valid || uncertainWrite(err) {
				through = len(batch)
			}
			for _, entry := range batch[:through] {
				entry.buf.finishLossSubmission(len(entry.buf.Data))
			}
			if ackIndex >= 0 && (!valid || (err != nil && ackIndex >= accepted)) {
				batch[ackIndex].buf.finishAckReport(false)
			}
			if !valid {
				// Invalid progress cannot identify a safe remainder to retry.
				if err != nil {
					return err
				}
				return fmt.Errorf("quic: invalid send batch accepted count %d of %d", accepted, len(batch))
			}
			if ackIndex >= 0 && ackIndex < accepted {
				batch[ackIndex].buf.finishAckReport(true)
			}
			i += accepted
			if err != nil {
				// Progress for the unaccepted remainder is unknowable, so a
				// per-packet retry could resend a packet the kernel already
				// sent. Fail the send path instead — the same fatal handling
				// the per-packet path applies to this error class — and never
				// duplicate.
				return err
			}
			if accepted == len(batch) {
				continue
			}
			if err := h.writeEntry(group[i]); err != nil {
				return err
			}
			i++
			continue
		}
		if err := h.writeEntryWithRoute(group[i], route); err != nil {
			return err
		}
		i++
	}
	return nil
}

// startClose initiates draining without blocking on the worker. It returns
// runStopped while the worker is still running, or nil once the worker has
// stopped. Calling startClose repeatedly or calling Close afterward is safe.
func (h *sendQueue) startClose() <-chan struct{} {
	h.closeOnce.Do(func() { close(h.closeCalled) })
	select {
	case <-h.runStopped:
		return nil
	default:
		return h.runStopped
	}
}

func (h *sendQueue) Close() {
	h.closeOnce.Do(func() { close(h.closeCalled) })
	// wait until the run loop returned
	<-h.runStopped
	// The producer has stopped and the worker can no longer own a queued entry.
	// A fatal write may have left entries, including a Send racing worker exit.
	for len(h.queue) > 0 {
		(<-h.queue).release()
	}
}

// An error without a progress count cannot prove non-submission unless the
// submission permit or network policy explicitly refused the write.
func uncertainWrite(err error) bool {
	return err != nil && !errors.Is(err, errSubmissionDenied) && !errors.Is(err, errNetworkAdmissionDenied)
}
