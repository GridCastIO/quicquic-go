package quic

import (
	"sync/atomic"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
)

const (
	// At some point, we have to stop searching for a higher MTU.
	// We're happy to send a packet that's 10 bytes smaller than the actual MTU.
	maxMTUDiff protocol.ByteCount = 20
	// send a probe packet every mtuProbeDelay RTTs
	mtuProbeDelay = 5
	// Once maxLostMTUProbes MTU probe packets larger than a certain size are lost,
	// MTU discovery won't probe for larger MTUs than this size.
	// The algorithm used here is resilient to packet loss of (maxLostMTUProbes - 1) packets.
	maxLostMTUProbes = 3
)

// The Path MTU is found by sending a larger packet every now and then.
// If the packet is acknowledged, we conclude that the path supports this larger packet size.
// If the packet is lost, this can mean one of two things:
//   1. The path doesn't support this larger packet size, or
//   2. The packet was lost due to packet loss, independent of its size.
// The algorithm used here is resilient to packet loss of (maxLostMTUProbes - 1) packets.
// For simplicty, the following example use maxLostMTUProbes = 2.
//
// Initialization:
//    |------------------------------------------------------------------------------|
//   min                                                                            max
//
// The first MTU probe packet will have size (min+max)/2.
// Assume that this packet is acknowledged. We can now move the min marker,
// and continue the search in the resulting interval.
//
// If 1st probe packet acknowledged:
//    |---------------------------------------|--------------------------------------|
//                                           min                                    max
//
// If 1st probe packet lost:
//    |---------------------------------------|--------------------------------------|
//   min                                    lost[0]                                 max
//
// We can't conclude that the path doesn't support this packet size, since the loss of the probe
// packet could have been unrelated to the packet size.  A larger probe packet will be sent later on.
// After a loss, the next probe packet has size (min+lost[0])/2.
// Now assume this probe packet is acknowledged:
//
// 2nd probe packet acknowledged:
//    |------------------|--------------------|--------------------------------------|
//                      min                lost[0]                                  max
//
// First of all, we conclude that the path supports at least this MTU. That's progress!
// Second, we probe a bit more aggressively with the next probe packet:
// After an acknowledgement, the next probe packet has size (min+max)/2.
// This means we'll send a packet larger than the first probe packet (which was lost).
//
// If 3rd probe packet acknowledged:
//    |-------------------------------------------------|----------------------------|
//                                                     min                          max
//
// We can conclude that the loss of the 1st probe packet was not due to its size, and
// continue searching in a much smaller interval now.
//
// If 3rd probe packet lost:
//    |------------------|--------------------|---------|----------------------------|
//                      min                lost[0]     max
//
// Since in our example numPTOProbes = 2, and we lost 2 packets smaller than max, we
// conclude that this packet size is not supported on the path, and reduce the maximum
// value of the search interval.
//
// MTU discovery concludes once the interval min and max has been narrowed down to maxMTUDiff.

// mtuSearchResult is a terminal live-search fact. The finder owns its production;
// its connection owns any retry policy. Notification stays on the run loop.
type mtuSearchResult struct {
	at               monotime.Time
	size             protocol.ByteCount
	standardNarrowed bool
}

type mtuFinder struct {
	onComplete         func(mtuSearchResult)
	completionReported bool
	lastProbeTime      monotime.Time

	rttStats *utils.RTTStats

	inFlight protocol.ByteCount // the size of the probe packet currently in flight. InvalidByteCount if none is in flight
	min      protocol.ByteCount

	// Two-stage discovery preserves the standard search before trying jumbo.
	// Single-stage finders are also used for independent multipath searches.
	twoStage        bool
	stageOneDone    bool
	retry           bool
	jumboAdmitted   bool
	candidateLosses int
	ceiling         protocol.ByteCount
	stageOneMax     protocol.ByteCount
	stageOneSize    protocol.ByteCount
	stageOneReport  *atomic.Uint32

	// on initialization, we treat the maximum size as the first "lost" packet
	lost             [maxLostMTUProbes]protocol.ByteCount
	lastProbeWasLost bool

	// Each search has a distinct non-zero-sized identity retained by its callbacks.
	generation *struct{ marker byte }

	// settled is the connection's PathMTUSettledV1 signal, or nil. The finder settles
	// a search that concludes on a lost probe: a loss never changes the size, so the
	// connection's estimate is already final. A conclusion on an acknowledgement is
	// settled by the connection, once it has raised the estimate.
	settled *pathMTUSettled

	qlogger qlogwriter.Recorder
}

func newMTUDiscoverer(
	rttStats *utils.RTTStats,
	start, max protocol.ByteCount,
	qlogger qlogwriter.Recorder,
) *mtuFinder {
	f := &mtuFinder{
		inFlight: protocol.InvalidByteCount,
		rttStats: rttStats,
		qlogger:  qlogger,
	}
	f.init(start, max)
	return f
}

// newTwoStageMTUDiscoverer searches up to the standard size first. Jumbo
// probing is admitted only when losses did not narrow that stage's upper bound.
func newTwoStageMTUDiscoverer(rttStats *utils.RTTStats, start, max protocol.ByteCount, qlogger qlogwriter.Recorder) *mtuFinder {
	f := &mtuFinder{
		inFlight: protocol.InvalidByteCount,
		rttStats: rttStats,
		qlogger:  qlogger,
		twoStage: true,
	}
	f.init(start, max)
	return f
}

func (f *mtuFinder) init(start, max protocol.ByteCount) {
	if f.generation == nil {
		f.generation = &struct{ marker byte }{}
	}
	f.stageOneDone, f.jumboAdmitted = false, false
	f.candidateLosses = 0
	f.ceiling = max
	f.stageOneMax = max
	if f.twoStage {
		f.stageOneMax = min(max, protocol.MaxPacketBufferSize)
	}
	f.stageOneSize = 0
	if f.stageOneReport != nil {
		f.stageOneReport.Store(0)
	}
	f.initSearch(start, f.stageOneMax)
	f.finishStageOne()
}

func (f *mtuFinder) initSearch(start, max protocol.ByteCount) {
	f.min = start
	for i := range f.lost {
		if i == 0 {
			f.lost[i] = max
			continue
		}
		f.lost[i] = protocol.InvalidByteCount
	}
}

func (f *mtuFinder) done() bool {
	return f.searchDone() && !f.needsJumboCandidate()
}

func (f *mtuFinder) searchDone() bool { return f.max()-f.min <= maxMTUDiff+1 }

func (f *mtuFinder) needsJumboCandidate() bool {
	return f.retry && f.jumboAdmitted && f.min <= protocol.MaxPacketBufferSize && f.ceiling > protocol.MaxPacketBufferSize && f.candidateLosses < maxLostMTUProbes
}

// Restart reopens a same-path search while retaining its tested fallback report.
func (f *mtuFinder) Restart(start, ceiling protocol.ByteCount) {
	fallback := f.stageOneSize
	// Reset owns zero publication for path changes. Same-path restart must not
	// publish either zero or a provisional stage-one value to concurrent readers.
	report := f.stageOneReport
	f.stageOneReport = nil
	f.Reset(start, ceiling)
	f.stageOneReport = report
	f.retry = true
	if fallback != 0 {
		f.stageOneSize = fallback
	}

	if start > protocol.MaxPacketBufferSize {
		f.stageOneDone, f.jumboAdmitted = true, true
		f.initSearch(start, ceiling)
	}
}

// finishStageOne records its tested fallback before opening the jumbo interval.
func (f *mtuFinder) finishStageOne() {
	if f.stageOneDone || !f.searchDone() {
		return
	}
	f.stageOneDone = true
	f.stageOneSize = f.min
	if f.stageOneReport != nil {
		f.stageOneReport.Store(uint32(f.stageOneSize))
	}
	if f.ceiling > f.stageOneMax && f.max() == f.stageOneMax {
		f.jumboAdmitted = true
		f.initSearch(f.min, f.ceiling)
		f.lastProbeWasLost = false
	}
}

// reportCompletion only publishes a fact; the callback must not restart the
// finder, modify recovery history or emit packets during ACK/loss iteration.
func (f *mtuFinder) reportCompletion() {
	if !f.done() || f.completionReported {
		return
	}
	f.completionReported = true
	if f.onComplete != nil {
		f.onComplete(mtuSearchResult{at: monotime.Now(), size: f.min, standardNarrowed: f.max() < f.stageOneMax})
	}
}

// StageOneSize is zero until the first stage has finished.
func (f *mtuFinder) StageOneSize() protocol.ByteCount { return f.stageOneSize }

func (f *mtuFinder) max() protocol.ByteCount {
	for i, v := range f.lost {
		if v == protocol.InvalidByteCount {
			return f.lost[i-1]
		}
	}
	return f.lost[len(f.lost)-1]
}

func (f *mtuFinder) Start(now monotime.Time) {
	f.lastProbeTime = now // makes sure the first probe packet is not sent immediately
}

func (f *mtuFinder) NextProbeTime() monotime.Time {
	if f.lastProbeTime.IsZero() || f.inFlight != protocol.InvalidByteCount || f.done() {
		return 0
	}
	return f.lastProbeTime.Add(mtuProbeDelay * f.rttStats.SmoothedRTT())
}

func (f *mtuFinder) ShouldSendProbe(now monotime.Time) bool {
	next := f.NextProbeTime()
	return !next.IsZero() && !now.Before(next)
}

func (f *mtuFinder) probeSize() protocol.ByteCount {
	if f.searchDone() && f.needsJumboCandidate() {
		return min(f.ceiling, max(protocol.MaxPacketBufferSize+1, f.min+1))
	}
	var size protocol.ByteCount
	if f.lastProbeWasLost {
		size = (f.min + f.lost[0]) / 2
	} else {
		size = (f.min + f.max()) / 2
	}
	return size
}

func (f *mtuFinder) GetPing(now monotime.Time) (ackhandler.Frame, protocol.ByteCount) {
	size := f.probeSize()
	f.lastProbeTime = now
	f.inFlight = size
	return ackhandler.Frame{
		Frame:   &wire.PingFrame{},
		Handler: &mtuFinderAckHandler{mtuFinder: f, generation: f.generation},
	}, size
}

func (f *mtuFinder) CurrentSize() protocol.ByteCount {
	return f.min
}

// Reset starts a new path generation. Probing stays stopped until Start.
func (f *mtuFinder) Reset(start, max protocol.ByteCount) {
	f.generation = &struct{ marker byte }{}
	f.completionReported = false
	f.lastProbeTime = 0
	f.retry = false
	f.lastProbeWasLost = false
	f.inFlight = protocol.InvalidByteCount
	f.init(start, max)
}

type mtuFinderAckHandler struct {
	*mtuFinder
	generation *struct{ marker byte }
	// Local results are reported through these. Each probe has its own state, so a
	// late result can't touch a newer probe's in-flight size.
	resolved, disposed, uncertain bool
}

// disposeLocal ends a probe that provably never left the host. It resolves the
// attempt without a lost entry, and the recovery callback that follows is inert.
func (h *mtuFinderAckHandler) disposeLocal() {
	if h.generation != h.mtuFinder.generation || h.resolved {
		return
	}
	h.resolved, h.disposed = true, true
	h.inFlight = protocol.InvalidByteCount
}

// OnUnsubmitted ends a probe that the default sender's recovery took back.
func (h *mtuFinderAckHandler) OnUnsubmitted() { h.disposeLocal() }

// markLocalUncertain keeps the probe outstanding, so an ACK still raises the size.
// A later loss proves nothing about the path if the probe never left the host.
func (h *mtuFinderAckHandler) markLocalUncertain() { h.uncertain = true }

var _ ackhandler.FrameHandler = &mtuFinderAckHandler{}

func (h *mtuFinderAckHandler) OnAcked(wire.Frame) {
	if h.generation != h.mtuFinder.generation {
		// ACK for probe sent before reset
		return
	}
	h.resolved = true
	size := h.inFlight
	if size == protocol.InvalidByteCount {
		panic("OnAcked callback called although there's no MTU probe packet in flight")
	}
	h.inFlight = protocol.InvalidByteCount
	h.min = size
	h.lastProbeWasLost = false
	// remove all values smaller than size from the lost array
	var j int
	for i, v := range h.lost {
		if size < v {
			j = i
			break
		}
	}
	if j > 0 {
		for i := range len(h.lost) {
			if i+j < len(h.lost) {
				h.lost[i] = h.lost[i+j]
			} else {
				h.lost[i] = protocol.InvalidByteCount
			}
		}
	}
	h.finishStageOne()
	h.reportCompletion()
	if h.qlogger != nil {
		h.qlogger.RecordEvent(qlog.MTUUpdated{
			Value: int(size),
			Done:  h.done(),
		})
	}
}

func (h *mtuFinderAckHandler) OnLost(wire.Frame) {
	if h.generation != h.mtuFinder.generation {
		// probe sent before reset received
		return
	}
	if h.disposed {
		return
	}
	h.resolved = true
	size := h.inFlight
	if size == protocol.InvalidByteCount {
		panic("OnLost callback called although there's no MTU probe packet in flight")
	}
	if h.uncertain {
		h.inFlight = protocol.InvalidByteCount
		return
	}
	if h.searchDone() && h.needsJumboCandidate() {
		h.candidateLosses++
	}
	h.lastProbeWasLost = true
	h.inFlight = protocol.InvalidByteCount
	for i, v := range h.lost {
		if size < v {
			copy(h.lost[i+1:], h.lost[i:])
			h.lost[i] = size
			break
		}
	}
	h.finishStageOne()
	h.reportCompletion()
	if h.settled != nil && h.done() {
		h.settled.settle()
	}
}
