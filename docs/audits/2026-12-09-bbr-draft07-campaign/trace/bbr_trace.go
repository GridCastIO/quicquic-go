package congestion

import (
	"bufio"
	"encoding/json"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
)

// Measurement-only #1809 overlay, a narrowed port of #792's BBR trace (as
// #808's L6 record carried it): one row per BBR phase change with its cause,
// one row per Startup loss-round close that had loss (the exit test's inputs),
// and one row per ProbeRTT entry and exit. Rows live in a fixed array outside
// the Go heap and are written once, streamed row by row, when the fixture
// exits (TraceDumpAtExit, after it has written its own record). The hooks
// allocate nothing. A mutex orders the hooks (connection goroutine) and the
// exit dump (main goroutine). Enabled only in the fixture's sender process,
// only for the first BBR sender that receives feedback. The arm-specific
// accessors (traceLossSignal, traceRTTFilter, traceArm) live in
// bbr_trace_before.go or bbr_trace_after.go, because the two arms name their
// loss-count and min-RTT filter fields differently. Not a maintained hook.

const (
	traceKindPhase         = 1 // a phase change inside Feedback
	traceKindOutside       = 2 // a phase change between Feedback events, seen at the next Feedback
	traceKindStartupLoss   = 3 // a Startup loss-round close with loss pending, before the exit test
	traceKindProbeRTTEnter = 4
	traceKindProbeRTTExit  = 5

	traceCauseNone          = 0 // ProbeBW cycling and anything not tagged below
	traceCauseLoss          = 1 // Startup's loss exit
	traceCausePlateau       = 2 // Startup's three-round bandwidth plateau
	traceCauseECN           = 3 // Startup's CE exit
	traceCauseUndo          = 4 // spurious-loss undo back to Startup
	traceCauseMinRTTExpired = 5 // ProbeRTT entry
	traceCauseProbeRTTDone  = 6 // ProbeRTT exit

	traceCols     = 16
	traceCapacity = 1 << 14
)

// TraceColumns names each row column; columns 10-15 are kind-specific:
//
//	phase, outside: the last Startup loss signal (count, packets, bytes, flight, recovery eligible, overflow)
//	startup loss:   count, packets, loss bytes, loss flight, recovery eligible, overflow
//	ProbeRTT enter: filter minimum ns, filter stamp mono, saved cap, saved window, returns to Startup, 0
//	ProbeRTT exit:  hold-until mono, returns to Startup, inside Feedback, filter minimum ns, saved window, 0
var TraceColumns = [traceCols]string{"kind", "unix_ns", "mono_ns", "old_phase", "new_phase", "cause", "round", "bandwidth",
	"min_rtt_ns", "window", "a0", "a1", "a2", "a3", "a4", "a5"}

// TracePhases and TraceCauses name the phase and cause codes.
var (
	TracePhases = []string{"startup", "drain", "down", "cruise", "refill", "up", "probe_rtt"}
	TraceCauses = []string{"none", "loss", "plateau", "ecn", "undo", "min_rtt_expired", "probe_rtt_done"}
)

type bbrTraceState struct {
	mu          sync.Mutex
	on, dumped  bool
	output      string
	target      *BBRSender
	rows        *[traceCapacity][traceCols]int64
	n, overflow int
	foreign     int64
	feedbacks   int64
	// Per-event state.
	inFeedback bool
	prePhase   bbrPhase
	cause      int64
	lastPhase  bbrPhase
	haveLast   bool
	lastLoss   [6]int64
}

var trace bbrTraceState

var traceRowStore [traceCapacity][traceCols]int64

func init() { traceConfigure(os.Args, os.Getenv("BBR_TRACE_OUTPUT")) }

// traceConfigure enables the overlay only for a sender-role process with an output path.
func traceConfigure(args []string, output string) {
	sender := false
	for i, a := range args {
		if ((a == "-role" || a == "--role") && i+1 < len(args) && args[i+1] == "send") || a == "-role=send" || a == "--role=send" {
			sender = true
		}
	}
	trace = bbrTraceState{on: sender && output != "", output: output, rows: &traceRowStore}
}

// TraceDumpAtExit writes the trace if it has not been written yet.
func TraceDumpAtExit() {
	if !trace.on {
		return
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if !trace.dumped {
		traceDump()
	}
}

func traceBool(v bool) int64 {
	if v {
		return 1
	}
	return 0
}

func traceClampU(v uint64) int64 {
	if v > 1<<62 {
		return -1
	}
	return int64(v)
}

// traceRow appends one row; the caller holds trace.mu.
func traceRow(kind int64, b *BBRSender, mono monotime.Time, oldPhase, newPhase bbrPhase, cause int64, args [6]int64) {
	if trace.n >= traceCapacity {
		trace.overflow++
		return
	}
	r := &trace.rows[trace.n]
	trace.n++
	*r = [traceCols]int64{kind, time.Now().UnixNano(), int64(mono), int64(oldPhase), int64(newPhase), cause,
		traceClampU(b.round), traceClampU(b.bandwidth), int64(b.minimumRTT), int64(b.window)}
	copy(r[10:], args[:])
}

// traceActive reports whether b is the traced sender, claiming the first one; the caller holds trace.mu.
func traceActive(b *BBRSender) bool {
	if !trace.on || trace.dumped {
		return false
	}
	if trace.target == nil {
		trace.target = b
	}
	if trace.target != b {
		trace.foreign++
		return false
	}
	return true
}

// traceFeedbackStart opens one Feedback event; a phase that moved since the
// last event (the send-side ProbeRTT exit) is written first.
func traceFeedbackStart(b *BBRSender, now monotime.Time) {
	if !trace.on {
		return
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if !traceActive(b) {
		return
	}
	trace.feedbacks++
	if trace.haveLast && trace.lastPhase != b.phase {
		traceRow(traceKindOutside, b, now, trace.lastPhase, b.phase, trace.cause, trace.lastLoss)
	}
	trace.inFeedback, trace.prePhase, trace.cause = true, b.phase, traceCauseNone
}

// traceFeedbackEnd runs after Feedback's own deferred recovery and CE steps.
func traceFeedbackEnd(b *BBRSender, now monotime.Time) {
	if !trace.on {
		return
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if trace.dumped || trace.target != b {
		return
	}
	if b.phase != trace.prePhase {
		traceRow(traceKindPhase, b, now, trace.prePhase, b.phase, trace.cause, trace.lastLoss)
	}
	trace.inFeedback, trace.cause = false, traceCauseNone
	trace.lastPhase, trace.haveLast = b.phase, true
}

// traceCause tags the phase change about to happen.
func traceCause(b *BBRSender, cause int64) {
	if !trace.on {
		return
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if !trace.dumped && trace.target == b {
		trace.cause = cause
	}
}

// traceStartupLossRound records the inputs of Startup's loss-exit test at a
// loss-round close that had loss, before the test runs.
func traceStartupLossRound(b *BBRSender, now monotime.Time) {
	if !trace.on || !b.lossPending || b.phase != bbrStartup {
		return
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if trace.dumped || trace.target != b {
		return
	}
	count, packets, overflow := traceLossSignal(b)
	trace.lastLoss = [6]int64{count, packets, int64(b.lossBytes), int64(b.lossFlight), traceBool(b.recoveryEligible), overflow}
	traceRow(traceKindStartupLoss, b, now, b.phase, b.phase, traceCauseNone, trace.lastLoss)
}

// traceProbeRTTEnter runs right after the phase becomes ProbeRTT.
func traceProbeRTTEnter(b *BBRSender, now monotime.Time) {
	if !trace.on {
		return
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if trace.dumped || trace.target != b {
		return
	}
	trace.cause = traceCauseMinRTTExpired
	minimum, stamp := traceRTTFilter(b)
	traceRow(traceKindProbeRTTEnter, b, now, trace.prePhase, b.phase, traceCauseMinRTTExpired,
		[6]int64{int64(minimum), int64(stamp), int64(b.probeRTTCap), int64(b.probeRTTSavedWindow), traceBool(b.probeRTTReturnStartup)})
}

// traceProbeRTTExit runs when ProbeRTT's exit gate has passed, before the exit's assignments.
func traceProbeRTTExit(b *BBRSender, now monotime.Time) {
	if !trace.on {
		return
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if trace.dumped || trace.target != b {
		return
	}
	trace.cause = traceCauseProbeRTTDone
	minimum, _ := traceRTTFilter(b)
	traceRow(traceKindProbeRTTExit, b, now, b.phase, b.phase, traceCauseProbeRTTDone,
		[6]int64{int64(b.probeRTTHoldUntil), traceBool(b.probeRTTReturnStartup), traceBool(trace.inFeedback), int64(minimum),
			int64(b.probeRTTSavedWindow)})
}

// traceDump writes the trace once; the caller holds trace.mu.
func traceDump() {
	trace.dumped = true
	if err := traceWrite(); err != nil {
		_ = os.WriteFile(trace.output+".error", []byte(err.Error()+"\n"), 0o644)
	}
}

// traceWrite streams the rows, so the dump allocates little beyond one buffer.
func traceWrite() error {
	head, err := json.Marshal(map[string]any{
		"arm": traceArm, "columns": TraceColumns, "phases": TracePhases, "causes": TraceCauses,
		"overflow": trace.overflow, "foreign_events": trace.foreign, "feedback_events": trace.feedbacks,
		"capacity": traceCapacity, "dumped_unix_ns": time.Now().UnixNano(), "mono_now": int64(monotime.Now()),
	})
	if err != nil {
		return err
	}
	tmp := trace.output + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 1<<16)
	_, _ = w.Write(head[:len(head)-1])
	_, _ = w.WriteString(`,"rows":[`)
	buf := make([]byte, 0, 512)
	for i := 0; i < trace.n; i++ {
		buf = buf[:0]
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, '[')
		for j, v := range trace.rows[i] {
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = strconv.AppendInt(buf, v, 10)
		}
		buf = append(buf, ']')
		_, _ = w.Write(buf)
	}
	_, _ = w.WriteString("]}\n")
	if err = w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, trace.output)
}
