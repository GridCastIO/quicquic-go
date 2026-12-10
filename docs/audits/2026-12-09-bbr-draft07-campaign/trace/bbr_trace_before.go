package congestion

import (
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
)

// Measurement-only #1809 overlay, before arm (a32d6e03b, draft-06 counting):
// Startup's loss exit counts discontiguous packet-number ranges, and ProbeRTT
// is scheduled by the five-second probeRTTMinimum/probeRTTStamp filter.

const traceArm = "before"

// traceLossSignal returns the count the exit test compares with six, the lost
// packets behind it and the range-store overflow. discontiguousLosses sorts
// lossRanges in place, which the exit test itself does; the result is unchanged.
func traceLossSignal(b *BBRSender) (count, packets, overflow int64) {
	return int64(b.discontiguousLosses()), int64(len(b.lossRanges)), traceBool(b.lossOverflow)
}

// traceRTTFilter returns the filter that schedules ProbeRTT.
func traceRTTFilter(b *BBRSender) (time.Duration, monotime.Time) {
	return b.probeRTTMinimum, b.probeRTTStamp
}
