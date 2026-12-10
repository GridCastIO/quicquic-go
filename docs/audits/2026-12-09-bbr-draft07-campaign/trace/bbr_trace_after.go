package congestion

import (
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
)

// Measurement-only #1809 overlay, after arm (PR #1813, draft-07 counting):
// Startup's loss exit counts lost packets (lossEvents), and the single
// ten-second minimumRTT/minimumStamp filter schedules ProbeRTT.

const traceArm = "after"

// traceLossSignal returns the count the exit test compares with six, the lost
// packets behind it (the same number in this arm) and no overflow.
func traceLossSignal(b *BBRSender) (count, packets, overflow int64) {
	return int64(b.lossEvents), int64(b.lossEvents), 0
}

// traceRTTFilter returns the filter that schedules ProbeRTT.
func traceRTTFilter(b *BBRSender) (time.Duration, monotime.Time) {
	return b.minimumRTT, b.minimumStamp
}
