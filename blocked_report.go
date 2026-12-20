package quic

import (
	"sync/atomic"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

// A report is valid for one exhausted limit in one transport attempt.
// The credit owner invalidates it before publishing a replacement. This
// lets the framer discard stale work without locking the opener under
// controlFrameMutex (openers queue reports while holding their own lock).
type blockedReport struct {
	frame    wire.Frame
	obsolete atomic.Bool
	framer   *framer
}

func (r *blockedReport) invalidate() {
	if r != nil {
		r.obsolete.Store(true)
	}
}

func (r *blockedReport) OnAcked(wire.Frame) {}
func (r *blockedReport) OnLost(wire.Frame)  { r.framer.queueBlocked(r) }

func (r *blockedReport) pack() ackhandler.Frame {
	return ackhandler.Frame{Frame: r.frame, Handler: r}
}

func (f *framer) queueBlocked(r *blockedReport) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()
	if f.controlFramesClosed || r.obsolete.Load() {
		return
	}
	if b, ok := r.frame.(*wire.StreamsBlockedFrame); ok {
		f.streamsBlocked[b.Type] = r
	} else {
		f.dataBlocked = r
	}
	f.hasControlFrames.Store(true)
}

func appendBlocked(frames []ackhandler.Frame, pending **blockedReport, remaining protocol.ByteCount, v protocol.Version) ([]ackhandler.Frame, protocol.ByteCount) {
	r := *pending
	if r == nil {
		return frames, 0
	}
	if r.obsolete.Load() {
		*pending = nil
		return frames, 0
	}
	n := r.frame.Length(v)
	if n > remaining {
		return frames, 0
	}
	*pending = nil
	return append(frames, r.pack()), n
}
