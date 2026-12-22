package ackhandler

import (
	"slices"
	"sync"
	"sync/atomic"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
)

// LossSubmission joins an ordinary queue entry's write result with recovery
// decisions. It never holds packet storage. Native writes already qualify
// recovery via localRegistration and don't need a second receipt.
type LossSubmission struct {
	state  *submissionState
	end    int
	notice *revocationNotice // of the handler that registered the packets
}

// Even generations are open. Recovery sets the low bit under mu to require
// completion to drain pending adjustments before publishing success.
// A prior generation always succeeded. Partial writes permanently retire
// the state so later reuse cannot change the accepted prefix.
type submissionState struct {
	generation atomic.Uint32
	mu         sync.Mutex
	done       bool
	revoked    bool // everything after through was proven unsubmitted
	through    int
	pending    []pendingLoss
}

type pendingLoss struct {
	stats  *utils.ConnectionStats
	end    int
	length protocol.ByteCount
}

type lossPosition struct {
	submission *submissionState
	generation uint32
	end        uint32
}

// TrackSubmission binds the just-registered packet to its end offset in the
// outgoing buffer. Coalesced packets share a single UDP submission.
func TrackSubmission(handler SentPacketHandler, path protocol.PathID, level protocol.EncryptionLevel, pn protocol.PacketNumber, end int, receipt *LossSubmission) {
	root, ok := handler.(*sentPacketHandler)
	if !ok {
		return
	}
	h := root.path(path)
	if h == nil || h.local != nil {
		return
	}
	space := h.getPacketNumberSpace(level)
	if space == nil {
		return
	}
	i, ok := space.history.getIndex(pn)
	if !ok {
		return
	}
	p := space.history.packets[i]
	if p == nil {
		return
	}
	// A packet that isn't outstanding has no loss statistics, but a revocation still
	// applies to it, because its number would count toward packet distance.
	p.position = receipt.position(end)
	receipt.notice = h.revocations
}

func (r *LossSubmission) position(end int) lossPosition {
	if r.state == nil {
		r.state = new(submissionState)
	}
	r.end = max(r.end, end)
	return lossPosition{r.state, r.state.generation.Load() &^ 1, uint32(end)}
}

// SubmittedPrefix settles successful scalar retries before the next write
// can block. The writer owns the generation until Complete.
func (r *LossSubmission) SubmittedPrefix(through int) {
	if r.end == 0 {
		return
	}
	s := r.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generation.Or(1) // Complete must clear through before reuse.
	s.through = through
	pending := s.pending[:0]
	for _, loss := range s.pending {
		if loss.end <= through {
			loss.apply()
		} else {
			pending = append(pending, loss)
		}
	}
	clear(s.pending[len(pending):])
	s.pending = pending
}

// Complete publishes the prefix that was or may have been submitted. Only
// losses declared before the write finished need deferred accounting.
func (r *LossSubmission) Complete(through int) { r.settle(through, false) }

// Revoke is Complete for a write that stopped because the peer retired its
// destination connection ID. It proves that nothing after through was submitted, so
// recovery takes those packets back instead of waiting for the network to lose them.
func (r *LossSubmission) Revoke(through int) {
	notice := r.notice
	if r.settle(through, true) && notice != nil {
		notice.publish()
	}
}

// settle reports whether it left packets revoked.
func (r *LossSubmission) settle(through int, revoked bool) bool {
	if r.end == 0 {
		return false
	}
	s := r.state
	full := through >= r.end
	r.end, r.notice = 0, nil
	g := s.generation.Load() &^ 1
	advance := full && g < ^uint32(0)-1
	if advance && s.generation.CompareAndSwap(g, g+2) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if advance {
		s.through = 0
		s.generation.Store(g + 2)
	} else {
		s.done, s.revoked = true, revoked && !full
		s.through = through
		r.state = nil
	}
	for _, loss := range s.pending {
		if loss.end <= through {
			loss.apply()
		}
	}
	s.pending = nil
	return revoked && !full
}

// unsubmitted reports that the packet's own write hasn't reached it yet, and whether
// the write was revoked before it could. A revoked state is never reused, so an
// earlier write's packets have another generation.
func (pos lossPosition) unsubmitted() (pending, revoked bool) {
	s := pos.submission
	if s == nil || s.generation.Load()&^1 != pos.generation {
		return false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.generation.Load()&^1 != pos.generation || int(pos.end) <= s.through {
		return false, false
	}
	return !s.done, s.revoked
}

func (pos lossPosition) adjust(stats *utils.ConnectionStats, length protocol.ByteCount) {
	loss := pendingLoss{stats, int(pos.end), length}
	if s := pos.submission; s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		g := pos.generation
		if !s.generation.CompareAndSwap(g, g+1) && s.generation.Load() != g+1 {
			loss.apply()
			return
		}
		if !s.done && int(pos.end) > s.through {
			// A correction arriving before publication cancels one charge.
			// Equal lengths at the same offset share a disposition, so their
			// contributions are interchangeable even for coalesced packets.
			if length < 0 {
				charge := pendingLoss{stats, int(pos.end), -length}
				if i := slices.Index(s.pending, charge); i >= 0 {
					s.pending = slices.Delete(s.pending, i, i+1)
				}
				return
			}
			s.pending = append(s.pending, loss)
			return
		}
		if int(pos.end) > s.through {
			return
		}
	}
	loss.apply()
}

// A negative length can only come from consuming one retained charge.
// Deferred deltas run in recovery order under the same submission lock.
func (l pendingLoss) apply() {
	if l.length < 0 {
		l.stats.PacketsLost.Add(^uint64(0))
	} else {
		l.stats.PacketsLost.Add(1)
	}
	l.stats.BytesLost.Add(uint64(l.length))
}
