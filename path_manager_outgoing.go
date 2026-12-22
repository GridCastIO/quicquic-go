package quic

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

var (
	// ErrPathClosed can be returned by [Path.Probe] or [Path.Switch] after the path has been closed.
	ErrPathClosed = errors.New("path closed")
	// ErrPathNotValidated is returned by [Path.Switch] when the path has not yet been validated.
	ErrPathNotValidated = errors.New("path not yet validated")
)

var errPathDoesNotExist = errors.New("path does not exist")

// Path is a network path.
type Path struct {
	// conn, wireID and state belong to a multipath path, which has no legacy backing
	// owner. An ordinary migration path leaves conn nil.
	conn   *Conn
	wireID protocol.PathID
	state  atomic.Pointer[MultipathPathStateV1]

	id          pathID
	pathManager *pathManagerOutgoing
	tr          *Transport
	initialRTT  time.Duration

	validatePath func() error
	enablePath   func() error
	validated    atomic.Bool
	abandon      chan struct{}
	attachFailed chan struct{}
	attachErr    error
}

func (p *Path) Probe(ctx context.Context) error {
	if p.conn != nil {
		return ErrMultipathWrongModeV1
	}
	if err := p.pathManager.beginProbe(p); err != nil {
		return err
	}
	nextProbeDur := p.initialRTT
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	var timerChan <-chan time.Time
	connDone := p.pathManager.connDone()
	for {
		probeSent, validated := p.pathManager.probeSignals(p.id)
		select {
		case <-ctx.Done():
			if connDone != nil {
				select {
				case <-connDone:
					select {
					case <-p.attachFailed:
						return p.pathManager.attachError(p)
					default:
					}
				default:
				}
			}
			return context.Cause(ctx)
		case <-p.attachFailed:
			return p.pathManager.attachError(p)
		case <-connDone:
			select {
			case <-p.attachFailed:
				return p.pathManager.attachError(p)
			default:
			}
			return context.Cause(p.pathManager.connCtx)
		case <-validated:
			p.validated.Store(true)
			return nil
		case <-timerChan:
			nextProbeDur *= 2 // exponential backoff
			if !p.pathManager.retryProbe(p) {
				continue
			}
		case <-probeSent:
		case <-p.abandon:
			return ErrPathClosed
		}

		if timer != nil {
			timer.Stop()
		}
		timer = time.NewTimer(nextProbeDur)
		timerChan = timer.C
	}
}

// Switch switches the QUIC connection to this path.
// It requests the switch and returns without waiting for it to take effect.
// The connection applies the switch before its next send attempt, and sends
// the packets it prepares after that on this path. A send attempt already in
// progress when Switch is called may still prepare packets for the old path,
// and packets already queued for sending may still be sent on it. If the
// connection closes before applying the switch, any CONNECTION_CLOSE it sends
// goes out on the old path.
func (p *Path) Switch() error {
	if p.conn != nil {
		return ErrMultipathWrongModeV1
	}
	if err := p.pathManager.switchToPath(p.id); err != nil {
		switch {
		case errors.Is(err, ErrPathNotValidated):
			return err
		case errors.Is(err, errPathDoesNotExist) && !p.validated.Load():
			select {
			case <-p.abandon:
				return ErrPathClosed
			default:
				return ErrPathNotValidated
			}
		default:
			return ErrPathClosed
		}
	}
	return nil
}

// Close abandons a path.
// It is not possible to close the path that’s currently active.
// After closing, the path cannot be successfully probed again with [Path.Probe].
func (p *Path) Close() error {
	if p.conn != nil {
		return ErrMultipathWrongModeV1
	}
	return p.pathManager.closePath(p)
}

type pathOutgoing struct {
	pathChallenges  [][8]byte // length is implicitly limited by exponential backoff
	tr              *Transport
	isValidated     bool
	connIDAllocated bool
	probeSent       chan struct{} // receives when a PATH_CHALLENGE is sent
	validated       chan struct{} // closed when the path the corresponding PATH_RESPONSE is received
	validatePath    func() error
	enablePath      func() error
	failAttach      func(error)
	// probeEpoch stops queued endpoint probes when the path or its target closes.
	probeEpoch *responseEpoch
}

type pathManagerOutgoing struct {
	hasConnID       func(pathID) bool
	getConnID       func(pathID) (_ protocol.ConnectionID, ok bool)
	retireConnID    func(pathID)
	scheduleSending func()
	connCtx         context.Context

	mx             sync.Mutex
	activePath     pathID
	pathsToProbe   []pathID
	paths          map[pathID]*pathOutgoing
	nextPathID     pathID
	pathToSwitchTo *pathOutgoing
}

// newPathManagerOutgoing creates a new pathManagerOutgoing object. This
// function must be side-effect free as it may be called multiple times for a
// single connection.
func newPathManagerOutgoing(
	hasConnID func(pathID) bool,
	getConnID func(pathID) (_ protocol.ConnectionID, ok bool),
	retireConnID func(pathID),
	scheduleSending func(),
	connCtx context.Context,
) *pathManagerOutgoing {
	return &pathManagerOutgoing{
		activePath:      0, // at initialization time, we're guaranteed to be using the handshake path
		nextPathID:      1,
		hasConnID:       hasConnID,
		getConnID:       getConnID,
		retireConnID:    retireConnID,
		scheduleSending: scheduleSending,
		connCtx:         connCtx,
		paths:           make(map[pathID]*pathOutgoing, 4),
	}
}

func (pm *pathManagerOutgoing) connDone() <-chan struct{} {
	if pm.connCtx == nil {
		return nil
	}
	return pm.connCtx.Done()
}

func (pm *pathManagerOutgoing) beginProbe(p *Path) error {
	pm.mx.Lock()
	select {
	case <-p.abandon:
		pm.mx.Unlock()
		return ErrPathClosed
	case <-p.attachFailed:
		err := p.attachErr
		pm.mx.Unlock()
		return err
	default:
	}
	if pm.connCtx != nil {
		select {
		case <-pm.connCtx.Done():
			pm.mx.Unlock()
			return context.Cause(pm.connCtx)
		default:
		}
	}

	// path might already exist, and just being re-probed
	if existingPath, ok := pm.paths[p.id]; ok {
		// Start a new attempt without revoking the path's switch eligibility.
		// Neither sent challenges nor queued retries belong to the new attempt.
		existingPath.pathChallenges = nil
		pm.pathsToProbe = slices.DeleteFunc(pm.pathsToProbe, func(id pathID) bool { return id == p.id })
		existingPath.validated = make(chan struct{})
		pm.pathsToProbe = append(pm.pathsToProbe, p.id)
		pm.mx.Unlock()
		pm.scheduleSending()
		return nil
	}

	path := &pathOutgoing{
		tr:           p.tr,
		probeSent:    make(chan struct{}, 1),
		validated:    make(chan struct{}),
		validatePath: p.validatePath,
		enablePath:   p.enablePath,
		failAttach: func(err error) {
			// Caller holds pm.mx.
			select {
			case <-p.attachFailed:
			default:
				p.attachErr = err
				close(p.attachFailed)
			}
		},
		probeEpoch: &responseEpoch{},
	}
	if p.tr != nil && p.tr.responses != nil {
		path.probeEpoch.parent = p.tr.responses.epoch
	}
	pm.paths[p.id] = path
	pm.pathsToProbe = append(pm.pathsToProbe, p.id)
	pm.mx.Unlock()
	pm.scheduleSending()
	return nil
}

func (pm *pathManagerOutgoing) attachError(p *Path) error {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	return p.attachErr
}

func (pm *pathManagerOutgoing) probeSignals(id pathID) (<-chan struct{}, <-chan struct{}) {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	p, ok := pm.paths[id]
	if !ok {
		return nil, nil
	}
	return p.probeSent, p.validated
}

func (pm *pathManagerOutgoing) retryProbe(p *Path) bool {
	pm.mx.Lock()
	select {
	case <-p.abandon:
		pm.mx.Unlock()
		return false
	default:
	}
	if _, ok := pm.paths[p.id]; !ok {
		pm.mx.Unlock()
		return false
	}
	pm.pathsToProbe = append(pm.pathsToProbe, p.id)
	pm.mx.Unlock()
	pm.scheduleSending()
	return true
}

func (pm *pathManagerOutgoing) closePath(path *Path) error {
	pm.mx.Lock()
	if path.id == pm.activePath {
		pm.mx.Unlock()
		return errors.New("cannot close active path")
	}
	select {
	case <-path.abandon:
		pm.mx.Unlock()
		return nil
	default:
	}
	if p, ok := pm.paths[path.id]; ok {
		p.probeEpoch.revoked.Store(true)
		pm.retireConnID(path.id)
		delete(pm.paths, path.id)
	}
	pm.pathsToProbe = slices.DeleteFunc(pm.pathsToProbe, func(id pathID) bool { return id == path.id })
	close(path.abandon)
	pm.mx.Unlock()

	pm.scheduleSending()
	return nil
}

func (pm *pathManagerOutgoing) switchToPath(id pathID) error {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	p, ok := pm.paths[id]
	if !ok {
		return errPathDoesNotExist
	}
	if !p.isValidated {
		return ErrPathNotValidated
	}
	pm.pathToSwitchTo = p
	pm.activePath = id
	return nil
}

func (pm *pathManagerOutgoing) NewPath(t *Transport, initialRTT time.Duration, enablePath func() error) *Path {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	id := pm.nextPathID
	pm.nextPathID++
	return &Path{
		pathManager:  pm,
		id:           id,
		tr:           t,
		enablePath:   enablePath,
		initialRTT:   initialRTT,
		abandon:      make(chan struct{}),
		attachFailed: make(chan struct{}),
	}
}

func (pm *pathManagerOutgoing) validatePendingPathsLocked() {
	kept := pm.pathsToProbe[:0]
	for _, pID := range pm.pathsToProbe {
		candidate, ok := pm.paths[pID]
		if !ok {
			// if the path doesn't exist in the map, it might have been abandoned
			continue
		}
		if candidate.validatePath != nil {
			if err := candidate.validatePath(); err != nil {
				if candidate.connIDAllocated {
					pm.retireConnID(pID)
				}
				delete(pm.paths, pID)
				if candidate.failAttach != nil {
					candidate.failAttach(err)
				}
				continue
			}
		}
		kept = append(kept, pID)
	}
	pm.pathsToProbe = kept
}

func (pm *pathManagerOutgoing) ValidatePendingPaths() {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	pm.validatePendingPathsLocked()
}

func (pm *pathManagerOutgoing) NextPathToProbe() (_ protocol.ConnectionID, _ ackhandler.Frame, _ *Transport, hasPath bool) {
	pm.mx.Lock()

	pm.validatePendingPathsLocked()
	for len(pm.pathsToProbe) > 0 {
		id := pm.pathsToProbe[0]
		p, ok := pm.paths[id]
		if !ok {
			pm.pathsToProbe = pm.pathsToProbe[1:]
			continue
		}
		// Check peer CID availability before enrolling routes so a candidate does not
		// attach without a CID to probe, and defer committing the spare CID until
		// enablePath succeeds so a target closing before enrollment does not burn it.
		//
		// Borrowed invariant: NextPathToProbe runs on the connection goroutine (sole
		// mutator of connIDManager's spare queue and closed state) while holding pm.mx
		// (serializing Path.Close -> RetireConnIDForPath), and enablePath does not
		// mutate connIDManager, so hasConnID(id) == true stays valid across enablePath.
		if pm.hasConnID != nil && !pm.hasConnID(id) {
			pm.mx.Unlock()
			return protocol.ConnectionID{}, ackhandler.Frame{}, nil, false
		}

		pm.pathsToProbe = pm.pathsToProbe[1:]
		if err := p.enablePath(); err != nil {
			if p.connIDAllocated {
				pm.retireConnID(id)
			}
			delete(pm.paths, id)
			if p.failAttach != nil {
				p.failAttach(err)
			}
			// On a recoverable legacy target rejection, continue to the next queued
			// candidate in this same send attempt so ordinary packing cannot fall
			// through and consume a sole spare peer CID. Fatal attachment failures
			// (such as route collisions) stop immediately so no later target enrolls.
			if isLegacyTargetRejection(err) {
				continue
			}
			hasMore := len(pm.pathsToProbe) > 0
			pm.mx.Unlock()
			if hasMore {
				pm.scheduleSending()
			}
			return protocol.ConnectionID{}, ackhandler.Frame{}, nil, false
		}

		connID, ok := pm.getConnID(id)
		if !ok {
			pm.pathsToProbe = slices.Insert(pm.pathsToProbe, 0, id)
			pm.mx.Unlock()
			return protocol.ConnectionID{}, ackhandler.Frame{}, nil, false
		}
		p.connIDAllocated = true

		var b [8]byte
		_, _ = rand.Read(b[:])
		p.pathChallenges = append(p.pathChallenges, b)
		select {
		case p.probeSent <- struct{}{}:
		default:
		}
		frame := ackhandler.Frame{
			Frame:   &wire.PathChallengeFrame{Data: b},
			Handler: &pathProbeHandler{path: id, epoch: p.probeEpoch},
		}
		tr := p.tr
		pm.mx.Unlock()
		return connID, frame, tr, true
	}

	pm.mx.Unlock()
	return protocol.ConnectionID{}, ackhandler.Frame{}, nil, false
}

func (pm *pathManagerOutgoing) HandlePathResponseFrame(f *wire.PathResponseFrame) {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	for _, p := range pm.paths {
		if slices.Contains(p.pathChallenges, f.Data) {
			p.isValidated = true
			p.pathChallenges = nil
			// Complete the current probe even if an earlier probe validated the path.
			select {
			case <-p.validated:
				// A response to a queued retransmission can arrive after completion.
			default:
				close(p.validated)
			}
			break
		}
	}
}

func (pm *pathManagerOutgoing) HasPendingSwitch() bool {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	return pm.pathToSwitchTo != nil
}

func (pm *pathManagerOutgoing) ShouldSwitchPath() (*Transport, bool) {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	if pm.pathToSwitchTo == nil {
		return nil, false
	}
	p := pm.pathToSwitchTo
	pm.pathToSwitchTo = nil
	return p.tr, true
}

// pathProbeHandler carries the probe's path and submission permission to packet emission.
type pathProbeHandler struct {
	path  pathID
	epoch *responseEpoch
}

var _ ackhandler.FrameHandler = &pathProbeHandler{}

// OnAcked is called when the PATH_CHALLENGE is acked.
// This doesn't validate the path, only receiving the PATH_RESPONSE does.
func (h *pathProbeHandler) OnAcked(wire.Frame) {}

func (h *pathProbeHandler) OnLost(wire.Frame) {}
