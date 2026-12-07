package quic

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/qerr"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

const maxConnIDRegistrationAttempts = 16

var errConnIDRegistrationFailed = errors.New("cannot register connection ID")

type connRunnerCallbacks struct {
	AddConnectionID        func(protocol.ConnectionID) error
	ShutdownError          func() error
	AttachConnectionIDs    func(alias *protocol.ConnectionID, localIDs []protocol.ConnectionID, localLen int) error
	AddPathConnectionID    func(protocol.ConnectionID, protocol.PathID) error
	RollbackConnectionID   func(protocol.ConnectionID)
	RemoveConnectionID     func(protocol.ConnectionID)
	ReplaceWithClosed      func([]protocol.ConnectionID, []byte, time.Duration)
	ReplaceWithClosedTuple func([]protocol.ConnectionID, []byte, net.Addr, packetInfo, time.Duration)
	// ReplaceWithClosedPaths is set on every transport that can route path CIDs.
	ReplaceWithClosedPaths func([]protocol.ConnectionID, *closedPaths, bool, time.Duration)
}

// The memory address of the Transport is used as the key.
type connRunners map[connRunner]connRunnerCallbacks

// A nil path requests ordinary registration. Multipath also registers path zero.
func (c connRunnerCallbacks) registerCID(id protocol.ConnectionID, path *protocol.PathID) error {
	if path != nil {
		if c.AddPathConnectionID != nil {
			return c.AddPathConnectionID(id, *path)
		}
	} else if c.AddConnectionID != nil {
		return c.AddConnectionID(id)
	}
	return errConnIDRegistrationFailed
}

func (cr connRunners) registerCID(id protocol.ConnectionID, path *protocol.PathID) error {
	var added []connRunnerCallbacks
	var visited []connRunnerCallbacks
	var retryableErr error
	rollback := func() {
		for _, previous := range added {
			if previous.RollbackConnectionID != nil {
				previous.RollbackConnectionID(id)
			} else {
				previous.RemoveConnectionID(id)
			}
		}
		added = nil
	}
	for _, c := range cr {
		if retryableErr != nil {
			if c.ShutdownError != nil {
				if err := c.ShutdownError(); err != nil {
					return err
				}
			}
			continue
		}
		err := c.registerCID(id, path)
		if err == nil {
			added = append(added, c)
			continue
		}
		prior := added
		rollback()
		if err == errConnIDRegistrationFailed {
			visited = append(prior, c)
			retryableErr = err
			continue
		}
		return err
	}
	if retryableErr != nil {
		for _, c := range visited {
			if c.ShutdownError != nil {
				if err := c.ShutdownError(); err != nil {
					return err
				}
			}
		}
	}
	return retryableErr
}

func (cr connRunners) RemoveConnectionID(id protocol.ConnectionID) {
	for _, c := range cr {
		c.RemoveConnectionID(id)
	}
}

type connIDToRetire struct {
	t       monotime.Time
	connID  protocol.ConnectionID
	runners []connRunner
}

type connIDGenerator struct {
	pathCIDs    map[protocol.PathID]*issuedPathCIDs
	generator   ConnectionIDGenerator
	highestSeq  uint64
	connRunners connRunners
	ownRunner   connRunner // the runner of a member whose transport is nil

	activeSrcConnIDs        map[uint64]protocol.ConnectionID
	connIDsToRetire         []connIDToRetire       // sorted by t
	initialClientDestConnID *protocol.ConnectionID // nil for the client

	statelessResetter *statelessResetter

	queueControlFrame func(wire.Frame)
}

func newConnIDGenerator(
	runner connRunner,
	initialConnectionID protocol.ConnectionID,
	initialClientDestConnID *protocol.ConnectionID, // nil for the client
	statelessResetter *statelessResetter,
	callbacks connRunnerCallbacks,
	queueControlFrame func(wire.Frame),
	generator ConnectionIDGenerator,
) *connIDGenerator {
	m := &connIDGenerator{
		generator:         generator,
		activeSrcConnIDs:  make(map[uint64]protocol.ConnectionID),
		statelessResetter: statelessResetter,
		connRunners:       map[connRunner]connRunnerCallbacks{runner: callbacks},
		ownRunner:         runner,
		queueControlFrame: queueControlFrame,
	}
	m.activeSrcConnIDs[0] = initialConnectionID
	m.initialClientDestConnID = initialClientDestConnID
	return m
}

func (m *connIDGenerator) SetMaxActiveConnIDs(limit uint64) error {
	if m.pathCIDs != nil {
		return m.issuePathCIDs(0, min(limit, 2))
	}
	if m.generator.ConnectionIDLen() == 0 {
		return nil
	}
	// The active_connection_id_limit transport parameter is the number of
	// connection IDs the peer will store. This limit includes the connection ID
	// used during the handshake, and the one sent in the preferred_address
	// transport parameter.
	// We currently don't send the preferred_address transport parameter,
	// so we can issue (limit - 1) connection IDs.
	for i := uint64(len(m.activeSrcConnIDs)); i < min(limit, protocol.MaxIssuedConnectionIDs); i++ {
		if err := m.issueNewConnID(); err != nil {
			return err
		}
	}
	return nil
}

func (m *connIDGenerator) Retire(seq uint64, sentWithDestConnID protocol.ConnectionID, expiry monotime.Time) error {
	if m.pathCIDs != nil {
		return m.retirePathCID(&wire.PathRetireConnectionIDFrame{SequenceNumber: seq}, sentWithDestConnID, expiry)
	}
	if seq > m.highestSeq {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: fmt.Sprintf("retired connection ID %d (highest issued: %d)", seq, m.highestSeq),
		}
	}
	connID, ok := m.activeSrcConnIDs[seq]
	// We might already have deleted this connection ID, if this is a duplicate frame.
	if !ok {
		return nil
	}
	if connID == sentWithDestConnID {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: fmt.Sprintf("retired connection ID %d (%s), which was used as the Destination Connection ID on this packet", seq, connID),
		}
	}
	m.queueConnIDForRetiring(connID, expiry)

	delete(m.activeSrcConnIDs, seq)
	// Don't issue a replacement for the initial connection ID.
	if seq == 0 {
		return nil
	}
	return m.issueNewConnID()
}

func (m *connIDGenerator) queueConnIDForRetiring(connID protocol.ConnectionID, expiry monotime.Time) {
	idx := slices.IndexFunc(m.connIDsToRetire, func(c connIDToRetire) bool {
		return c.t.After(expiry)
	})
	if idx == -1 {
		idx = len(m.connIDsToRetire)
	}
	runners := make([]connRunner, 0, len(m.connRunners))
	for runner := range m.connRunners {
		runners = append(runners, runner)
	}
	m.connIDsToRetire = slices.Insert(m.connIDsToRetire, idx, connIDToRetire{t: expiry, connID: connID, runners: runners})
}

func (m *connIDGenerator) generateRegisteredCID(path *protocol.PathID) (protocol.ConnectionID, error) {
	for range maxConnIDRegistrationAttempts {
		connID, err := m.generator.GenerateConnectionID()
		if err != nil {
			return protocol.ConnectionID{}, err
		}
		if err := m.connRunners.registerCID(connID, path); err != nil {
			if err == errConnIDRegistrationFailed {
				continue
			}
			return protocol.ConnectionID{}, err
		}
		return connID, nil
	}
	if path != nil {
		return protocol.ConnectionID{}, fmt.Errorf("cannot register path %d connection ID", *path)
	}
	return protocol.ConnectionID{}, errConnIDRegistrationFailed
}

func (m *connIDGenerator) issueNewConnID() error {
	connID, err := m.generateRegisteredCID(nil)
	if err != nil {
		return err
	}
	m.highestSeq++
	m.activeSrcConnIDs[m.highestSeq] = connID
	m.queueControlFrame(&wire.NewConnectionIDFrame{
		SequenceNumber:      m.highestSeq,
		ConnectionID:        connID,
		StatelessResetToken: m.statelessResetter.GetStatelessResetToken(connID),
	})
	return nil
}

func (m *connIDGenerator) SetHandshakeComplete(connIDExpiry monotime.Time) {
	if m.initialClientDestConnID != nil {
		m.queueConnIDForRetiring(*m.initialClientDestConnID, connIDExpiry)
		m.initialClientDestConnID = nil
	}
}

func (m *connIDGenerator) removeRetiringConnID(c connIDToRetire) {
	for _, runner := range c.runners {
		if callbacks, ok := m.connRunners[runner]; ok {
			callbacks.RemoveConnectionID(c.connID)
		}
	}
}

func (m *connIDGenerator) RemoveRetiredConnIDs(now monotime.Time) {
	if len(m.connIDsToRetire) == 0 {
		return
	}
	for _, c := range m.connIDsToRetire {
		if c.t.After(now) {
			break
		}
		m.removeRetiringConnID(c)
		m.connIDsToRetire = m.connIDsToRetire[1:]
	}
}

func (m *connIDGenerator) RemoveAll() {
	for _, cid := range m.extraPathCIDs() {
		m.connRunners.RemoveConnectionID(cid)
	}
	if m.initialClientDestConnID != nil {
		m.connRunners.RemoveConnectionID(*m.initialClientDestConnID)
	}
	for _, connID := range m.activeSrcConnIDs {
		m.connRunners.RemoveConnectionID(connID)
	}
	for _, c := range m.connIDsToRetire {
		m.removeRetiringConnID(c)
	}
}

func (m *connIDGenerator) ReplaceWithClosed(connClose []byte, expiry time.Duration) {
	shared := m.sharedClosingConnIDs()
	for runner, callbacks := range m.connRunners {
		ids := make([]protocol.ConnectionID, len(shared), len(shared)+len(m.connIDsToRetire))
		copy(ids, shared)
		for _, c := range m.connIDsToRetire {
			if slices.Contains(c.runners, runner) {
				ids = append(ids, c.connID)
			}
		}
		callbacks.ReplaceWithClosed(ids, connClose, expiry)
	}
}

func (m *connIDGenerator) ReplaceWithClosedTuple(connClose []byte, addr net.Addr, info packetInfo, expiry time.Duration) {
	shared := m.sharedClosingConnIDs()
	for runner, callbacks := range m.connRunners {
		ids := make([]protocol.ConnectionID, len(shared), len(shared)+len(m.connIDsToRetire))
		copy(ids, shared)
		for _, c := range m.connIDsToRetire {
			if slices.Contains(c.runners, runner) {
				ids = append(ids, c.connID)
			}
		}
		if callbacks.ReplaceWithClosedTuple != nil {
			callbacks.ReplaceWithClosedTuple(ids, connClose, addr, info, expiry)
			continue
		}
		callbacks.ReplaceWithClosed(ids, connClose, expiry)
	}
}

// ReplaceWithClosedPaths installs one cached close on every attached transport.
func (m *connIDGenerator) ReplaceWithClosedPaths(closed *closedPaths, expiry time.Duration) {
	connIDs := m.closingConnIDs()
	for runner, callbacks := range m.connRunners {
		if callbacks.ReplaceWithClosedPaths == nil {
			callbacks.ReplaceWithClosed(connIDs, nil, expiry)
			continue
		}
		callbacks.ReplaceWithClosedPaths(connIDs, closed, runner == m.ownRunner, expiry)
	}
}

func (m *connIDGenerator) sharedClosingConnIDs() []protocol.ConnectionID {
	connIDs := make([]protocol.ConnectionID, 0, len(m.activeSrcConnIDs)+1)
	if m.initialClientDestConnID != nil {
		connIDs = append(connIDs, *m.initialClientDestConnID)
	}
	for _, connID := range m.activeSrcConnIDs {
		connIDs = append(connIDs, connID)
	}
	return append(connIDs, m.extraPathCIDs()...)
}

func (m *connIDGenerator) closingConnIDs() []protocol.ConnectionID {
	connIDs := m.sharedClosingConnIDs()
	for _, c := range m.connIDsToRetire {
		connIDs = append(connIDs, c.connID)
	}
	return connIDs
}

// addPathRunner attaches a transport under private multipath, retaining each issued
// CID's path binding. A refusal leaves the transport and this generator untouched.
func (m *connIDGenerator) addPathRunner(runner *packetHandlerMap, r connRunnerCallbacks, tokens []protocol.StatelessResetToken, handler packetHandler) error {
	var routes []pathRouteEntry
	for id, set := range m.pathCIDs {
		for _, cid := range set.active {
			routes = append(routes, pathRouteEntry{id: cid, path: id})
		}
		for _, entry := range set.retiring {
			routes = append(routes, pathRouteEntry{id: entry.connID, path: id})
		}
	}
	if err := runner.attachRoutes(routes, tokens, handler); err != nil {
		return err
	}
	m.connRunners[runner] = r
	return nil
}

// routedCIDs lists every CID a runner of this connection holds.
func (m *connIDGenerator) routedCIDs() []protocol.ConnectionID {
	ids := m.extraPathCIDs()
	for _, cid := range m.activeSrcConnIDs {
		ids = append(ids, cid)
	}
	for _, entry := range m.connIDsToRetire {
		ids = append(ids, entry.connID)
	}
	if m.initialClientDestConnID != nil {
		ids = append(ids, *m.initialClientDestConnID)
	}
	return ids
}

func (m *connIDGenerator) legacyLocalCIDs() ([]protocol.ConnectionID, int) {
	localIDs := make([]protocol.ConnectionID, 0, len(m.activeSrcConnIDs))
	for _, connID := range m.activeSrcConnIDs {
		localIDs = append(localIDs, connID)
	}
	localLen := -1
	if len(localIDs) == 0 && m.generator != nil {
		localLen = m.generator.ConnectionIDLen()
	}
	return localIDs, localLen
}

func (m *connIDGenerator) validateLegacyRunner(runner *packetHandlerMap) error {
	if m.pathCIDs != nil {
		return fmt.Errorf("legacy migration is unavailable with private multipath credit")
	}
	if _, ok := m.connRunners[runner]; ok {
		return nil
	}
	localIDs, localLen := m.legacyLocalCIDs()
	return runner.validateLegacyTarget(localIDs, localLen)
}

func (m *connIDGenerator) AddConnRunner(runner connRunner, r connRunnerCallbacks) error {
	if m.pathCIDs != nil {
		return fmt.Errorf("legacy migration is unavailable with private multipath credit")
	}
	// The transport might have already been added earlier.
	// This happens if the application migrates back to and old path.
	if _, ok := m.connRunners[runner]; ok {
		return nil
	}
	localIDs, localLen := m.legacyLocalCIDs()
	if r.AttachConnectionIDs != nil {
		if err := r.AttachConnectionIDs(m.initialClientDestConnID, localIDs, localLen); err != nil {
			return err
		}
		m.connRunners[runner] = r
		return nil
	}
	if r.AddConnectionID == nil {
		return errConnIDRegistrationFailed
	}
	if h, ok := runner.(*packetHandlerMap); ok && h.handlers != nil {
		if err := h.validateLegacyTarget(localIDs, localLen); err != nil {
			return err
		}
	}
	added := make([]protocol.ConnectionID, 0, len(m.activeSrcConnIDs)+1)
	add := func(id protocol.ConnectionID) bool {
		if err := r.AddConnectionID(id); err != nil {
			for _, previous := range added {
				r.RemoveConnectionID(previous)
			}
			return false
		}
		added = append(added, id)
		return true
	}
	if m.initialClientDestConnID != nil {
		if !add(*m.initialClientDestConnID) {
			return errConnIDRegistrationFailed
		}
	}
	for _, connID := range m.activeSrcConnIDs {
		if !add(connID) {
			return errConnIDRegistrationFailed
		}
	}
	m.connRunners[runner] = r
	return nil
}
