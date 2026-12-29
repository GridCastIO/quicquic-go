package quic

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
)

// ErrTransportClosed is returned by [Transport.Listen], [Transport.ListenEarly], [Transport.Dial],
// or [Transport.DialEarly] after [Transport.Close] is called.
var ErrTransportClosed = &errTransportClosed{}

type errTransportClosed struct {
	err error
}

func (e *errTransportClosed) Unwrap() []error { return []error{net.ErrClosed, e.err} }

func (e *errTransportClosed) Error() string {
	if e.err == nil {
		return "quic: transport closed"
	}
	return fmt.Sprintf("quic: transport closed: %s", e.err)
}

func (e *errTransportClosed) Is(target error) bool {
	_, ok := target.(*errTransportClosed)
	return ok
}

var errListenerAlreadySet = errors.New("listener already set")

type closePacket struct {
	payload   []byte
	addr      net.Addr
	info      packetInfo
	authority *connAuthority
	responses *endpointResponses
}

// The Transport is the central point to manage incoming and outgoing QUIC connections.
// QUIC demultiplexes connections based on their QUIC Connection IDs, not based on the 4-tuple.
// This means that a single UDP socket can be used for listening for incoming connections, as well as
// for dialing an arbitrary number of outgoing connections.
// A Transport handles a single [net.PacketConn], and offers a range of configuration options
// compared to the simple helper functions like [Listen] and [Dial] that this package provides.
// By default, listeners share a process-wide limit of 1024 pending TLS handshakes,
// with at most 128 per source IP, and require Retry when either limit is half full.
// [Transport.ConfigureSetupAdmissionV1] replaces this with a caller-managed budget.
type Transport struct {
	// A single [net.PacketConn] can only be handled by one Transport.
	// Bad things will happen if passed to multiple Transports.
	//
	// A number of optimizations will be enabled if the connection implements [OOBCapablePacketConn],
	// as a [net.UDPConn] does.
	// 1. It enables the Don't Fragment (DF) bit on the IP header.
	//    This is required to run DPLPMTUD (Path MTU Discovery, RFC 8899).
	// 2. It enables reading of the ECN bits from the IP header.
	//    This allows the remote node to speed up its loss detection and recovery.
	// 3. It uses batched syscalls (recvmmsg) to more efficiently receive packets from the socket.
	// 4. It uses Generic Segmentation Offload (GSO) to efficiently send batches of packets (on Linux).
	//
	// After passing the connection to the Transport, it's invalid to call [net.PacketConn.ReadFrom],
	// [net.PacketConn.WriteTo], [OOBCapablePacketConn.ReadMsgUDP], or
	// [OOBCapablePacketConn.WriteMsgUDP] on the connection.
	Conn net.PacketConn

	// The length of the connection ID in bytes.
	// It can be any value between 1 and 20.
	// Due to the increased risk of collisions, it is not recommended to use connection IDs shorter than 4 bytes.
	// If unset, a 4 byte connection ID will be used.
	ConnectionIDLength int

	// Use for generating new connection IDs.
	// This allows the application to control of the connection IDs used,
	// which allows routing / load balancing based on connection IDs.
	// All Connection IDs returned by the ConnectionIDGenerator MUST
	// have the same length.
	ConnectionIDGenerator ConnectionIDGenerator

	// The StatelessResetKey is used to generate stateless reset tokens.
	// If no key is configured, sending of stateless resets is disabled.
	// It is highly recommended to configure a stateless reset key, as stateless resets
	// allow the peer to quickly recover from crashes and reboots of this node.
	// See section 10.3 of RFC 9000 for details.
	StatelessResetKey *StatelessResetKey

	// The TokenGeneratorKey is used to encrypt session resumption tokens.
	// If no key is configured, a random key will be generated.
	// If multiple servers are authoritative for the same domain, they should use the same key,
	// see section 8.1.3 of RFC 9000 for details.
	TokenGeneratorKey *TokenGeneratorKey

	// MaxTokenAge is the maximum age of the resumption token presented during the handshake.
	// These tokens allow skipping address resumption when resuming a QUIC connection,
	// and are especially useful when using 0-RTT.
	// If not set, it defaults to 24 hours.
	// See section 8.1.3 of RFC 9000 for details.
	MaxTokenAge time.Duration

	// DisableVersionNegotiationPackets disables the sending of Version Negotiation packets.
	// This can be useful if version information is exchanged out-of-band.
	// It has no effect for clients.
	DisableVersionNegotiationPackets bool

	// VerifySourceAddress decides if a connection attempt originating from unvalidated source
	// addresses first needs to go through source address validation using QUIC's Retry mechanism,
	// as described in RFC 9000 section 8.1.2.
	// Note that the address passed to this callback is unvalidated, and might be spoofed in case
	// of an attack.
	// Validating the source address adds one additional network roundtrip to the handshake,
	// and should therefore only be used if a suspiciously high number of incoming connection is recorded.
	// For most use cases, wrapping the Allow function of a rate.Limiter will be a reasonable
	// implementation of this callback (negating its return value).
	// Without ConfigureSetupAdmissionV1, the default setup budget also requires
	// Retry under pressure, even when this callback is nil or returns false.
	// With it, an attempt that was sent a Retry can be sent another one for a later
	// Initial without a valid token, even when this callback then returns false.
	// ConfigureSetupAdmissionV1 documents the limits.
	VerifySourceAddress func(net.Addr) bool

	// ConnContext is called when the server accepts a new connection. To reject a connection return
	// a non-nil error.
	// The context is closed when the connection is closed, or when the handshake fails for any reason.
	// The context returned from the callback is used to derive every other context used during the
	// lifetime of the connection:
	// * the context passed to crypto/tls (and used on the [tls.ClientHelloInfo])
	// * the context used by [Config.Tracer]
	// * the context returned from [Conn.Context]
	// * the context returned from [SendStream.Context]
	// It is not used for dialed connections.
	ConnContext func(context.Context, *ClientInfo) (context.Context, error)

	// A Tracer traces events that don't belong to a single QUIC connection.
	// The [qlogwriter.Recorder] is closed when the transport is closed.
	Tracer qlogwriter.Recorder

	mutex       sync.Mutex
	handlers    map[protocol.ConnectionID]packetHandlerEntry
	resetTokens map[protocol.StatelessResetToken]packetHandler
	// capturedResets counts stateless reset callbacks that have left the map and not
	// yet returned, per handler, so detachment can't be published ahead of them.
	capturedResets map[packetHandler]int
	// resetsStopped is set for good when a multipath connection detaches, because its
	// live CIDs would then read as unknown, and a reset under this key is valid for them.
	resetsStopped atomic.Bool

	packetIO packetIOConfig

	// packetCeiling is fixed before initialization and copied at construction.
	packetCeiling packetCeiling

	initOnce sync.Once
	initErr  error

	// If no ConnectionIDGenerator is set, this is the ConnectionIDLength.
	connIDLen int
	// Set in init.
	// If no ConnectionIDGenerator is set, this is set to a default.
	connIDGenerator   ConnectionIDGenerator
	statelessResetter *statelessResetter

	server *baseServer

	conn       rawConn
	responses  *endpointResponses
	policyConn packetPolicyConn
	// nativeIOConn is the socket granted to the native endpoint. It and responses
	// are configured before initialization and immutable thereafter.
	nativeIOConn net.PacketConn
	// candidates is joined before initialization and immutable thereafter.
	candidates *candidateGroup
	// setupAdmission is configured before initialization and immutable thereafter.
	setupAdmission setupAdmission
	// dialSetupAdmission is configured before initialization and immutable thereafter.
	dialSetupAdmission dialSetupAdmission
	// receivePhases is configured before initialization and immutable thereafter.
	receivePhases           bool
	receivePhasesConfigured bool
	// ackThreshold is configured before initialization and immutable
	// thereafter. Zero keeps the default acknowledgment rule.
	ackThreshold int
	// sendThreadQoS is configured before initialization and immutable
	// thereafter.
	sendThreadQoS bool

	closeQueue          chan closePacket
	statelessResetQueue chan receivedPacket

	listening         chan struct{} // is closed when listen returns
	readRetryCanceled chan struct{} // closed under mutex when temporary reads must stop
	closeErr          error
	transportClosed   bool // actual transport shutdown, distinct from single-use listener closure
	// readFailed means a read failure closed the transport and spared some of its
	// connections. Transport.Close clears it, by destroying them.
	readFailed bool
	// closingStates keeps retirement reachable from shutdown even when the
	// owning clock stops before expiry. Protected by mutex.
	closingStates map[*time.Timer]closingState
	createdConn   bool
	isSingleUse   bool // was created for a single server or client, i.e. by calling quic.Listen or quic.Dial

	readingNonQUICPackets atomic.Bool
	nonQUICPackets        chan receivedPacket

	// receiveCoalescingFallbacks is the count kept by the reader of a socket
	// this transport reads itself, when that reader has one (#860).
	receiveCoalescingFallbacks atomic.Pointer[atomic.Uint64]

	logger utils.Logger
}

// Listen starts listening for incoming QUIC connections.
// There can only be a single listener on any net.PacketConn.
// Listen may only be called again after the current listener was closed.
func (t *Transport) Listen(tlsConf *tls.Config, conf *Config) (*Listener, error) {
	s, err := t.createServer(tlsConf, conf, false)
	if err != nil {
		return nil, err
	}
	return &Listener{baseServer: s}, nil
}

// ListenEarly starts listening for incoming QUIC connections.
// There can only be a single listener on any net.PacketConn.
// ListenEarly may only be called again after the current listener was closed.
func (t *Transport) ListenEarly(tlsConf *tls.Config, conf *Config) (*EarlyListener, error) {
	s, err := t.createServer(tlsConf, conf, true)
	if err != nil {
		return nil, err
	}
	return &EarlyListener{baseServer: s}, nil
}

func (t *Transport) createServer(tlsConf *tls.Config, conf *Config, allow0RTT bool) (*baseServer, error) {
	if tlsConf == nil {
		return nil, errors.New("quic: tls.Config not set")
	}
	requested := conf
	var err error
	conf, err = prepareConfig(conf)
	if err != nil {
		return nil, err
	}

	t.mutex.Lock()
	defer t.mutex.Unlock()

	if t.closeErr != nil {
		return nil, t.closeErr
	}
	if t.server != nil {
		return nil, errListenerAlreadySet
	}
	if err := t.admitConnectionConfig(requested); err != nil {
		return nil, err
	}
	if err := t.init(false); err != nil {
		return nil, err
	}
	s := newServer(
		t.conn,
		(*packetHandlerMap)(t),
		t.connIDGenerator,
		t.statelessResetter,
		t.ConnContext,
		tlsConf,
		conf,
		t.Tracer,
		t.closeServer,
		*t.TokenGeneratorKey,
		maxTokenAgeOrDefault(t.MaxTokenAge),
		t.VerifySourceAddress,
		t.DisableVersionNegotiationPackets,
		allow0RTT,
		t.setupAdmission,
		t.packetCeiling,
	)
	t.server = s
	return s, nil
}

// maxTokenAgeOrDefault applies the default of [Transport.MaxTokenAge].
func maxTokenAgeOrDefault(age time.Duration) time.Duration {
	if age == 0 {
		return 24 * time.Hour
	}
	return age
}

// Dial dials a new connection to a remote host (not using 0-RTT).
func (t *Transport) Dial(ctx context.Context, addr net.Addr, tlsConf *tls.Config, conf *Config) (*Conn, error) {
	return t.dial(ctx, addr, "", tlsConf, conf, false)
}

// DialEarly dials a new connection, attempting to use 0-RTT if possible.
func (t *Transport) DialEarly(ctx context.Context, addr net.Addr, tlsConf *tls.Config, conf *Config) (*Conn, error) {
	return t.dial(ctx, addr, "", tlsConf, conf, true)
}

func (t *Transport) dial(ctx context.Context, addr net.Addr, host string, tlsConf *tls.Config, conf *Config, use0RTT bool) (*Conn, error) {
	if err := t.admitConnectionConfig(conf); err != nil {
		return nil, err
	}
	if err := t.init(t.isSingleUse); err != nil {
		return nil, err
	}
	conf, err := prepareConfig(conf)
	if err != nil {
		return nil, err
	}
	// Initialization ends configuration, so the admission is now immutable.
	if t.dialSetupAdmission != nil && use0RTT {
		return nil, errDialEarlySetupAdmission
	}
	tlsConf = tlsConf.Clone()
	setTLSConfigServerName(tlsConf, addr, host)
	setup, admitted := t.dialSetupAdmission.acquire(ctx, addr)
	if !admitted {
		return nil, errDialSetupRefused
	}
	return t.doDial(ctx,
		newSendConn(t.conn, addr, packetInfo{}, utils.DefaultLogger),
		tlsConf,
		conf,
		0,
		false,
		use0RTT,
		conf.Versions[0],
		false,
		setup,
	)
}

// doDial owns setup until it binds it to the connection it constructs; every
// earlier exit releases it.
func (t *Transport) doDial(
	ctx context.Context,
	sendConn sendConn,
	tlsConf *tls.Config,
	config *Config,
	initialPacketNumber protocol.PacketNumber,
	hasNegotiatedVersion bool,
	use0RTT bool,
	version protocol.Version,
	initialPacketSizeLowered bool,
	setup *setupReservation,
) (*Conn, error) {
	srcConnID, err := t.connIDGenerator.GenerateConnectionID()
	if err != nil {
		setup.teardown()
		return nil, err
	}
	destConnID, err := generateConnectionIDForInitial()
	if err != nil {
		setup.teardown()
		return nil, err
	}

	t.mutex.Lock()
	if t.closeErr != nil {
		t.mutex.Unlock()
		setup.teardown()
		return nil, t.closeErr
	}
	if t.candidates.isFenced() {
		t.mutex.Unlock()
		setup.teardown()
		return nil, errCandidateFenced
	}
	if _, occupied := t.handlers[srcConnID]; occupied {
		t.mutex.Unlock()
		setup.teardown()
		return nil, errConnIDRegistrationFailed
	}

	var qlogTrace qlogwriter.Trace
	if config.Tracer != nil {
		qlogTrace = config.Tracer(ctx, true, destConnID)
	}

	logger := utils.DefaultLogger.WithPrefix("client")
	logger.Infof("Starting new connection to %s (%s -> %s), source connection ID %s, destination connection ID %s, version %s", tlsConf.ServerName, sendConn.LocalAddr(), sendConn.RemoteAddr(), srcConnID, destConnID, version)

	conn := newClientConnection(
		context.WithoutCancel(ctx),
		sendConn,
		(*packetHandlerMap)(t),
		destConnID,
		srcConnID,
		t.connIDGenerator,
		t.statelessResetter,
		config,
		tlsConf,
		initialPacketNumber,
		use0RTT,
		hasNegotiatedVersion,
		initialPacketSizeLowered,
		qlogTrace,
		logger,
		version,
		t.packetCeiling,
	)
	if !setup.bind(conn.Conn) {
		// The deadline passed while no connection held the reservation.
		t.mutex.Unlock()
		err := errSetupDeadlineExceeded()
		conn.abortUnstarted(err)
		setup.teardown()
		return nil, err
	}
	conn.installReceivePhase(t.receivePhases)
	conn.installAckThreshold(t.ackThreshold)
	conn.installSendThreadQoS(t.sendThreadQoS)
	if err := conn.bindCandidate(t.candidates); err != nil {
		t.mutex.Unlock()
		conn.abortUnstarted(err)
		return nil, err
	}
	if err := conn.installNativeRoute(t, sendConn.RemoteAddr(), packetInfo{}); err != nil {
		t.mutex.Unlock()
		conn.abortUnstarted(err)
		return nil, err
	}
	t.handlers[srcConnID] = packetHandlerEntry{handler: conn}
	t.mutex.Unlock()

	// The error channel needs to be buffered, as the run loop will continue running
	// after doDial returns (if the handshake is successful).
	// Similarly, the recreateChan needs to be buffered; in case a different case is selected.
	errChan := make(chan error, 1)
	recreateChan := make(chan errCloseForRecreating, 1)
	go func() {
		err := conn.run()
		// Borrowed invariant: Conn.run returns a direct *errCloseForRecreating only
		// when Conn.handleCloseError confirmed this connection's own Version
		// Negotiation recreation (synthetic connTestHooks may also return one).
		if recreateErr, ok := err.(*errCloseForRecreating); ok && recreateErr != nil {
			recreateChan <- *recreateErr
			return
		}
		if t.isSingleUse {
			t.Close()
		}
		errChan <- err
	}()

	// Only set when we're using 0-RTT.
	// Otherwise, earlyConnChan will be nil. Receiving from a nil chan blocks forever.
	var earlyConnChan <-chan struct{}
	if use0RTT {
		earlyConnChan = conn.earlyConnReady()
	}

	select {
	case <-ctx.Done():
		conn.destroy(nil)
		// wait until the Go routine that called Conn.run() returns
		select {
		case <-errChan:
		case <-recreateChan:
			// The connection detached its reservation for a recreation that
			// will not happen.
			setup.teardown()
		}
		return nil, context.Cause(ctx)
	case params := <-recreateChan:
		return t.doDial(ctx,
			sendConn,
			tlsConf,
			config,
			params.nextPacketNumber,
			true,
			use0RTT,
			params.nextVersion,
			params.initialPacketSizeLowered,
			setup,
		)
	case err := <-errChan:
		return nil, err
	case <-earlyConnChan:
		// ready to send 0-RTT data
		return conn.Conn, nil
	case <-conn.HandshakeComplete():
		// handshake successfully completed
		// A refused stage change keeps the reservation until this teardown ends.
		if !setup.completeDial() {
			conn.refuseDialCompletion()
			return nil, <-errChan
		}
		return conn.Conn, nil
	}
}

func (t *Transport) init(allowZeroLengthConnIDs bool) error {
	if err := t.beginPacketIO(); err != nil {
		return err
	}
	t.initOnce.Do(func() {
		var conn rawConn
		managed := t.managedBuffers()
		if c, ok := t.Conn.(rawConn); ok {
			conn = c
		} else {
			var err error
			conn, err = wrapConnWithManagedBuffers(t.Conn, t.receiveCoalescingAllowed(), managed, t.packetCeiling)
			if err != nil {
				t.initErr = err
				return
			}
		}

		if reader, ok := conn.(receiveCoalescingFallbackReader); ok {
			t.receiveCoalescingFallbacks.Store(reader.receiveCoalescingFallbackCount())
		}
		conn = t.wrapExternalPacketIO(conn)
		t.traceManagedBuffers(managed, conn)
		t.policyConn.rawConn = conn
		conn = &t.policyConn

		t.logger = utils.DefaultLogger // TODO: make this configurable
		t.conn = conn
		t.handlers = make(map[protocol.ConnectionID]packetHandlerEntry)
		t.resetTokens = make(map[protocol.StatelessResetToken]packetHandler)
		t.listening = make(chan struct{})
		t.readRetryCanceled = make(chan struct{})

		t.closeQueue = make(chan closePacket, 4)
		t.statelessResetQueue = make(chan receivedPacket, 4)
		t.nonQUICPackets = make(chan receivedPacket, maxQueuedNonQUICPackets)
		if t.TokenGeneratorKey == nil {
			var key TokenGeneratorKey
			if _, err := rand.Read(key[:]); err != nil {
				t.initErr = err
				return
			}
			t.TokenGeneratorKey = &key
		}

		if t.ConnectionIDGenerator != nil {
			t.connIDGenerator = t.ConnectionIDGenerator
			t.connIDLen = t.ConnectionIDGenerator.ConnectionIDLen()
		} else {
			connIDLen := t.ConnectionIDLength
			if t.ConnectionIDLength == 0 && !allowZeroLengthConnIDs {
				connIDLen = protocol.DefaultConnectionIDLength
			}
			t.connIDLen = connIDLen
			t.connIDGenerator = &protocol.DefaultConnectionIDGenerator{ConnLen: t.connIDLen}
		}
		t.statelessResetter = newStatelessResetter(t.StatelessResetKey)

		go func() {
			defer close(t.listening)
			t.listen(conn)

			if t.createdConn {
				// A single-use listener stops reading without a transport close, and
				// this helper's grant ends with it. No caller inherits the socket.
				t.responses.revoke()
				t.responses.seal()
				conn.Close()
			}
		}()
		go t.runSendQueue()
	})
	return t.initErr
}

// WriteTo sends a packet on the underlying connection.
func (t *Transport) WriteTo(b []byte, addr net.Addr) (int, error) {
	if t.responses != nil {
		t.mutex.Lock()
		closed := t.transportClosed
		t.mutex.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		// A public write is the route's first use when no connection preceded it, so
		// it seals configuration without starting the reader.
		if err := t.beginPacketIO(); err != nil {
			return 0, err
		}
		return t.responses.backend.writePublic(b, addr, t.responses.epoch)
	}
	if err := t.init(false); err != nil {
		return 0, err
	}
	return t.conn.WritePacket(b, addr, nil, 0, protocol.ECNUnsupported)
}

func (t *Transport) runSendQueue() {
	for {
		select {
		case <-t.listening:
			// The listener has stopped producing reset input. This worker
			// owns disposal, so Close doesn't have to join a blocked write.
			for {
				select {
				case p := <-t.statelessResetQueue:
					p.buffer.Release()
				default:
					return
				}
			}
		case p := <-t.closeQueue:
			if p.authority.permitsClose() {
				responses := p.responses
				if responses == nil {
					responses = t.responses
				}
				responses.send(nil, t.conn, p.payload, p.addr, p.info)
			}
		case p := <-t.statelessResetQueue:
			if t.candidates.isFenced() {
				p.buffer.Release() // queued before the fence, unrelated to the winner
				continue
			}
			t.sendStatelessReset(p)
		}
	}
}

// Close stops listening for UDP datagrams on [Transport.Conn].
// It abruptly terminates all existing connections, without sending a CONNECTION_CLOSE
// to the peers. It is the application's responsibility to cleanly terminate existing
// connections prior to calling Close.
//
// With a [Transport.ConfigureMultipathIOV1] grant, a CONNECTION_CLOSE that a connection
// has already handed to the endpoint still gets its write budget. Close waits for it to
// be written, to expire or to end with an endpoint fault, for at most maxWriteDuration
// and a small tolerance, and never for a blocked write. Past that, the close is lost.
// With no such close there is no wait.
//
// If a server was started, it will be closed as well.
// It is not possible to start any new server or dial new connections after that.
//
// For external packet I/O or fixed-peer configuration, Close reports initialization or binding
// errors after stopping any initialized listener and connections. A binding
// failure before initialization may mean no reader was started. Close does not
// close a caller-owned socket.
func (t *Transport) Close() error {
	// avoid race condition if the transport is currently being initialized
	initErr := t.init(false)

	t.responses.awaitDepositedCloses()
	t.close(nil)
	var connErr error
	if t.createdConn {
		// A concurrent closer gets an error while the socket is still closing,
		// so wait for the receive loop before reporting it.
		connErr = t.Conn.Close()
	} else if t.conn != nil {
		t.conn.SetReadDeadline(time.Now())
		defer func() { t.conn.SetReadDeadline(time.Time{}) }()
	}
	if t.listening != nil {
		<-t.listening // wait until listening returns
	}
	if connErr != nil {
		return connErr
	}
	if t.packetIO.external != nil || t.policyConn.policy != nil || t.policyConn.network != nil {
		return initErr
	}
	return nil
}

func (t *Transport) closeServer() {
	t.mutex.Lock()

	t.server = nil
	if t.isSingleUse && t.closeErr == nil {
		t.closeErr = ErrServerClosed
	}

	if len(t.handlers) == 0 {
		t.maybeStopListening()
	}
	t.mutex.Unlock()
	if t.isSingleUse {
		t.retireClosedStates(true)
	}
}

func (t *Transport) close(e error) {
	t.mutex.Lock()

	if t.transportClosed {
		if e != nil || !t.readFailed {
			t.mutex.Unlock()
			return
		}
		t.readFailed = false
		t.endHandlers(t.closeErr, false)
		return
	}

	readFailed := e != nil
	e = &errTransportClosed{err: e}
	t.transportClosed, t.readFailed = true, readFailed
	t.responses.revoke()
	// Sealing precedes logical shutdown, so no captured producer can reach the
	// socket once it begins. It doesn't wait for the writer.
	t.responses.seal()
	t.closeErr = e
	t.cancelReadRetry()
	server := t.server
	t.server = nil
	if server != nil {
		t.mutex.Unlock()
		server.close(e, true)
		t.mutex.Lock()
	}

	t.endHandlers(e, t.readFailed)

	if t.Tracer != nil {
		t.Tracer.Close()
	}
}

// transportFailureOwner is a handler that can outlive its transport's read failure. It
// reports whether it accepted the fact, and decides for itself on its own goroutine.
type transportFailureOwner interface {
	transportFailed(error) bool
}

// endHandlers destroys existing connections, other than those a read failure spares.
// The caller holds mutex, which orders this against detachment, and it is released here.
func (t *Transport) endHandlers(e error, spare bool) {
	var wg sync.WaitGroup
	for _, handler := range t.handlers {
		if owner, ok := handler.handler.(transportFailureOwner); ok && spare && owner.transportFailed(e) {
			continue
		}
		wg.Go(func() { handler.handler.destroy(e) })
	}
	t.mutex.Unlock() // closing connections requires releasing transport mutex
	wg.Wait()
	t.retireClosedStates(false)
}

type closingState struct {
	setup  *setupReservation
	retire func()
}

func (t *Transport) retireClosedStates(onlySetup bool) {
	t.mutex.Lock()
	states := make([]closingState, 0, len(t.closingStates))
	for _, state := range t.closingStates {
		states = append(states, state)
	}
	t.mutex.Unlock()
	// A release callback may inspect the transport. Each retirement also waits
	// for a competing timer's retirement to finish before returning.
	for _, state := range states {
		// A listener admission stop must not remove established closing/draining
		// routes. Only actual transport shutdown retires those before expiry.
		if !onlySetup || state.setup.unsettled() {
			state.retire()
		}
	}
}

// cancelReadRetry interrupts a pending temporary-read wait. The caller holds mutex.
// It is separate from listening, which only closes after the receive goroutine exits.
func (t *Transport) cancelReadRetry() {
	if t.readRetryCanceled == nil {
		return // initialization failed before a reader was started
	}
	select {
	case <-t.readRetryCanceled:
	default:
		close(t.readRetryCanceled)
	}
}

// only print warnings about the UDP receive buffer size once
var setBufferWarningOnce sync.Once

// Temporary read failures (including expired caller deadlines) must not spin.
// Keep recovery responsive while bounding retries during a persistent failure.
const (
	initialReadRetryDelay = 5 * time.Millisecond
	maxReadRetryDelay     = 100 * time.Millisecond
)

func (t *Transport) listen(conn rawConn) {
	if reader, ok := conn.(interface{ releaseReadBuffers() }); ok {
		defer reader.releaseReadBuffers()
	}
	defer func() {
		// This goroutine is the sole producer. Concurrent non-QUIC readers
		// can still receive, but each packet belongs to exactly one receiver.
		for {
			select {
			case p := <-t.nonQUICPackets:
				p.buffer.Release()
			default:
				return
			}
		}
	}()
	var retryDelay time.Duration
	for {
		p, err := conn.ReadPacket()
		//nolint:staticcheck // SA1019 ignore this!
		// TODO: This code is used to ignore wsa errors on Windows.
		// Since net.Error.Temporary is deprecated as of Go 1.18, we should find a better solution.
		// See https://github.com/quic-go/quic-go/issues/1737 for details.
		if nerr, ok := err.(net.Error); ok && nerr.Temporary() {
			t.mutex.Lock()
			closed := t.closeErr != nil
			t.mutex.Unlock()
			if closed {
				return
			}
			t.logger.Debugf("Temporary error reading from conn: %w", err)
			if retryDelay == 0 {
				retryDelay = initialReadRetryDelay
			} else {
				retryDelay = min(2*retryDelay, maxReadRetryDelay)
			}
			timer := time.NewTimer(retryDelay)
			select {
			case <-t.readRetryCanceled:
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		if err != nil {
			// Windows returns an error when receiving a UDP datagram that doesn't fit into the provided buffer.
			if isRecvMsgSizeErr(err) {
				continue
			}
			t.close(err)
			return
		}
		retryDelay = 0
		t.handlePacket(p)
	}
}

func (t *Transport) maybeStopListening() {
	if t.isSingleUse && t.closeErr != nil {
		t.cancelReadRetry()
		t.conn.SetReadDeadline(time.Now())
	}
}

func (t *Transport) handlePacket(p receivedPacket) {
	if len(p.data) == 0 {
		// Empty datagrams still own pooled storage that must be released.
		if p.buffer != nil {
			p.buffer.Release()
		}
		return
	}
	if !wire.IsPotentialQUICPacket(p.data[0]) && !wire.IsLongHeaderPacket(p.data[0]) {
		t.handleNonQUICPacket(p)
		return
	}
	connID, err := wire.ParseConnectionID(p.data, t.connIDLen)
	if err != nil {
		t.logger.Debugf("error parsing connection ID on packet from %s: %s", p.remoteAddr, err)
		if t.Tracer != nil {
			t.Tracer.RecordEvent(qlog.PacketDropped{
				Raw:     qlog.RawInfo{Length: int(p.Size())},
				Trigger: qlog.PacketDropHeaderParseError,
			})
		}
		p.buffer.Release()
		return
	}

	// If there's a connection associated with the connection ID, pass the packet there.
	if (*packetHandlerMap)(t).deliverPermitted(connID, p) {
		return
	}
	// RFC 9000 section 10.3.1 requires that the stateless reset detection logic is run for both
	// packets that cannot be associated with any connections, and for packets that can't be decrypted.
	// We deviate from the RFC and ignore the latter: If a packet's connection ID is associated with an
	// existing connection, it is dropped there if if it can't be decrypted.
	// Stateless resets use random connection IDs, and at reasonable connection ID lengths collisions are
	// exceedingly rare. In the unlikely event that a stateless reset is misrouted to an existing connection,
	// it is to be expected that the next stateless reset will be correctly detected.
	if isStatelessReset := t.maybeHandleStatelessReset(p.data); isStatelessReset {
		p.buffer.Release()
		return
	}
	if t.candidates.isFenced() {
		// A selected or closed group creates no connection and sends no
		// response for an unknown connection ID.
		p.buffer.Release()
		return
	}
	if !wire.IsLongHeaderPacket(p.data[0]) {
		if statelessResetQueued := t.maybeSendStatelessReset(p); !statelessResetQueued {
			if t.Tracer != nil {
				t.Tracer.RecordEvent(qlog.PacketDropped{
					Header:  qlog.PacketHeader{PacketType: qlog.PacketType1RTT},
					Raw:     qlog.RawInfo{Length: int(p.Size())},
					Trigger: qlog.PacketDropUnknownConnectionID,
				})
			}
			p.buffer.Release()
		}
		return
	}

	t.mutex.Lock()
	defer t.mutex.Unlock()
	if t.server == nil { // no server set
		t.logger.Debugf("received a packet with an unexpected connection ID %s", connID)
		if t.Tracer != nil {
			t.Tracer.RecordEvent(qlog.PacketDropped{
				Raw:     qlog.RawInfo{Length: int(p.Size())},
				Trigger: qlog.PacketDropUnknownConnectionID,
			})
		}
		p.buffer.Release()
		return
	}
	t.server.handlePacket(p)
}

func (t *Transport) maybeSendStatelessReset(p receivedPacket) (statelessResetQueued bool) {
	if t.StatelessResetKey == nil || t.resetsStopped.Load() {
		return false
	}

	// Don't send a stateless reset in response to very small packets.
	// This includes packets that could be stateless resets.
	if len(p.data) <= protocol.MinStatelessResetSize {
		return false
	}

	// it's fine to not send a stateless reset when we're busy;
	// only the listen goroutine enqueues, so the capacity check cannot race
	if len(t.statelessResetQueue) == cap(t.statelessResetQueue) {
		return false
	}
	t.statelessResetQueue <- p
	return true
}

func (t *Transport) sendStatelessReset(p receivedPacket) {
	defer p.buffer.Release()
	if t.resetsStopped.Load() {
		return // queued before a detachment, which must not be answered for
	}

	connID, err := wire.ParseConnectionID(p.data, t.connIDLen)
	if err != nil {
		t.logger.Errorf("error parsing connection ID on packet from %s: %s", p.remoteAddr, err)
		return
	}
	token := t.statelessResetter.GetStatelessResetToken(connID)
	t.logger.Debugf("Sending stateless reset to %s (connection ID: %s). Token: %#x", p.remoteAddr, connID, token)
	data := make([]byte, protocol.MinStatelessResetSize-16, protocol.MinStatelessResetSize)
	rand.Read(data)
	data[0] = (data[0] & 0x7f) | 0x40
	data = append(data, token[:]...)
	if err := t.responses.send(t.candidates, t.conn, data, p.remoteAddr, p.info); err != nil {
		t.logger.Debugf("Error sending Stateless Reset to %s: %s", p.remoteAddr, err)
	}
}

func (t *Transport) maybeHandleStatelessReset(data []byte) bool {
	// stateless resets are always short header packets
	if wire.IsLongHeaderPacket(data[0]) {
		return false
	}
	if len(data) < 17 /* type byte + 16 bytes for the reset token */ {
		return false
	}

	token := protocol.StatelessResetToken(data[len(data)-16:])
	t.mutex.Lock()
	conn, ok := t.resetTokens[token]
	captured := ok && handlerAuthority(conn).permitsWork()
	if captured {
		if t.capturedResets == nil {
			t.capturedResets = make(map[packetHandler]int)
		}
		t.capturedResets[conn]++
	}
	t.mutex.Unlock()

	if ok && !handlerAuthority(conn).permitsWork() {
		return true // a fenced candidate's lifetime belongs to its group transition
	}
	if ok {
		t.logger.Debugf("Received a stateless reset with token %#x. Closing connection.", token)
		go func() {
			conn.destroy(&StatelessResetError{})
			t.mutex.Lock()
			if t.capturedResets[conn]--; t.capturedResets[conn] == 0 {
				delete(t.capturedResets, conn)
			}
			t.mutex.Unlock()
		}()
		return true
	}
	return false
}

func (t *Transport) handleNonQUICPacket(p receivedPacket) {
	// Strictly speaking, this is racy,
	// but we only care about receiving packets at some point after ReadNonQUICPacket has been called.
	if !t.readingNonQUICPackets.Load() {
		p.buffer.Release()
		return
	}
	// only the listen goroutine enqueues, so the capacity check cannot race
	if len(t.nonQUICPackets) == cap(t.nonQUICPackets) {
		if t.Tracer != nil {
			t.Tracer.RecordEvent(qlog.PacketDropped{
				Raw:     qlog.RawInfo{Length: int(p.Size())},
				Trigger: qlog.PacketDropDOSPrevention,
			})
		}
		p.buffer.Release()
		return
	}
	t.nonQUICPackets <- p
}

const maxQueuedNonQUICPackets = 32

// ReadNonQUICPacket reads non-QUIC packets received on the underlying connection.
// The detection logic is very simple: Any packet that has the first and second bit of the packet set to 0.
// Note that this is stricter than the detection logic defined in RFC 9443.
func (t *Transport) ReadNonQUICPacket(ctx context.Context, b []byte) (int, net.Addr, error) {
	if err := t.init(false); err != nil {
		return 0, nil, err
	}
	t.readingNonQUICPackets.Store(true)
	select {
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	case p := <-t.nonQUICPackets:
		n := copy(b, p.data)
		p.buffer.Release()
		return n, p.remoteAddr, nil
	case <-t.listening:
		return 0, nil, errors.New("closed")
	}
}

func setTLSConfigServerName(tlsConf *tls.Config, addr net.Addr, host string) {
	// If no ServerName is set, infer the ServerName from the host we're connecting to.
	if tlsConf.ServerName != "" {
		return
	}
	if host == "" {
		if udpAddr, ok := addr.(*net.UDPAddr); ok {
			tlsConf.ServerName = udpAddr.IP.String()
			return
		}
	}
	h, _, err := net.SplitHostPort(host)
	if err != nil { // This happens if the host doesn't contain a port number.
		tlsConf.ServerName = host
		return
	}
	tlsConf.ServerName = h
}

// packetHandlerEntry keeps routing identity and its lifetime in one map entry.
// A binding is only an attribution hint for authentication, never path admission.
type packetHandlerEntry struct {
	handler packetHandler
	pathID  protocol.PathID
}

type packetHandlerMap Transport

var _ connRunner = &packetHandlerMap{}

// Add registers an ordinary path-zero CID, including the server's original
// destination-CID alias, whose long-header length can differ from connIDLen.
func (h *packetHandlerMap) Add(id protocol.ConnectionID, handler packetHandler) bool /* was added */ {
	return h.add(id, 0, handler, false) == nil
}

// AddPath registers a locally issued CID under the transport's fixed decoder.
// The caller owns issuance and its resource budget; ingress never calls this.
func (h *packetHandlerMap) AddPath(id protocol.ConnectionID, pathID protocol.PathID, handler packetHandler) bool {
	return h.addPath(id, pathID, handler) == nil
}

func (h *packetHandlerMap) addPath(id protocol.ConnectionID, pathID protocol.PathID, handler packetHandler) error {
	if id.Len() != h.connIDLen || id.Len() == 0 && pathID != 0 {
		return errConnIDRegistrationFailed
	}
	return h.add(id, pathID, handler, true)
}

// runnerShutdownError marks a terminal transport shutdown reported by a runner
// during CID issuance, distinguishing it from application-supplied
// errors (such as a custom ConnectionIDGenerator returning ErrTransportClosed).
type runnerShutdownError struct {
	err error
}

func (e *runnerShutdownError) Error() string { return e.err.Error() }
func (e *runnerShutdownError) Unwrap() error { return e.err }

func (t *Transport) closedErrorLocked() error {
	if t.closeErr != nil {
		return t.closeErr
	}
	return ErrTransportClosed
}

func (h *packetHandlerMap) shutdownError(handler packetHandler) error {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	return h.shutdownErrorLocked(handler, true)
}

func (h *packetHandlerMap) shutdownErrorLocked(handler packetHandler, allowSpared bool) error {
	if t := (*Transport)(h); t.transportClosed {
		if !allowSpared || !t.readFailed || !h.canRenewAfterReadFailureLocked(handler) {
			return &runnerShutdownError{err: t.closedErrorLocked()}
		}
	}
	return nil
}

type legacyTargetRejectionError struct {
	err error
}

func (e *legacyTargetRejectionError) Error() string { return e.err.Error() }
func (e *legacyTargetRejectionError) Unwrap() error { return e.err }

func isLegacyTargetRejection(err error) bool {
	_, ok := errors.AsType[*legacyTargetRejectionError](err)
	return ok
}

func handlerConn(h packetHandler) *Conn {
	switch h := h.(type) {
	case *wrappedConn:
		return h.Conn
	case *Conn:
		return h
	default:
		return nil
	}
}

func (h *packetHandlerMap) canRenewAfterReadFailureLocked(handler packetHandler) bool {
	c := handlerConn(handler)
	if c == nil {
		return false
	}
	p := c.failureOwner.Load()
	if p == nil || p.failures.isSealed() {
		return false
	}
	for _, entry := range h.handlers {
		if handlerConn(entry.handler) == c {
			return true
		}
	}
	return false
}

func (h *packetHandlerMap) add(id protocol.ConnectionID, pathID protocol.PathID, handler packetHandler, allowSpared bool) error {
	h.mutex.Lock()
	defer h.mutex.Unlock()

	if err := h.shutdownErrorLocked(handler, allowSpared); err != nil {
		return err
	}
	if _, ok := h.handlers[id]; ok {
		h.logger.Debugf("Not adding connection ID %s, as it already exists.", id)
		return errConnIDRegistrationFailed
	}
	h.handlers[id] = packetHandlerEntry{handler: handler, pathID: pathID}
	h.logger.Debugf("Adding connection ID %s.", id)
	return nil
}

func (h *packetHandlerMap) validateLegacyTargetLocked(localIDs []protocol.ConnectionID, localLen int) error {
	if (*Transport)(h).transportClosed {
		return &legacyTargetRejectionError{err: fmt.Errorf("%w: the target transport is closed", net.ErrClosed)}
	}
	if len(localIDs) > 0 {
		for _, id := range localIDs {
			if id.Len() != h.connIDLen {
				return &legacyTargetRejectionError{err: fmt.Errorf("quic: target transport connection ID length %d does not match connection ID length %d", h.connIDLen, id.Len())}
			}
		}
		return nil
	}
	if localLen >= 0 && localLen != h.connIDLen {
		return &legacyTargetRejectionError{err: fmt.Errorf("quic: target transport connection ID length %d does not match connection ID length %d", h.connIDLen, localLen)}
	}
	return nil
}

func (h *packetHandlerMap) validateLegacyTarget(localIDs []protocol.ConnectionID, localLen int) error {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	return h.validateLegacyTargetLocked(localIDs, localLen)
}

// attachLegacyRoutes validates target liveness, short-header decoder width for
// locally issued CIDs, and route occupancy atomically under h.mutex. The
// server's original destination-CID alias (when non-nil) is exempt from
// h.connIDLen because long headers encode its length directly.
func (h *packetHandlerMap) attachLegacyRoutes(alias *protocol.ConnectionID, localIDs []protocol.ConnectionID, localLen int, handler packetHandler) error {
	h.mutex.Lock()
	defer h.mutex.Unlock()

	if err := h.validateLegacyTargetLocked(localIDs, localLen); err != nil {
		return err
	}
	if alias != nil {
		if _, ok := h.handlers[*alias]; ok {
			return errConnIDRegistrationFailed
		}
	}
	for i, id := range localIDs {
		if alias != nil && *alias == id {
			return errConnIDRegistrationFailed
		}
		if slices.Contains(localIDs[:i], id) {
			return errConnIDRegistrationFailed
		}
		if _, ok := h.handlers[id]; ok {
			return errConnIDRegistrationFailed
		}
	}
	if alias != nil {
		h.handlers[*alias] = packetHandlerEntry{handler: handler}
	}
	for _, id := range localIDs {
		h.handlers[id] = packetHandlerEntry{handler: handler}
	}
	return nil
}

// pathRouteEntry is one locally issued CID and the path it binds.
type pathRouteEntry struct {
	id   protocol.ConnectionID
	path protocol.PathID
}

// attachRoutes registers a connection's CIDs and armed tokens as one step. A closed
// transport refuses in the same critical section, so an attached handler always
// precedes close's destruction pass. Any refusal leaves nothing behind.
func (h *packetHandlerMap) attachRoutes(routes []pathRouteEntry, tokens []protocol.StatelessResetToken, handler packetHandler) error {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if (*Transport)(h).transportClosed {
		return fmt.Errorf("%w: the target transport is closed", net.ErrClosed)
	}
	for _, route := range routes {
		if _, ok := h.handlers[route.id]; ok || route.id.Len() != h.connIDLen {
			return fmt.Errorf("%w: cannot route connection ID %s", ErrMultipathInvalidConfigV1, route.id)
		}
	}
	for _, route := range routes {
		h.handlers[route.id] = packetHandlerEntry{handler: handler, pathID: route.path}
	}
	for _, token := range tokens {
		h.resetTokens[token] = handler
	}
	return nil
}

// detachRoutes removes a connection's CIDs and tokens as one step, serialized with
// close's snapshot. It refuses once an explicit close has begun or while a reset
// callback this map captured is still running: both end in the connection's
// destruction. A read failure has already spared the connection, so it doesn't refuse.
// The stop mark precedes the removal, so a CID that now misses can't draw a reset.
func (h *packetHandlerMap) detachRoutes(handler packetHandler, ids []protocol.ConnectionID, tokens []protocol.StatelessResetToken) bool {
	t := (*Transport)(h)
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if (t.transportClosed && !t.readFailed) || h.capturedResets[handler] != 0 {
		return false
	}
	if t.StatelessResetKey != nil {
		t.resetsStopped.Store(true)
	}
	for _, id := range ids {
		delete(h.handlers, id)
	}
	for _, token := range tokens {
		delete(h.resetTokens, token)
	}
	return true
}

func (h *packetHandlerMap) Get(connID protocol.ConnectionID) (packetHandler, bool) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	handler, ok := h.handlers[connID]
	return handler.handler, ok
}

func (h *packetHandlerMap) AddResetToken(token protocol.StatelessResetToken, handler packetHandler) {
	h.mutex.Lock()
	h.resetTokens[token] = handler
	h.mutex.Unlock()
}

func (h *packetHandlerMap) RemoveResetToken(token protocol.StatelessResetToken) {
	h.mutex.Lock()
	delete(h.resetTokens, token)
	h.mutex.Unlock()
}

func (h *packetHandlerMap) AddWithConnID(clientDestConnID, newConnID protocol.ConnectionID, handler packetHandler) bool {
	h.mutex.Lock()
	defer h.mutex.Unlock()

	if (*Transport)(h).transportClosed {
		return false
	}
	if _, ok := h.handlers[clientDestConnID]; ok {
		h.logger.Debugf("Not adding connection ID %s for a new connection, as it already exists.", clientDestConnID)
		return false
	}
	if _, ok := h.handlers[newConnID]; ok {
		h.logger.Debugf("Not adding connection ID %s for a new connection, as it already exists.", newConnID)
		return false
	}
	h.handlers[clientDestConnID] = packetHandlerEntry{handler: handler}
	h.handlers[newConnID] = packetHandlerEntry{handler: handler}
	h.logger.Debugf("Adding connection IDs %s and %s for a new connection.", clientDestConnID, newConnID)
	return true
}

// rollbackRegistration undoes a partial multi-runner registration. Another
// connection may have acquired this CID since this runner accepted it.
func (h *packetHandlerMap) rollbackRegistration(id protocol.ConnectionID, owner packetHandler) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if h.handlers[id].handler == owner {
		delete(h.handlers, id)
	}
}

func (h *packetHandlerMap) Remove(id protocol.ConnectionID) {
	h.mutex.Lock()
	delete(h.handlers, id)
	h.mutex.Unlock()
	h.logger.Debugf("Removing connection ID %s.", id)
}

// deliverPermitted passes p to the entry registered for connID, if there is
// one, and reports whether an entry was found. On a group transport the
// entry's token, not decryption, decides whether a fenced or revoked
// candidate may receive input; a denied packet is released here. Transport
// dispatch and the server's re-lookups of queued Initial and 0-RTT packets
// share this one gate.
func (h *packetHandlerMap) deliverPermitted(connID protocol.ConnectionID, p receivedPacket) bool {
	h.mutex.Lock()
	entry, ok := h.handlers[connID]
	h.mutex.Unlock()
	if !ok {
		return false
	}
	handler := entry.handler
	p.pathID = entry.pathID
	p.transport = (*Transport)(h)
	if h.candidates != nil && !handlerAuthority(handler).permitsWork() {
		p.buffer.Release()
		return true
	}
	handler.handlePacket(p)
	return true
}

// ReplaceWithClosed is called when a connection is closed.
// Depending on which side closed the connection, we need to:
// * remote close: absorb delayed packets
// * local close: retransmit the CONNECTION_CLOSE packet, in case it was lost
func (h *packetHandlerMap) ReplaceWithClosed(ids []protocol.ConnectionID, connClosePacket []byte, expiry time.Duration) {
	h.replaceClosed(ids, expiry, func(authority *connAuthority, responses *endpointResponses) packetHandler {
		if connClosePacket == nil {
			return withAuthority(newClosedRemoteConn(), authority)
		}
		return withAuthority(newClosedLocalConn(
			func(addr net.Addr, info packetInfo) { h.queueClose(connClosePacket, addr, info, authority, responses) },
			h.logger,
		), authority)
	})
}

// ReplaceWithClosedTuple installs a cached local CONNECTION_CLOSE bound to the
// send tuple that owns its destination CID so post-close triggers on another
// tuple never replay that CID onto the wrong tuple.
func (h *packetHandlerMap) ReplaceWithClosedTuple(ids []protocol.ConnectionID, connClosePacket []byte, addr net.Addr, info packetInfo, expiry time.Duration) {
	h.replaceClosed(ids, expiry, func(authority *connAuthority, responses *endpointResponses) packetHandler {
		if connClosePacket == nil {
			return withAuthority(newClosedRemoteConn(), authority)
		}
		closeAddr := addr
		if udpAddr, ok := addr.(*net.UDPAddr); ok && udpAddr != nil {
			ap := udpAddr.AddrPort()
			closeAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		}
		closeInfo := info
		return withAuthority(newClosedLocalConn(
			func(triggerAddr net.Addr, triggerInfo packetInfo) {
				if closeAddr != nil {
					h.queueClose(connClosePacket, closeAddr, closeInfo, authority, responses)
					return
				}
				h.queueClose(connClosePacket, triggerAddr, triggerInfo, authority, responses)
			},
			h.logger,
		), authority)
	})
}

// ReplaceWithClosedPaths routes this transport's IDs to a multipath connection's
// cached close. Each response is sent by its own transport, under that transport's
// response epoch, so retirement revokes what it has queued.
func (h *packetHandlerMap) ReplaceWithClosedPaths(ids []protocol.ConnectionID, closed *closedPaths, own bool, expiry time.Duration) {
	h.replaceClosed(ids, expiry, func(authority *connAuthority, responses *endpointResponses) packetHandler {
		closed.bind((*Transport)(h), own, func(r *closeResponse) {
			h.queueClose(r.packet, r.addr, r.info, authority, responses)
		})
		return withAuthority(&closedPathConn{closed: closed}, authority)
	})
}

// queueClose never blocks: CONNECTION_CLOSE copies are best effort.
func (h *packetHandlerMap) queueClose(payload []byte, addr net.Addr, info packetInfo, authority *connAuthority, responses *endpointResponses) {
	if responses != nil {
		if !responses.epoch.valid() {
			return
		}
		if destination, ok := addr.(*net.UDPAddr); ok && destination != nil {
			addr = net.UDPAddrFromAddrPort(destination.AddrPort())
		}
	}
	select {
	case h.closeQueue <- closePacket{payload: payload, addr: addr, info: info, authority: authority, responses: responses}:
	default:
		// We're backlogged.
	}
}

func (h *packetHandlerMap) replaceClosed(ids []protocol.ConnectionID, expiry time.Duration, newHandler func(*connAuthority, *endpointResponses) packetHandler) {
	// Closed entries keep the connection's token, so a later group transition
	// also governs their input and close retransmissions. They also keep an
	// untransferred setup reservation until they are retired, on every
	// transport the connection used, whatever that transport's configuration:
	// a dialed connection can probe paths on unconfigured transports.
	var authority *connAuthority
	var setup *setupReservation
	h.mutex.Lock()
	for _, id := range ids {
		if handler, ok := h.handlers[id]; ok {
			if h.candidates != nil || h.setupAdmission != nil {
				authority = handlerAuthority(handler.handler)
			}
			setup = handlerSetup(handler.handler)
			break
		}
	}
	h.mutex.Unlock()
	retired := setup.holdClosing()
	responses := h.responses.child()
	handler := newHandler(authority, responses)

	// Settlement can call user code, so never take the reservation mutex while
	// holding the transport mutex. A settled reservation never becomes pending.
	unsettledSetup := setup.unsettled()
	h.mutex.Lock()
	t := (*Transport)(h)
	if t.transportClosed || (t.closeErr != nil && unsettledSetup) {
		responses.revoke()
		// A connection can finish closing after shutdown took its handler
		// snapshot. Listener closure only suppresses unsettled setup retention;
		// established connections keep ordinary closing/draining behavior.
		for _, id := range ids {
			delete(h.handlers, id)
		}
		if len(h.handlers) == 0 {
			(*Transport)(h).maybeStopListening()
		}
		h.mutex.Unlock()
		retired()
		return
	}
	for _, id := range ids {
		entry := h.handlers[id]
		entry.handler = handler
		h.handlers[id] = entry
	}
	var timer *time.Timer
	retire := sync.OnceFunc(func() {
		responses.revoke()
		h.mutex.Lock()
		timer.Stop()
		for _, id := range ids {
			if h.handlers[id].handler == handler {
				delete(h.handlers, id)
			}
		}
		if len(h.handlers) == 0 {
			t := (*Transport)(h)
			t.maybeStopListening()
		}
		h.mutex.Unlock()
		h.logger.Debugf("Removing connection IDs %s for a closed connection after it has been retired.", ids)
		retired()
		// Keep this retirement visible until the release finishes, so shutdown
		// also joins a timer that has already removed the routing entries.
		h.mutex.Lock()
		delete(h.closingStates, timer)
		h.mutex.Unlock()
	})
	if h.closingStates == nil {
		h.closingStates = make(map[*time.Timer]closingState)
	}
	// Publication and timer initialization share mutex with retirement. Even
	// an immediately firing timer observes its registered retirement.
	timer = time.AfterFunc(expiry, retire)
	h.closingStates[timer] = closingState{setup: setup, retire: retire}
	h.mutex.Unlock()
	h.logger.Debugf("Replacing connection for connection IDs %s with a closed connection.", ids)
}
