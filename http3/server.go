package http3

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/http3/qlog"
	"github.com/GridCastIO/quicquic-go/internal/connstate"
	"github.com/GridCastIO/quicquic-go/internal/streamack"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
)

// NextProtoH3 is the ALPN protocol negotiated during the TLS handshake, for QUIC v1 and v2.
const NextProtoH3 = "h3"

// StreamType is the stream type of a unidirectional stream.
type StreamType uint64

const (
	streamTypeControlStream      = 0
	streamTypePushStream         = 1
	streamTypeQPACKEncoderStream = 2
	streamTypeQPACKDecoderStream = 3
)

// A QUICListener listens for incoming QUIC connections.
type QUICListener interface {
	Accept(context.Context) (*quic.Conn, error)
	Addr() net.Addr
	io.Closer
}

var _ QUICListener = &quic.EarlyListener{}

// ConfigureTLSConfig creates a new [tls.Config] which can be used
// to create a [quic.Listener] meant for serving HTTP/3.
func ConfigureTLSConfig(tlsConf *tls.Config) *tls.Config {
	return configureTLSConfig(tlsConf, nil)
}

func configureTLSConfig(tlsConf *tls.Config, configure func(*tls.Config)) *tls.Config {
	// Workaround for https://github.com/golang/go/issues/60506.
	// This initializes the session tickets _before_ cloning the config.
	_, _ = tlsConf.DecryptTicket(nil, tls.ConnectionState{})
	config := tlsConf.Clone()
	config.NextProtos = []string{NextProtoH3}
	if configure != nil {
		configure(config)
	}
	if gfc := config.GetConfigForClient; gfc != nil {
		config.GetConfigForClient = func(ch *tls.ClientHelloInfo) (*tls.Config, error) {
			conf, err := gfc(ch)
			if conf == nil || err != nil {
				return conf, err
			}
			return configureTLSConfig(conf, configure), nil
		}
	}
	return config
}

func (s *Server) configureTLSConfig(tlsConf *tls.Config) *tls.Config {
	settings := s.settings()
	settingsExtra := settingsForSessionTicket(settings)
	return configureTLSConfig(tlsConf, func(config *tls.Config) {
		wrapSession := config.WrapSession
		if wrapSession == nil {
			wrapSession = config.EncryptTicket
		}
		config.WrapSession = func(cs tls.ConnectionState, ss *tls.SessionState) ([]byte, error) {
			ss.Extra = append(ss.Extra, bytes.Clone(settingsExtra))
			return wrapSession(cs, ss)
		}
		unwrapSession := config.UnwrapSession
		if unwrapSession == nil {
			unwrapSession = config.DecryptTicket
		}
		config.UnwrapSession = func(identity []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
			ss, err := unwrapSession(identity, cs)
			if err != nil || ss == nil || !ss.EarlyData {
				return ss, err
			}
			settingsData, ok := settingsDataFromSessionTicket(ss.Extra)
			if !ok || !settingsCompatibleFor0RTT(settingsData, settings) {
				ss.EarlyData = false
			}
			return ss, nil
		}
	})
}

// contextKey is a value for use with context.WithValue. It's used as
// a pointer so it fits in an interface{} without allocation.
type contextKey struct {
	name string
}

func (k *contextKey) String() string { return "quic-go/http3 context value " + k.name }

// ServerContextKey is a context key. It can be used in HTTP
// handlers with [context.Context.Value] to access the server that
// started the handler. The associated value will be of
// type [*Server].
var ServerContextKey = &contextKey{"http3-server"}

// RemoteAddrContextKey is a context key. It can be used in
// HTTP handlers with [context.Context.Value] to access the remote
// address of the connection. The associated value will be of
// type [net.Addr].
//
// Use this value instead of [http.Request.RemoteAddr] if you
// require access to the remote address of the connection rather
// than its string representation.
var RemoteAddrContextKey = &contextKey{"remote-addr"}

// listenerCloseWork keeps a shutdown call's snapshot and completion separate
// from the active listener list, which serving goroutines can remove from.
type listenerCloseWork struct {
	listeners []listener
	previous  <-chan struct{}
	done      chan struct{}
}

// listener contains info about specific listener added with addListener
type listener struct {
	ln   *QUICListener
	port int // 0 means that no info about port is available

	// if this listener was constructed by the application, it won't be closed when the server is closed
	createdLocally bool
}

// Server is a HTTP/3 server.
type Server struct {
	// Addr optionally specifies the UDP address for the server to listen on,
	// in the form "host:port".
	//
	// When used by [Server.ListenAndServe] and [Server.ListenAndServeTLS], if empty,
	// ":https" (port 443) is used. See [net.Dial] for details of the address
	// format.
	//
	// Otherwise, if Port is not set and underlying QUIC listeners do not
	// have valid port numbers, the port part is used in Alt-Svc headers set
	// with [Server.SetQUICHeaders].
	Addr string

	// Port is used in Alt-Svc response headers set with [Server.SetQUICHeaders]. If
	// needed Port can be manually set when the Server is created.
	//
	// This is useful when a Layer 4 firewall is redirecting UDP traffic and
	// clients must use a port different from the port the Server is
	// listening on.
	Port int

	// TLSConfig provides a TLS configuration for use by server. It must be
	// set for [Server.ListenAndServe] and [Server.Serve].
	TLSConfig *tls.Config

	// QUICConfig provides the parameters for QUIC connections created with [Server.Serve].
	// If nil, it uses reasonable default values.
	QUICConfig *quic.Config

	// Handler is the HTTP request handler. If nil, [http.DefaultServeMux] is used.
	Handler http.Handler

	// EnableDatagrams enables support for HTTP/3 datagrams (RFC 9297).
	// For connections created by the server, this also enables [quic.Config.EnableDatagrams].
	EnableDatagrams bool

	// MaxHeaderBytes controls the maximum number of bytes the server will
	// read parsing the request HEADERS frame. It does not limit the size of
	// the request body. If zero or negative, [http.DefaultMaxHeaderBytes] is
	// used. Pending initial HEADERS buffers on each connection also share a
	// capacity budget of this size; streams exceeding it are rejected with
	// H3_EXCESSIVE_LOAD.
	MaxHeaderBytes int

	// ReadHeaderTimeout is the time allowed to read the initial request headers,
	// including any frames preceding HEADERS. Zero uses a default of 30 seconds;
	// a negative value disables the timeout. The timer stops before the handler
	// runs and does not limit reading the request body. It does not change a
	// caller's stream read deadline.
	ReadHeaderTimeout time.Duration

	// AdditionalSettings specifies additional HTTP/3 settings.
	// It is invalid to specify any settings defined by RFC 9114 (HTTP/3) and RFC 9297 (HTTP Datagrams).
	AdditionalSettings map[uint64]uint64

	// IdleTimeout specifies how long until idle clients connection should be
	// closed. Idle refers only to the HTTP/3 layer, activity at the QUIC layer
	// like PING frames are not considered.
	// The timeout starts once the QUIC handshake completes, and while no request
	// with complete, valid initial headers is active.
	// Before handshake completion, the QUIC handshake timeout applies instead.
	// If zero or negative, there is no timeout.
	IdleTimeout time.Duration

	// CloseDrainedConnectionsOnShutdown controls whether [Server.Shutdown]
	// actively closes drained admitted connections with H3_NO_ERROR after
	// sending GOAWAY.
	//
	// By default (false), Shutdown sends GOAWAY and waits for peers to close
	// their connections, an IdleTimeout to fire, or the Shutdown context to
	// expire before escalating to [Server.Close].
	//
	// When true, admitted connections (including connections admitted via
	// [Server.ServeQUICConn]) remain server-owned from admission through setup
	// and serving: if control-stream setup fails while the connection is still
	// live, drained close is denied and [Server.Close] or Shutdown context
	// escalation closes the connection; once serving, Shutdown closes each
	// admitted connection with H3_NO_ERROR as soon as:
	//   - GOAWAY and all preceding control-stream bytes are transport-acknowledged
	//     (without closing the control stream),
	//   - zero accepted streams remain active (including in-flight header reads
	//     and hijacked [HTTPStreamer] streams), and
	//   - every accepted response stream has reached transport-acknowledged FIN
	//     or terminal reset.
	//
	// Connections rejected by [Server.ServeQUICConn] with [http.ErrServerClosed]
	// before admission remain caller-owned and are not closed by the server.
	//
	// Delivery and retry caveats: this option waits only for QUIC transport
	// acknowledgment, never for the peer application to call Read. A slow-reading
	// peer that has not yet consumed buffered response bytes from its receive
	// stream can still lose unread buffered data when CONNECTION_CLOSE arrives;
	// this option does not promise browser or peer-application immunity.
	// Because streams opened after GOAWAY are rejected without delaying drained
	// close, a request racing GOAWAY on an otherwise drained connection may
	// observe CONNECTION_CLOSE(H3_NO_ERROR) before H3_REQUEST_REJECTED; clients
	// that parsed GOAWAY can still identify unprocessed requests by the GOAWAY
	// stream-ID cutoff, though clients whose retry logic checks only for
	// H3_REQUEST_REJECTED on an already-open stream may surface the close error.
	// If peer acknowledgments stall, Shutdown remains bounded by the caller's
	// Shutdown context and any configured IdleTimeout.
	CloseDrainedConnectionsOnShutdown bool

	// ConnContext optionally specifies a function that modifies the context used for a new connection c.
	// The provided ctx has a ServerContextKey value.
	ConnContext func(ctx context.Context, c *quic.Conn) context.Context

	Logger *slog.Logger

	mutex              sync.RWMutex
	listenerCloseMutex sync.Mutex // serializes owned-listener Close calls, never connection completion
	listeners          []listener
	listenerCloseDone  chan struct{} // last registered listener-close work; protected by mutex

	closed           bool
	closeCtx         context.Context    // canceled when the server is closed
	closeCancel      context.CancelFunc // cancels the closeCtx
	graceCtx         context.Context    // canceled when the server is closed or gracefully closed
	graceCancel      context.CancelFunc // cancels the graceCtx
	connCount        int
	connHandlingDone chan struct{}

	altSvcHeader string

	// Test-only synchronization and fault-injection hooks (nil in production).
	testBeforeTrackStream       func(*quic.Stream)
	testAfterWorkerDone         func()
	testAfterGoAwayAcked        func()
	testOnDrainBlocked          func(pending int)
	testOnDrainDecision         func(authorized bool)
	testAfterDrainWorkerDone    func()
	testOnDrainTracker          func(*connDrainTracker)
	testWrapTerminalAckCallback func(*quic.Stream, func(error)) func(error)
	testAcceptStream            func(context.Context, *quic.Conn) (*quic.Stream, error)
	testOnRawServerConn         func(*RawServerConn)
}

// ListenAndServe listens on the UDP address [Server.Addr] and calls [Server.Handler]
// to handle HTTP/3 requests on incoming connections.
//
// If [Server.Addr] is blank, ":https" is used.
func (s *Server) ListenAndServe() error {
	ln, err := s.setupListenerForConn(s.TLSConfig, nil)
	if err != nil {
		return err
	}
	defer s.removeListener(ln)

	return s.serveListener(*ln)
}

// ListenAndServeTLS listens on the UDP address [Server.Addr] and calls [Server.Handler]
// to handle HTTP/3 requests on incoming connections.
// If [Server.TLSConfig] is non-nil, it is cloned before applying the certificate
// loaded from certFile and keyFile.
//
// If [Server.Addr] is blank, ":https" is used.
func (s *Server) ListenAndServeTLS(certFile, keyFile string) error {
	var err error
	certs := make([]tls.Certificate, 1)
	certs[0], err = tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	s.mutex.RLock()
	closed := s.closed
	s.mutex.RUnlock()
	if closed {
		return http.ErrServerClosed
	}
	var tlsConf *tls.Config
	if s.TLSConfig != nil {
		// Workaround for https://github.com/golang/go/issues/60506.
		// This initializes the session tickets _before_ cloning the config.
		_, _ = s.TLSConfig.DecryptTicket(nil, tls.ConnectionState{})
		tlsConf = s.TLSConfig.Clone()
	} else {
		tlsConf = &tls.Config{}
	}
	tlsConf.Certificates = certs
	ln, err := s.setupListenerForConn(tlsConf, nil)
	if err != nil {
		return err
	}
	defer s.removeListener(ln)

	return s.serveListener(*ln)
}

// Serve an existing UDP connection.
// It is possible to reuse the same connection for outgoing connections.
// Closing the server does not close the connection.
func (s *Server) Serve(conn net.PacketConn) error {
	ln, err := s.setupListenerForConn(s.TLSConfig, conn)
	if err != nil {
		return err
	}
	defer s.removeListener(ln)

	return s.serveListener(*ln)
}

// init initializes the contexts used for shutting down the server.
// It must be called with the mutex held.
func (s *Server) init() {
	if s.closeCtx == nil {
		s.closeCtx, s.closeCancel = context.WithCancel(context.Background())
		s.graceCtx, s.graceCancel = context.WithCancel(s.closeCtx)
		s.connHandlingDone = make(chan struct{})
	}
}

// admitConn reserves the full managed handleConn lifetime before setup starts.
func (s *Server) admitConn() bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.closed {
		return false
	}
	s.init()
	s.connCount++
	return true
}

func (s *Server) decreaseConnCount() {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.connCount--
	if s.connCount == 0 && s.closed {
		close(s.connHandlingDone)
	}
}

// seal stops admission and snapshots listener work. Neither listener closure nor
// connection completion may be awaited while holding the admission mutex.
func (s *Server) seal(immediate bool) (listenerCloseWork, <-chan struct{}) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.init()
	if !s.closed {
		s.closed = true
		if s.connCount == 0 {
			close(s.connHandlingDone)
		}
	}
	if immediate {
		s.closeCancel()
	} else {
		s.graceCancel()
	}
	work := listenerCloseWork{
		listeners: slices.Clone(s.listeners),
		previous:  s.listenerCloseDone,
		done:      make(chan struct{}),
	}
	s.listenerCloseDone = work.done
	return work, s.connHandlingDone
}

func (s *Server) closeListeners(work listenerCloseWork) []error {
	// Registering the predecessor in seal prevents a later shutdown from
	// overtaking this call before it reaches the listener-close mutex.
	if work.previous != nil {
		<-work.previous
	}
	defer close(work.done)
	s.listenerCloseMutex.Lock()
	defer s.listenerCloseMutex.Unlock()
	var errs []error
	for _, l := range work.listeners {
		if l.createdLocally {
			if err := (*l.ln).Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errs
}

// ServeQUICConn serves a single QUIC connection.
// Once admitted and serving, the connection is managed by the server and will
// be closed by [Server.Close], by [Server.Shutdown] if its context expires, or
// by [Server.Shutdown] once drained when [Server.CloseDrainedConnectionsOnShutdown]
// is true. In default mode, if connection setup (opening the control stream and
// writing SETTINGS) returns an error while the QUIC connection is still live,
// the caller remains responsible for closing it; when
// [Server.CloseDrainedConnectionsOnShutdown] is true, the server retains
// ownership through setup and closes the connection on [Server.Close] or
// [Server.Shutdown] context escalation. If ServeQUICConn rejects the connection
// before admission with [http.ErrServerClosed], the caller remains responsible
// for closing it.
func (s *Server) ServeQUICConn(conn *quic.Conn) error {
	if !s.admitConn() {
		return http.ErrServerClosed
	}
	defer s.decreaseConnCount()
	return s.handleConn(conn)
}

// ServeListener serves an existing QUIC listener.
// Use [ConfigureTLSConfig] to configure a [tls.Config] for the QUIC listener.
// Closing the server does not close the listener; closing the listener is the application's responsibility.
// ServeListener always returns a non-nil error. After [Server.Shutdown] or [Server.Close],
// it returns [http.ErrServerClosed].
func (s *Server) ServeListener(ln QUICListener) error {
	s.mutex.Lock()
	if err := s.addListener(&ln, false); err != nil {
		s.mutex.Unlock()
		return err
	}
	s.mutex.Unlock()
	defer s.removeListener(&ln)

	return s.serveListener(ln)
}

func (s *Server) serveListener(ln QUICListener) error {
	for {
		conn, err := ln.Accept(s.graceCtx)
		if err != nil {
			if errors.Is(err, quic.ErrServerClosed) || s.graceCtx.Err() != nil {
				return http.ErrServerClosed
			}
			return err
		}
		if !s.admitConn() {
			conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
			return http.ErrServerClosed
		}
		go func() {
			defer s.decreaseConnCount()
			if err := s.handleConn(conn); err != nil {
				if s.Logger != nil {
					s.Logger.Debug("handling connection failed", "error", err)
				}
			}
		}()
	}
}

var errServerWithoutTLSConfig = errors.New("use of http3.Server without TLSConfig")

func (s *Server) setupListenerForConn(tlsConf *tls.Config, conn net.PacketConn) (*QUICListener, error) {
	if tlsConf == nil {
		return nil, errServerWithoutTLSConfig
	}

	baseConf := s.configureTLSConfig(tlsConf)
	quicConf := s.QUICConfig
	if quicConf == nil {
		quicConf = &quic.Config{Allow0RTT: true}
	} else {
		quicConf = s.QUICConfig.Clone()
	}
	if s.EnableDatagrams {
		quicConf.EnableDatagrams = true
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()
	closed := s.closed
	if closed {
		return nil, http.ErrServerClosed
	}

	var ln QUICListener
	var err error
	if conn == nil {
		addr := s.Addr
		if addr == "" {
			addr = ":https"
		}
		ln, err = quic.ListenAddrEarly(addr, baseConf, quicConf)
	} else {
		ln, err = quic.ListenEarly(conn, baseConf, quicConf)
	}
	if err != nil {
		return nil, err
	}
	if err := s.addListener(&ln, true); err != nil {
		return nil, err
	}
	return &ln, nil
}

func extractPort(addr string) (int, error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}

	portInt, err := net.LookupPort("tcp", portStr)
	if err != nil {
		return 0, err
	}
	return portInt, nil
}

func (s *Server) generateAltSvcHeader() {
	if len(s.listeners) == 0 {
		// Don't announce any ports since no one is listening for connections
		s.altSvcHeader = ""
		return
	}

	// This code assumes that we will use protocol.SupportedVersions if no quic.Config is passed.

	var altSvc []string
	addPort := func(port int) {
		altSvc = append(altSvc, fmt.Sprintf(`%s=":%d"; ma=2592000`, NextProtoH3, port))
	}

	if s.Port != 0 {
		// if Port is specified, we must use it instead of the
		// listener addresses since there's a reason it's specified.
		addPort(s.Port)
	} else {
		// if we have some listeners assigned, try to find ports
		// which we can announce, otherwise nothing should be announced
		validPortsFound := false
		for _, info := range s.listeners {
			if info.port != 0 {
				addPort(info.port)
				validPortsFound = true
			}
		}
		if !validPortsFound {
			if port, err := extractPort(s.Addr); err == nil {
				addPort(port)
			}
		}
	}

	s.altSvcHeader = strings.Join(altSvc, ",")
}

func (s *Server) addListener(l *QUICListener, createdLocally bool) error {
	if s.closed {
		return http.ErrServerClosed
	}
	s.init()

	laddr := (*l).Addr()
	if port, err := extractPort(laddr.String()); err == nil {
		s.listeners = append(s.listeners, listener{ln: l, port: port, createdLocally: createdLocally})
	} else {
		logger := s.Logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Error("Unable to extract port from listener, will not be announced using SetQUICHeaders", "local addr", laddr, "error", err)
		s.listeners = append(s.listeners, listener{ln: l, port: 0, createdLocally: createdLocally})
	}
	s.generateAltSvcHeader()
	return nil
}

func (s *Server) removeListener(l *QUICListener) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	s.listeners = slices.DeleteFunc(s.listeners, func(info listener) bool {
		return info.ln == l
	})
	s.generateAltSvcHeader()
}

func (s *Server) NewRawServerConn(conn *quic.Conn) (*RawServerConn, error) {
	hconn, _, err := s.newRawServerConn(conn)
	if err != nil {
		return nil, err
	}
	return hconn, nil
}

func (s *Server) newRawServerConn(conn *quic.Conn) (*RawServerConn, *quic.SendStream, error) {
	var qlogger qlogwriter.Recorder
	if qlogTrace := conn.QlogTrace(); qlogTrace != nil && qlogTrace.SupportsSchemas(qlog.EventSchema) {
		qlogger = qlogTrace.AddProducer()
	}
	connCtx := conn.Context()
	connCtx = context.WithValue(connCtx, ServerContextKey, s)
	connCtx = context.WithValue(connCtx, http.LocalAddrContextKey, conn.LocalAddr())
	connCtx = context.WithValue(connCtx, RemoteAddrContextKey, conn.RemoteAddr())
	if s.ConnContext != nil {
		connCtx = s.ConnContext(connCtx, conn)
		if connCtx == nil {
			panic("http3: ConnContext returned nil")
		}
	}
	hconn := newRawServerConn(
		conn,
		s.EnableDatagrams,
		s.IdleTimeout,
		qlogger,
		s.Logger,
		connCtx,
		s.Handler,
		s.maxHeaderBytes(),
	)
	if s.ReadHeaderTimeout != 0 {
		hconn.readHeaderTimeout = s.ReadHeaderTimeout
	}

	// open the control stream and send a SETTINGS frame, it's also used to send a GOAWAY frame later
	// when the server is gracefully closed
	ctrlStr, err := hconn.openControlStream(s.settings())
	if err != nil {
		return hconn, nil, fmt.Errorf("opening the control stream failed: %w", err)
	}
	return hconn, ctrlStr, nil
}

func (s *Server) settings() *settings {
	return &settings{
		MaxFieldSectionSize: int64(s.maxHeaderBytes()),
		Datagram:            s.EnableDatagrams,
		ExtendedConnect:     true,
		Other:               s.AdditionalSettings,
	}
}

var errStreamRegistrationFailed = errors.New("http3: accepted stream registration failed")

// connDrainTracker tracks accepted-stream drain obligations for one managed
// connection when Server.CloseDrainedConnectionsOnShutdown is enabled.
// Any error marks the tracker failed (fail-closed) so the server falls back to
// waiting for peer close or Shutdown context escalation.
type connDrainTracker struct {
	mx          sync.Mutex
	pending     int
	sealed      bool
	failed      bool
	readyClosed bool
	ready       chan struct{}
}

func newConnDrainTracker() *connDrainTracker {
	return &connDrainTracker{
		ready: make(chan struct{}),
	}
}

// addStream synchronously reserves the three obligations for an accepted stream:
// worker return, rawConn.clearStream, and SendStream terminal ACK.
func (d *connDrainTracker) addStream() {
	d.mx.Lock()
	d.pending += 3
	d.mx.Unlock()
}

func (d *connDrainTracker) done(err error) {
	d.mx.Lock()
	if err != nil {
		d.failed = true
	}
	d.pending--
	if d.pending < 0 {
		d.mx.Unlock()
		panic("http3: negative drain pending count")
	}
	if (d.failed || (d.sealed && d.pending == 0)) && !d.readyClosed {
		d.readyClosed = true
		close(d.ready)
	}
	d.mx.Unlock()
}

func (d *connDrainTracker) markFailed() {
	d.mx.Lock()
	if !d.failed {
		d.failed = true
		if !d.readyClosed {
			d.readyClosed = true
			close(d.ready)
		}
	}
	d.mx.Unlock()
}

func (d *connDrainTracker) seal() {
	d.mx.Lock()
	if !d.sealed {
		d.sealed = true
		if (d.failed || d.pending == 0) && !d.readyClosed {
			d.readyClosed = true
			close(d.ready)
		}
	}
	d.mx.Unlock()
}

func (d *connDrainTracker) waitDrained(ctx context.Context, onBlocked func(pending int)) bool {
	d.mx.Lock()
	alreadyReady := d.readyClosed
	pending := d.pending
	d.mx.Unlock()
	if !alreadyReady && onBlocked != nil {
		onBlocked(pending)
	}
	select {
	case <-d.ready:
		d.mx.Lock()
		ok := !d.failed && d.sealed && d.pending == 0
		d.mx.Unlock()
		return ok
	case <-ctx.Done():
		return false
	}
}

// handleConn handles the HTTP/3 exchange on a QUIC connection.
// It blocks until all HTTP handlers for all streams have returned.
func (s *Server) handleConn(conn *quic.Conn) error {
	// Stay counted through physical cleanup when QUIC publishes its deadline
	// to stream waiters early. A canceled application context can still belong
	// to a live connection, including after an unsuccessful control-stream setup.
	defer func() {
		if done := connstate.TimeoutCleanupDone(conn); done != nil {
			<-done
		}
	}()

	closeDrained := s.CloseDrainedConnectionsOnShutdown
	var hconn *RawServerConn
	var ctrlStr *quic.SendStream
	var err error
	if closeDrained {
		stopSetupClose := context.AfterFunc(s.closeCtx, func() {
			conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
		})
		hconn, ctrlStr, err = s.newRawServerConn(conn)
		if err != nil {
			if s.testOnRawServerConn != nil && hconn != nil {
				s.testOnRawServerConn(hconn)
			}
			if conn.Context().Err() == nil {
				// Admitted opt-in connection failed setup while still live
				// (e.g., zero unidirectional stream credit): retain admitted
				// ownership, preserve any configured IdleTimeout while live,
				// deny drained close, and wait for peer close or Close()/Shutdown
				// escalation via s.closeCtx.
				select {
				case <-conn.Context().Done():
				case <-s.closeCtx.Done():
					if hconn != nil {
						hconn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
					} else {
						conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
					}
				}
			}
			stopSetupClose()
			if hconn != nil {
				hconn.stopIdleTimer()
			}
			if s.closeCtx.Err() != nil {
				return http.ErrServerClosed
			}
			return err
		}
		stopSetupClose()
		if s.closeCtx.Err() != nil {
			hconn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
			return http.ErrServerClosed
		}
	} else {
		hconn, ctrlStr, err = s.newRawServerConn(conn)
		if err != nil {
			return err
		}
	}
	var drain *connDrainTracker
	if closeDrained {
		defer hconn.stopIdleTimer()
		drain = newConnDrainTracker()
		if s.testOnDrainTracker != nil {
			s.testOnDrainTracker(drain)
		}
		hconn.onTrackedStreamClosed = func(quic.StreamID) {
			drain.done(nil)
		}
		hconn.rawConn.onAbruptTakeoverReceive = func(error) {
			drain.markFailed()
			hconn.stopIdleTimerQuietly()
		}
	}
	if s.testOnRawServerConn != nil {
		s.testOnRawServerConn(hconn)
	}

	var wg sync.WaitGroup
	var uniAcceptErr error
	wg.Go(func() {
		for {
			str, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				uniAcceptErr = err
				return
			}
			go hconn.HandleUnidirectionalStream(str)
		}
	})

	// Server.seal cancels closeCtx under the same mutex. The worker enters
	// this operation only after drain authorization. Leave timer cleanup and
	// the blocking QUIC close outside the server lock.
	var drainedCloseStarted bool
	startShutdownClose := func(drained bool) {
		s.mutex.Lock()
		start := !drainedCloseStarted && (!drained || s.closeCtx.Err() == nil)
		if start && drained {
			drainedCloseStarted = true
		}
		s.mutex.Unlock()
		if start {
			hconn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
		}
	}
	initiateEscalationClose := func() {
		if !closeDrained {
			hconn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
			return
		}
		startShutdownClose(false)
	}

	var exit servingExitAction
	var acceptErr error
	var nextStreamID quic.StreamID
	var inGracefulShutdown bool
	// Process all requests immediately.
	// It's the client's responsibility to decide which requests are eligible for 0-RTT.
	ctx := s.graceCtx
	for {
		// The context used here is:
		// * before graceful shutdown: s.graceCtx
		// * after graceful shutdown: s.closeCtx
		// This allows us to keep accepting (and resetting) streams after graceful shutdown has started.
		var str *quic.Stream
		var err error
		if s.testAcceptStream != nil {
			str, err = s.testAcceptStream(ctx, conn)
		} else {
			str, err = conn.AcceptStream(ctx)
		}
		if closeDrained && (err == nil || err == context.Canceled) && s.closeCtx.Err() != nil {
			initiateEscalationClose()
			exit = servingExitEscalation
			acceptErr = err
			break
		}
		if err != nil {
			// For opt-in connections, initial AcceptStream(s.graceCtx) cancellation
			// must not be treated as terminal QUIC closure merely because the
			// application canceled the connection's parent context while the
			// transport stayed live. If s.closeCtx cancels concurrently, the check
			// below still escalates via initiateEscalationClose.
			// Borrowed invariant: incomingStreamsMap.AcceptStream returns context.Canceled
			// on ctx.Done() and checks closeErr before blocking on the next call, so a
			// simultaneous transport close fails ctrlStr.Write (no wire GOAWAY) and
			// immediately surfaces its terminal error on AcceptStream(s.closeCtx).
			optInGracefulEntry := closeDrained && !inGracefulShutdown &&
				err == context.Canceled && s.graceCtx.Err() != nil
			// the underlying connection was closed (by either side)
			if !optInGracefulEntry && conn.Context().Err() != nil {
				exit = servingExitTerminalAccept
				acceptErr = err
				break
			}
			if s.closeCtx.Err() != nil {
				if closeDrained && err != context.Canceled {
					// Keep QUIC's terminal result and the existing escalation
					// wait for QUIC teardown. If the drain worker already
					// started the close, wg.Wait joins it below.
					startShutdownClose(false)
					exit = servingExitTerminalAccept
				} else {
					initiateEscalationClose()
					exit = servingExitEscalation
				}
				acceptErr = err
				break
			}
			// Graceful shutdown can only be entered once, when the initial
			// AcceptStream(s.graceCtx) is canceled. Any non-closeCtx error after
			// graceful entry, or any non-context.Canceled error in opt-in mode, is
			// a terminal transport/stream-map error even if conn.Context() has not
			// yet been canceled.
			if inGracefulShutdown || s.graceCtx.Err() == nil || (closeDrained && err != context.Canceled) {
				exit = servingExitTerminalAccept
				acceptErr = err
				break
			}
			inGracefulShutdown = true

			// gracefully closed, send GOAWAY frame and wait for requests to complete or grace period to end
			// new requests will be rejected and shouldn't be sent
			if drain != nil {
				drain.seal()
			}
			hconn.rawConn.recordGoAway(ctrlStr.StreamID(), nextStreamID)
			goAwayStreamID := nextStreamID
			// Send the GOAWAY frame in a separate Goroutine.
			// Sending might block if the peer didn't grant enough flow control credit.
			// Write is guaranteed to return once the connection is closed.
			wg.Go(func() {
				if drain != nil && s.testAfterDrainWorkerDone != nil {
					defer s.testAfterDrainWorkerDone()
				}
				if _, err := ctrlStr.Write((&goAwayFrame{StreamID: goAwayStreamID}).Append(nil)); err != nil {
					if drain != nil && s.testOnDrainDecision != nil {
						s.testOnDrainDecision(false)
					}
					return
				}
				if drain == nil {
					return
				}
				waitCtx, cancelWait := context.WithCancel(s.closeCtx)
				stopConnCancel := context.AfterFunc(conn.Context(), cancelWait)
				defer stopConnCancel()
				defer cancelWait()

				// ctrlStr is quiescent after GOAWAY (no further server control frames are written).
				if err := streamack.WaitWrittenAcked(waitCtx, ctrlStr); err != nil {
					if s.testOnDrainDecision != nil {
						s.testOnDrainDecision(false)
					}
					return
				}
				if s.testAfterGoAwayAcked != nil {
					s.testAfterGoAwayAcked()
				}
				authorized := drain.waitDrained(waitCtx, s.testOnDrainBlocked) && waitCtx.Err() == nil
				if s.testOnDrainDecision != nil {
					s.testOnDrainDecision(authorized)
				}
				if authorized {
					startShutdownClose(true)
				}
			})
			ctx = s.closeCtx
			continue
		}
		if inGracefulShutdown {
			str.CancelRead(quic.StreamErrorCode(ErrCodeRequestRejected))
			str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestRejected))
			continue
		}

		nextStreamID = str.StreamID() + 4
		if drain != nil {
			// Reserve synchronously before launching the worker goroutine so
			// Shutdown cannot observe zero active streams before TrackStream runs.
			drain.addStream()
			onTerminalAck := func(err error) {
				drain.done(err)
			}
			if s.testWrapTerminalAckCallback != nil {
				onTerminalAck = s.testWrapTerminalAckCallback(str, onTerminalAck)
			}
			streamack.NotifyTerminalAck(str, onTerminalAck)
		}
		wg.Go(func() {
			if s.testAfterWorkerDone != nil {
				defer s.testAfterWorkerDone()
			}
			if drain != nil {
				defer drain.done(nil)
			}
			if s.testBeforeTrackStream != nil {
				s.testBeforeTrackStream(str)
			}
			// HandleRequestStream will return once the request has been handled,
			// or the underlying connection is closed.
			if drain != nil {
				if !hconn.handleRequestStreamTracked(str) {
					// TrackStream failed on a closing connection: release the
					// clearStream obligation and fail closed.
					drain.done(errStreamRegistrationFailed)
				}
				return
			}
			hconn.HandleRequestStream(str)
		})
	}
	wg.Wait()
	return resolveServingResult(servingOutcome{
		closeDrained:        closeDrained,
		drainedCloseStarted: drainedCloseStarted,
		exit:                exit,
		acceptErr:           acceptErr,
		uniAcceptErr:        uniAcceptErr,
	})
}

type servingExitAction uint8

const (
	servingExitNone servingExitAction = iota
	servingExitTerminalAccept
	servingExitEscalation
)

type servingOutcome struct {
	closeDrained        bool
	drainedCloseStarted bool
	exit                servingExitAction
	acceptErr           error
	uniAcceptErr        error
}

func mapAcceptError(err error) error {
	appErr, ok := errors.AsType[*quic.ApplicationError](err)
	if ok && appErr.ErrorCode == quic.ApplicationErrorCode(ErrCodeNoError) {
		return nil
	}
	return fmt.Errorf("accepting stream failed: %w", maybeReplaceError(err))
}

func resolveServingResult(outcome servingOutcome) error {
	switch outcome.exit {
	case servingExitEscalation:
		if outcome.closeDrained {
			if outcome.drainedCloseStarted {
				// The drain worker initiated the close. The background accept
				// loop gets QUIC's terminal error even if a caller supplied a
				// connection context that canceled before QUIC closed.
				return mapAcceptError(outcome.uniAcceptErr)
			}
			// A socket error can be the same context.Canceled value as HTTP/3
			// accept cancellation. If even the uncancelable accept returned it,
			// QUIC recorded that terminal error before the local close could win.
			if outcome.acceptErr == context.Canceled && outcome.uniAcceptErr == context.Canceled {
				return mapAcceptError(outcome.uniAcceptErr)
			}
		}
		return http.ErrServerClosed
	case servingExitTerminalAccept:
		return mapAcceptError(outcome.acceptErr)
	case servingExitNone:
		panic("http3: serving loop exited without recording an exit action")
	default:
		panic(fmt.Sprintf("http3: unexpected serving exit action %d", outcome.exit))
	}
}

func (s *Server) maxHeaderBytes() int {
	if s.MaxHeaderBytes <= 0 {
		return http.DefaultMaxHeaderBytes
	}
	return s.MaxHeaderBytes
}

// Close closes the server immediately, aborting requests and sending CONNECTION_CLOSE frames to connected clients.
// Calling Close concurrently with [Server.ListenAndServe] may race with UDP socket creation;
// use [Server.Serve] to avoid this.
// Close closes all admitted connections that have started serving, including those admitted via
// [Server.ServeQUICConn]. When [Server.CloseDrainedConnectionsOnShutdown] is true, control-stream
// setup is guarded so Close also closes admitted connections during setup. In default mode,
// control-stream setup writes SETTINGS synchronously without close-context cancellation: if setup
// is currently blocked (for example, on zero flow-control window), Close waits until setup finishes
// or the connection closes (a [Server.ServeQUICConn] caller can interrupt it by closing the supplied
// connection), and if [Server.ServeQUICConn] already returned a setup error while the connection
// remained live, that connection remains the caller's responsibility to close. Connections rejected
// by [Server.ServeQUICConn] with [http.ErrServerClosed] before admission also remain the caller's
// responsibility to close.
func (s *Server) Close() error {
	work, done := s.seal(true)
	errs := s.closeListeners(work)
	<-done
	if len(errs) > 0 {
		return errs[0]
	}
	return nil
}

// Shutdown gracefully shuts down the server without interrupting any active connections.
// The server attempts to send a GOAWAY frame on each serving admitted connection that has
// an established control stream, then waits for admitted connections to finish. By default,
// it waits for peers to close their connections (or for [Server.IdleTimeout] to fire); set
// [Server.CloseDrainedConnectionsOnShutdown] to close drained admitted connections
// with H3_NO_ERROR once GOAWAY and all accepted responses are transport-acknowledged.
// If ctx expires before all admitted connections finish, Shutdown escalates to
// [Server.Close] (closing serving admitted connections, including those admitted via
// [Server.ServeQUICConn], and opt-in connections still in guarded setup; in default mode,
// blocked in-progress control-stream setup still waits for setup or connection closure and
// can be interrupted by a [Server.ServeQUICConn] caller closing the supplied connection,
// while a supplied connection that remains live after [Server.ServeQUICConn] already
// returned a setup error remains the caller's responsibility to close); handlers that
// ignore cancellation can still outlive the deadline.
// Calling Shutdown concurrently with [Server.ListenAndServe] may race with UDP socket creation;
// use [Server.Serve] to avoid this.
func (s *Server) Shutdown(ctx context.Context) error {
	work, done := s.seal(false)
	closeErrs := s.closeListeners(work)
	if len(closeErrs) > 0 {
		return errors.Join(closeErrs...)
	}

	// Preserve immediate success when there is no managed work, even if ctx
	// was already canceled.
	select {
	case <-done:
		return s.Close()
	default:
	}

	select {
	case <-done: // all connections were closed
		// When receiving a GOAWAY frame, HTTP/3 clients may close the connection
		// once all requests were successfully handled (or the server may close
		// drained connections when CloseDrainedConnectionsOnShutdown is enabled)...
		return s.Close()
	case <-ctx.Done():
		// ... however, clients handling long-lived requests (or peers that leave
		// idle connections open without CloseDrainedConnectionsOnShutdown)
		// might not close before the context is canceled.
		// In this case, escalate to Close, which closes serving admitted connections
		// (including ServeQUICConn connections) and opt-in connections in guarded setup,
		// while waiting on any blocked default-mode control-stream setup; a supplied
		// connection that remains live after default-mode ServeQUICConn already returned
		// a setup error remains the caller's responsibility to close.
		_ = s.Close()
		return ctx.Err()
	}
}

// ErrNoAltSvcPort is returned by [Server.SetQUICHeaders] when no port was found
// for Alt-Svc to announce. This can happen if listening on a [net.PacketConn] without a port
// (UNIX socket, for example) and no port is specified in [Server.Port] or [Server.Addr].
var ErrNoAltSvcPort = errors.New("no port can be announced, specify it explicitly using Server.Port or Server.Addr")

// SetQUICHeaders can be used to set the proper headers that announce that this server supports HTTP/3.
// The values set by default advertise all the ports the server is listening on, but can be
// changed to a specific port by setting [Server.Port] before launching the server.
// If none of the server's listeners report a valid port through [QUICListener.Addr],
// [Server.Addr] is used to extract the port, if specified.
// For example, a server launched using [Server.ListenAndServe] on an address with port 443 would set:
//
//	Alt-Svc: h3=":443"; ma=2592000
func (s *Server) SetQUICHeaders(hdr http.Header) error {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	if s.altSvcHeader == "" {
		return ErrNoAltSvcPort
	}
	// use the map directly to avoid constant canonicalization since the key is already canonicalized
	hdr["Alt-Svc"] = append(hdr["Alt-Svc"], s.altSvcHeader)
	return nil
}

// ListenAndServeQUIC listens on the UDP network address addr and calls the
// handler for HTTP/3 requests on incoming connections. [http.DefaultServeMux] is
// used when handler is nil.
func ListenAndServeQUIC(addr, certFile, keyFile string, handler http.Handler) error {
	server := &Server{
		Addr:    addr,
		Handler: handler,
	}
	return server.ListenAndServeTLS(certFile, keyFile)
}

// ListenAndServeTLS listens on the given network address for both TLS/TCP and QUIC
// connections in parallel. [http.DefaultServeMux] is used when handler is nil.
// The correct Alt-Svc headers for QUIC are set.
//
// When either server stops, ListenAndServeTLS closes both, aborting their
// active requests. It returns once both servers and all of their running
// handlers have returned, with the error of the server that stopped first.
// Handlers should return when their request context is canceled. Hijacked
// connections remain the handler's to close.
func ListenAndServeTLS(addr, certFile, keyFile string, handler http.Handler) error {
	return listenAndServeTLS(addr, certFile, keyFile, handler, combinedSocketHooks{})
}

// combinedSocketHooks lets tests wrap the sockets that [ListenAndServeTLS]
// opens, to make either serving loop fail on demand. The helper still owns and
// closes the sockets it opened.
type combinedSocketHooks struct {
	wrapTCP func(net.Listener) net.Listener
	wrapUDP func(net.PacketConn) net.PacketConn
}

func listenAndServeTLS(addr, certFile, keyFile string, handler http.Handler, hooks combinedSocketHooks) error {
	// Load certs
	var err error
	certs := make([]tls.Certificate, 1)
	certs[0], err = tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	// We currently only use the cert-related stuff from tls.Config,
	// so we don't need to make a full copy.
	config := &tls.Config{
		Certificates: certs,
	}

	if addr == "" {
		addr = ":https"
	}

	// Open the listeners
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	defer udpConn.Close()
	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	// The HTTP server closes the listener when serving ends, but not if
	// ServeTLS fails before it starts serving.
	defer tcpLn.Close()

	var packetConn net.PacketConn = udpConn
	if hooks.wrapUDP != nil {
		packetConn = hooks.wrapUDP(packetConn)
	}
	if hooks.wrapTCP != nil {
		tcpLn = hooks.wrapTCP(tcpLn)
	}

	if handler == nil {
		handler = http.DefaultServeMux
	}
	// Start the servers
	quicServer := &Server{
		TLSConfig: config,
		Handler:   handler,
	}
	// http.Server.Close doesn't wait for handlers, so track them here.
	var tcpHandlers handlerTracker
	// Closing a connection doesn't cancel the context of an HTTP/1.1 request
	// whose body is unread or whose connection was hijacked. Cancel every
	// request context directly before waiting for the handlers.
	baseCtx, cancelBaseCtx := context.WithCancel(context.Background())
	defer cancelBaseCtx()
	httpServer := &http.Server{
		Addr:        addr,
		BaseContext: func(net.Listener) context.Context { return baseCtx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !tcpHandlers.enter() {
				// The server was closed. Abort, since the response can't be delivered.
				panic(http.ErrAbortHandler)
			}
			defer tcpHandlers.exit()
			quicServer.SetQUICHeaders(w.Header())
			handler.ServeHTTP(w, r)
		}),
	}

	serveErrs := make(chan error, 2)
	go func() {
		serveErrs <- httpServer.ServeTLS(tcpLn, certFile, keyFile)
	}()
	go func() {
		serveErrs <- quicServer.Serve(packetConn)
	}()

	// The server that stops first reports the error. Close both: a server whose
	// serving loop returned can still have open connections.
	err = <-serveErrs
	httpServer.Close()
	cancelBaseCtx()
	quicServer.Close()
	<-serveErrs // the other server's error is a consequence of closing it
	tcpHandlers.closeAndWait()
	return err
}

// handlerTracker counts running handlers until it is closed.
type handlerTracker struct {
	mu      sync.Mutex
	running int
	closed  bool
	done    chan struct{} // closed once the tracker is closed and no handler runs
}

// enter registers a handler. It returns false once the tracker is closed.
func (t *handlerTracker) enter() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.running++
	return true
}

func (t *handlerTracker) exit() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.running--
	if t.closed && t.running == 0 {
		close(t.done)
	}
}

// closeAndWait stops admitting handlers and waits for the running ones to return.
func (t *handlerTracker) closeAndWait() {
	t.mu.Lock()
	t.closed = true
	t.done = make(chan struct{})
	if t.running == 0 {
		close(t.done)
	}
	done := t.done
	t.mu.Unlock()
	<-done
}
