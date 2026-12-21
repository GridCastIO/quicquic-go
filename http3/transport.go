package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http/httpguts"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/internal/connstate"
)

// Settings are HTTP/3 settings that apply to the underlying connection.
type Settings struct {
	// Support for HTTP/3 datagrams (RFC 9297)
	EnableDatagrams bool
	// Extended CONNECT, RFC 9220
	EnableExtendedConnect bool
	// Other settings, defined by the application
	Other map[uint64]uint64
}

// RoundTripOpt contains options for [Transport.RoundTripOpt].
type RoundTripOpt struct {
	// OnlyCachedConn controls whether the Transport may create a new QUIC connection.
	// If true and no cached connection is available, [Transport.RoundTripOpt] returns [ErrNoCachedConn].
	OnlyCachedConn bool
}

type clientConn interface {
	OpenRequestStream(context.Context) (*RequestStream, error)
	roundTrip(*http.Request, *requestLifetime) (*http.Response, roundTripMeta, error)
	handleUnidirectionalStream(*quic.ReceiveStream)
}

type roundTripperWithCount struct {
	cancel     context.CancelFunc
	dialing    chan struct{} // closed as soon as quic.Dial(Early) returned
	dialErr    error
	conn       *quic.Conn
	clientConn clientConn

	useCount atomic.Int64
}

// close runs under the pool mutex. During eviction, timeoutDrains tracks
// cleanup already owned by a QUIC deadline so other origins can proceed.
// Transport.Close passes nil to wait for the connection here.
func (r *roundTripperWithCount) close(timeoutDrains *sync.WaitGroup) error {
	// A canceled request can leave an idle entry with a dial still in flight.
	r.cancel()
	<-r.dialing
	if r.conn == nil {
		return nil
	}
	if done := connstate.TimeoutCleanupDone(r.conn); done != nil && timeoutDrains != nil {
		timeoutDrains.Go(func() { <-done })
		return nil
	}
	return r.conn.CloseWithError(0, "")
}

// Transport implements the [http.RoundTripper] interface.
type Transport struct {
	// TLSClientConfig specifies the TLS configuration to use with
	// [tls.Client]. If nil, the default configuration is used.
	TLSClientConfig *tls.Config

	// QUICConfig is the [quic.Config] used for dialing new connections.
	// If nil, reasonable default values will be used.
	QUICConfig *quic.Config

	// Dial specifies an optional dial function for creating QUIC
	// connections for requests.
	// If [Transport.Dial] is nil, a [net.UDPConn] will be created at the first request
	// to a server of each address family, and will be reused for subsequent connections
	// to other servers of that family. It is an IPv4 socket for IPv4 servers and an
	// IPv6-only socket for IPv6 servers.
	Dial func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error)

	// Enable support for HTTP/3 datagrams (RFC 9297).
	// If [Transport.QUICConfig] is set, [quic.Config.EnableDatagrams] must also be enabled.
	EnableDatagrams bool

	// Additional HTTP/3 settings.
	// It is invalid to specify any settings defined by RFC 9114 (HTTP/3) and RFC 9297 (HTTP Datagrams).
	AdditionalSettings map[uint64]uint64

	// MaxResponseHeaderBytes specifies a limit on how many response bytes are
	// allowed in the server's response header.
	// Zero means to use a default limit.
	MaxResponseHeaderBytes int

	// DisableCompression, if true, prevents the Transport from requesting compression with an
	// "Accept-Encoding: gzip" request header when the Request contains no existing Accept-Encoding value.
	// If the Transport requests gzip on its own and gets a gzipped response, it's transparently
	// decoded in the Response.Body.
	// However, if the user explicitly requested gzip it is not automatically uncompressed.
	DisableCompression bool

	Logger *slog.Logger

	mutex sync.Mutex

	initOnce sync.Once
	initErr  error

	newClientConn func(*quic.Conn) clientConn

	clients map[string]*roundTripperWithCount
	// Retired connections cannot be reused, but remain owned until their last
	// exchange finishes or the transport is closed. Protected by mutex.
	retired       map[*roundTripperWithCount]struct{}
	timeoutDrains sync.WaitGroup // registered under mutex before an unused client leaves the pool
	closed        bool

	// Without a custom Dial, one transport per address family is created on first use.
	// transportMutex is separate from mutex: Close holds mutex while it waits for
	// in-flight dials, and those dials need the transports.
	transportMutex   sync.Mutex
	transport4       *quic.Transport
	transport6       *quic.Transport
	transportsClosed bool
}

const (
	// ownedMultipathWriteBudget is the native request duration on HTTP/3's own sockets.
	ownedMultipathWriteBudget = 100 * time.Millisecond
	// ownedMultipathStopBudget bounds Close's join. A wedged native call keeps its
	// borrow, and the socket is released anyway since no caller inherits it.
	ownedMultipathStopBudget = time.Second
)

var (
	_ http.RoundTripper = &Transport{}
	_ io.Closer         = &Transport{}
)

var (
	// ErrNoCachedConn is returned by [Transport.RoundTripOpt] when [RoundTripOpt.OnlyCachedConn]
	// is true and no cached connection is available.
	ErrNoCachedConn = errors.New("http3: no cached connection was available")
	// ErrTransportClosed is returned by [Transport.RoundTrip] and [Transport.RoundTripOpt]
	// after the transport is closed.
	ErrTransportClosed = errors.New("http3: transport is closed")
)

func (t *Transport) init() error {
	if t.newClientConn == nil {
		t.newClientConn = func(conn *quic.Conn) clientConn {
			return newClientConn(
				conn,
				t.EnableDatagrams,
				t.AdditionalSettings,
				t.MaxResponseHeaderBytes,
				t.DisableCompression,
				t.Logger,
			)
		}
	}
	if t.QUICConfig == nil {
		t.QUICConfig = defaultQuicConfig.Clone()
		t.QUICConfig.EnableDatagrams = t.EnableDatagrams
	}
	if t.EnableDatagrams && !t.QUICConfig.EnableDatagrams {
		return errors.New("HTTP Datagrams enabled, but QUIC Datagrams disabled")
	}
	if len(t.QUICConfig.Versions) == 0 {
		t.QUICConfig = t.QUICConfig.Clone()
		t.QUICConfig.Versions = []quic.Version{quic.SupportedVersions()[0]}
	}
	if len(t.QUICConfig.Versions) != 1 {
		return errors.New("can only use a single QUIC version for dialing a HTTP/3 connection")
	}
	if t.QUICConfig.MaxIncomingStreams == 0 {
		t.QUICConfig = t.QUICConfig.Clone()
		t.QUICConfig.MaxIncomingStreams = -1 // don't allow any bidirectional streams
	}
	return nil
}

// transportFor returns the transport used to dial addr when [Transport.Dial] is nil.
// It is bound to addr's address family: on macOS, a dual-stack socket bound to port 0
// can be assigned a port that an IPv4 socket already holds, and then never receives
// the IPv4 replies sent to that port.
func (t *Transport) transportFor(addr *net.UDPAddr) (*quic.Transport, error) {
	t.transportMutex.Lock()
	defer t.transportMutex.Unlock()
	if t.transportsClosed {
		return nil, ErrTransportClosed
	}
	tr, network, laddr := &t.transport6, "udp6", &net.UDPAddr{IP: net.IPv6unspecified}
	if addr.IP.To4() != nil {
		tr, network, laddr = &t.transport4, "udp4", &net.UDPAddr{IP: net.IPv4zero}
	}
	if *tr == nil {
		udpConn, err := net.ListenUDP(network, laddr)
		if err != nil {
			return nil, err
		}
		quicTr := &quic.Transport{Conn: udpConn}
		// The frozen configuration decides before this private transport's first dial.
		if t.QUICConfig.MultipathEnabledV1() {
			if err := quicTr.ConfigureMultipathIOV1(ownedMultipathWriteBudget); err != nil {
				udpConn.Close()
				return nil, err
			}
		}
		*tr = quicTr
	}
	return *tr, nil
}

// RoundTripOpt is like [Transport.RoundTrip], but takes options.
func (t *Transport) RoundTripOpt(req *http.Request, opt RoundTripOpt) (*http.Response, error) {
	return t.roundTripOpt(req, opt)
}

func (t *Transport) roundTripOpt(req *http.Request, opt RoundTripOpt) (rsp *http.Response, err error) {
	handedOff := false
	defer func() {
		if err != nil && !handedOff && req.Body != nil {
			req.Body.Close()
		}
	}()
	t.initOnce.Do(func() { t.initErr = t.init() })
	if t.initErr != nil {
		return nil, t.initErr
	}

	if req.URL == nil {
		return nil, errors.New("http3: nil Request.URL")
	}
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("http3: unsupported protocol scheme: %s", req.URL.Scheme)
	}
	if req.URL.Host == "" {
		return nil, errors.New("http3: no Host in request URL")
	}
	if req.Header == nil {
		return nil, errors.New("http3: nil Request.Header")
	}
	if req.Method != "" && !validMethod(req.Method) {
		return nil, fmt.Errorf("http3: invalid method %q", req.Method)
	}
	for k, vv := range req.Header {
		if !httpguts.ValidHeaderFieldName(k) {
			return nil, fmt.Errorf("http3: invalid http header field name %q", k)
		}
		for _, v := range vv {
			if !httpguts.ValidHeaderFieldValue(v) {
				return nil, fmt.Errorf("http3: invalid http header field value for key %q", k)
			}
		}
	}

	handedOff = true
	return t.doRoundTripOpt(req, opt, false)
}

func (t *Transport) doRoundTripOpt(req *http.Request, opt RoundTripOpt, isRetried bool) (rsp *http.Response, err error) {
	lifetime := newRequestLifetime(req.Body)
	dispatched, inputTransferred := false, false
	defer func() {
		if err != nil && !inputTransferred {
			lifetime.closeInput()
		}
		if !dispatched {
			lifetime.end(false)
			lifetime.uploadFinished()
		}
	}()
	hostname := authorityAddr(hostnameFromURL(req.URL))
	trace := httptrace.ContextClientTrace(req.Context())
	traceGetConn(trace, hostname)
	cl, isReused, err := t.getClient(req.Context(), hostname, opt.OnlyCachedConn)
	if err != nil {
		return nil, err
	}

	lifetime.release = func() { t.releaseClient(cl) }

	select {
	case <-cl.dialing:
	case <-req.Context().Done():
		return nil, context.Cause(req.Context())
	}

	if cl.dialErr != nil {
		t.removeClient(hostname, cl)
		return nil, cl.dialErr
	}
	traceGotConn(trace, cl.conn, isReused)
	dispatched = true
	var meta roundTripMeta
	rsp, meta, err = cl.clientConn.roundTrip(req, lifetime)
	if err != nil {
		// request aborted due to context cancellation
		select {
		case <-req.Context().Done():
			return nil, err
		default:
		}
		nonRejectionRemoteReset := meta.remoteStreamErr && !isRequestRejectedError(err)
		if isRetried {
			if nonRejectionRemoteReset && !meta.connUsable {
				t.removeClient(hostname, cl)
			}
			return nil, err
		}
		if nonRejectionRemoteReset && meta.connUsable {
			return nil, err
		}

		t.removeClient(hostname, cl)
		req, err = canRetryRequest(err, req)
		if err != nil {
			return nil, err
		}
		inputTransferred = true
		return t.doRoundTripOpt(req, opt, true)
	}
	return rsp, nil
}

func isRequestRejectedError(err error) bool {
	e, ok := errors.AsType[*Error](err)
	return ok && e.ErrorCode == ErrCodeRequestRejected
}

func canRetryRequest(err error, req *http.Request) (*http.Request, error) {
	// error occurred while opening the stream, we can be sure that the request wasn't sent out
	if _, ok := errors.AsType[*errConnUnusable](err); ok {
		return req, nil
	}

	// If the request stream is reset, we can only be sure that the request wasn't processed
	// if the error code is H3_REQUEST_REJECTED.
	if !isRequestRejectedError(err) {
		return nil, err
	}
	// if the body is nil (or http.NoBody), it's safe to reuse this request and its body
	if req.Body == nil || req.Body == http.NoBody {
		return req, nil
	}
	// if the request body can be reset back to its original state via req.GetBody, do that
	if req.GetBody != nil {
		newBody, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		reqCopy := *req
		reqCopy.Body = newBody
		req = &reqCopy
		return &reqCopy, nil
	}
	return nil, fmt.Errorf("http3: Transport: cannot retry err [%w] after Request.Body was written; define Request.GetBody to avoid this error", err)
}

// RoundTrip does a round trip.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.RoundTripOpt(req, RoundTripOpt{})
}

func (t *Transport) getClient(ctx context.Context, hostname string, onlyCached bool) (rtc *roundTripperWithCount, isReused bool, err error) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	if t.closed {
		return nil, false, ErrTransportClosed
	}

	if t.clients == nil {
		t.clients = make(map[string]*roundTripperWithCount)
	}

	cl, ok := t.clients[hostname]
	if !ok {
		if onlyCached {
			return nil, false, ErrNoCachedConn
		}
		ctx, cancel := context.WithCancel(ctx)
		cl = &roundTripperWithCount{
			dialing: make(chan struct{}),
			cancel:  cancel,
		}
		go func() {
			defer close(cl.dialing)
			defer cancel()
			conn, rt, err := t.dial(ctx, hostname)
			if err != nil {
				cl.dialErr = err
				return
			}
			cl.conn = conn
			cl.clientConn = rt
		}()
		t.clients[hostname] = cl
	}
	select {
	case <-cl.dialing:
		if cl.dialErr != nil {
			delete(t.clients, hostname)
			return nil, false, cl.dialErr
		}
		select {
		case <-cl.conn.HandshakeComplete():
			isReused = true
		default:
		}
	default:
	}
	cl.useCount.Add(1)
	return cl, isReused, nil
}

func (t *Transport) dial(ctx context.Context, hostname string) (*quic.Conn, clientConn, error) {
	var tlsConf *tls.Config
	if t.TLSClientConfig == nil {
		tlsConf = &tls.Config{}
	} else {
		tlsConf = t.TLSClientConfig.Clone()
	}
	if tlsConf.ServerName == "" {
		sni, _, err := net.SplitHostPort(hostname)
		if err != nil {
			// It's ok if net.SplitHostPort returns an error - it could be a hostname/IP address without a port.
			sni = hostname
		}
		tlsConf.ServerName = sni
	}
	// Replace existing ALPNs by H3
	tlsConf.NextProtos = []string{NextProtoH3}

	dial := t.Dial
	if dial == nil {
		dial = func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			network := "udp"
			udpAddr, err := t.resolveUDPAddr(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			tr, err := t.transportFor(udpAddr)
			if err != nil {
				return nil, err
			}
			trace := httptrace.ContextClientTrace(ctx)
			traceConnectStart(trace, network, udpAddr.String())
			traceTLSHandshakeStart(trace)
			conn, err := tr.DialEarly(ctx, udpAddr, tlsCfg, cfg)
			var state tls.ConnectionState
			if conn != nil {
				state = conn.ConnectionState().TLS
			}
			traceTLSHandshakeDone(trace, state, err)
			traceConnectDone(trace, network, udpAddr.String(), err)
			return conn, err
		}
	}
	conn, err := dial(ctx, hostname, tlsConf, t.QUICConfig)
	if err != nil {
		return nil, nil, err
	}
	clientConn := t.newClientConn(conn)
	go func() {
		for {
			str, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go clientConn.handleUnidirectionalStream(str)
		}
	}()
	return conn, clientConn, nil
}

func (t *Transport) resolveUDPAddr(ctx context.Context, network, addr string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort(network, portStr)
	if err != nil {
		return nil, err
	}
	resolver := net.DefaultResolver
	ipAddrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	addrs := addrList(ipAddrs)
	ip := addrs.forResolve(network, addr)
	return &net.UDPAddr{IP: ip.IP, Port: port, Zone: ip.Zone}, nil
}

func (t *Transport) removeClient(hostname string, expected *roundTripperWithCount) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	if t.clients[hostname] != expected {
		return
	}
	delete(t.clients, hostname)
	if expected.useCount.Load() == 0 {
		expected.close(&t.timeoutDrains)
		return
	}
	if t.retired == nil {
		t.retired = make(map[*roundTripperWithCount]struct{})
	}
	t.retired[expected] = struct{}{}
}

func (t *Transport) releaseClient(cl *roundTripperWithCount) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	if cl.useCount.Add(-1) != 0 {
		return
	}
	if _, ok := t.retired[cl]; ok {
		cl.close(&t.timeoutDrains)
		delete(t.retired, cl)
	}
}

// NewClientConn creates a new HTTP/3 client connection on top of a QUIC connection.
// Most users should use [Transport.RoundTrip] instead of creating a connection directly.
// Specifically, it is not needed to perform GET, POST, HEAD and CONNECT requests.
//
// Obtaining a [ClientConn] is only needed for more advanced use cases, such as
// using Extended CONNECT for WebTransport or the various MASQUE protocols.
func (t *Transport) NewClientConn(conn *quic.Conn) *ClientConn {
	c := newClientConn(
		conn,
		t.EnableDatagrams,
		t.AdditionalSettings,
		t.MaxResponseHeaderBytes,
		t.DisableCompression,
		t.Logger,
	)
	go func() {
		for {
			str, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go c.handleUnidirectionalStream(str)
		}
	}()
	return c
}

// NewRawClientConn creates a new low-level HTTP/3 client connection on top of a QUIC connection.
// Unlike [Transport.NewClientConn], the returned [RawClientConn] allows the application to take control
// of the stream accept loops by calling [RawClientConn.HandleUnidirectionalStream] for incoming
// unidirectional streams and [ClientConn.HandleBidirectionalStream] for incoming bidirectional streams.
func (t *Transport) NewRawClientConn(conn *quic.Conn) *RawClientConn {
	return &RawClientConn{
		ClientConn: newClientConn(
			conn,
			t.EnableDatagrams,
			t.AdditionalSettings,
			t.MaxResponseHeaderBytes,
			t.DisableCompression,
			t.Logger,
		),
	}
}

// Close closes the QUIC connections that this Transport has used.
// A Transport cannot be used after it has been closed.
func (t *Transport) Close() error {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	for _, cl := range t.clients {
		if err := cl.close(nil); err != nil {
			return err
		}
	}
	t.clients = nil
	for cl := range t.retired {
		if err := cl.close(nil); err != nil {
			return err
		}
	}
	t.retired = nil
	t.timeoutDrains.Wait()
	t.transportMutex.Lock()
	defer t.transportMutex.Unlock()
	for _, tr := range []**quic.Transport{&t.transport4, &t.transport6} {
		if *tr == nil {
			continue
		}
		if err := (*tr).Close(); err != nil {
			return err
		}
		// A grant ends with this owner, so join it before releasing the socket.
		stopCtx, cancel := context.WithTimeout(context.Background(), ownedMultipathStopBudget)
		err := (*tr).WaitMultipathIOStoppedV1(stopCtx)
		cancel()
		if err != nil && !errors.Is(err, quic.ErrMultipathNotConfiguredV1) && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		if err := (*tr).Conn.Close(); err != nil {
			return err
		}
		*tr = nil
	}
	t.transportsClosed = true
	t.closed = true
	return nil
}

func hostnameFromURL(url *url.URL) string {
	if url != nil {
		return url.Host
	}
	return ""
}

func validMethod(method string) bool {
	/*
				     Method         = "OPTIONS"                ; Section 9.2
		   		                    | "GET"                    ; Section 9.3
		   		                    | "HEAD"                   ; Section 9.4
		   		                    | "POST"                   ; Section 9.5
		   		                    | "PUT"                    ; Section 9.6
		   		                    | "DELETE"                 ; Section 9.7
		   		                    | "TRACE"                  ; Section 9.8
		   		                    | "CONNECT"                ; Section 9.9
		   		                    | extension-method
		   		   extension-method = token
		   		     token          = 1*<any CHAR except CTLs or separators>
	*/
	return len(method) > 0 && strings.IndexFunc(method, isNotToken) == -1
}

// copied from net/http/http.go
func isNotToken(r rune) bool {
	return !httpguts.IsTokenRune(r)
}

// CloseIdleConnections closes any QUIC connections in the transport's pool that are currently idle.
// An idle connection is one that was previously used for requests but is now sitting unused.
// This method does not interrupt any connections currently in use.
// It also does not affect connections obtained via [Transport.NewClientConn].
func (t *Transport) CloseIdleConnections() {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	for hostname, cl := range t.clients {
		if cl.useCount.Load() == 0 {
			cl.close(&t.timeoutDrains)
			delete(t.clients, hostname)
		}
	}
}
