package http3

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
	"github.com/quic-go/qpack"
)

// RawServerConn is an HTTP/3 server connection.
// It can be used for advanced use cases where the application wants to manage the QUIC connection lifecycle.
type RawServerConn struct {
	rawConn *rawConn

	idleTimeout time.Duration
	idleTimer   *time.Timer
	// Protected by rawConn.streamMx, like stream removal and idle timer resets.
	idleTimerClosed bool
	activeRequests  map[quic.StreamID]struct{}
	// Called with rawConn.streamMx held whenever a tracked stream is cleared from rawConn.streams.
	onTrackedStreamClosed func(quic.StreamID)

	serverContext      context.Context
	requestHandler     http.Handler
	maxHeaderBytes     int
	readHeaderTimeout  time.Duration
	pendingHeaderBytes atomic.Int64

	decoder       *qpack.Decoder
	priorityAware atomic.Bool // whether the client sent an RFC 9218 priority signal

	qlogger qlogwriter.Recorder
	logger  *slog.Logger
}

func newRawServerConn(
	conn *quic.Conn,
	enableDatagrams bool,
	idleTimeout time.Duration,
	qlogger qlogwriter.Recorder,
	logger *slog.Logger,
	serverContext context.Context,
	requestHandler http.Handler,
	maxHeaderBytes int,
) *RawServerConn {
	c := &RawServerConn{
		idleTimeout:       idleTimeout,
		serverContext:     serverContext,
		requestHandler:    requestHandler,
		maxHeaderBytes:    maxHeaderBytes,
		readHeaderTimeout: 30 * time.Second,
		activeRequests:    make(map[quic.StreamID]struct{}),
		decoder:           qpack.NewDecoder(),
		qlogger:           qlogger,
		logger:            logger,
	}
	// Keep the identity captured by newRawConn's qlogger shutdown callback.
	c.rawConn = newRawConn(conn, enableDatagrams, nil, c.handleControlStream, qlogger, logger)
	c.rawConn.onStreamClosed = c.onStreamClosed
	if idleTimeout > 0 {
		// Created stopped; only Reset starts it.
		c.idleTimer = time.AfterFunc(math.MaxInt64, func() {
			c.logIdleTimer("fire")
			conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "idle timeout")
		})
		c.idleTimer.Stop()
		if c.handshakeComplete() {
			c.startIdleTimerIfIdle()
		} else {
			go c.startIdleTimerAfterHandshake()
		}
	}
	return c
}

// The idle timer measures HTTP inactivity, so it only runs after handshake
// completion. Until then, the QUIC handshake timeout bounds the connection.
func (c *RawServerConn) startIdleTimerAfterHandshake() {
	conn := c.rawConn.conn
	select {
	case <-conn.HandshakeComplete():
		c.startIdleTimerIfIdle()
	case <-conn.Context().Done():
	}
}

// startIdleTimerIfIdle starts the idle timer unless a request stream is active
// or the connection is already closing.
func (c *RawServerConn) startIdleTimerIfIdle() {
	c.rawConn.streamMx.Lock()
	defer c.rawConn.streamMx.Unlock()
	if !c.idleTimerClosed && len(c.activeRequests) == 0 {
		c.idleTimer.Reset(c.idleTimeout)
		c.logIdleTimer("start")
	}
}

func (c *RawServerConn) handshakeComplete() bool {
	select {
	case <-c.rawConn.conn.HandshakeComplete():
		return true
	default:
		return false
	}
}

// logIdleTimer reports observations, not a total order of timer transitions.
// In particular, Stop can race an already running callback.
func (c *RawServerConn) logIdleTimer(action string) {
	if c.logger == nil || !c.logger.Enabled(c.serverContext, slog.LevelDebug) {
		return
	}
	conn := c.rawConn.conn
	c.logger.DebugContext(c.serverContext, "HTTP idle timer", "action", action,
		"local", conn.LocalAddr().String(), "remote", conn.RemoteAddr().String(),
		"timeout", c.idleTimeout, "handshake_complete", c.handshakeComplete())
}

// onStreamClosed is called with the stream map locked.
// Before handshake completion, startIdleTimerAfterHandshake starts the timer.
func (c *RawServerConn) onStreamClosed(id quic.StreamID) {
	if c.onTrackedStreamClosed != nil {
		// Notify drain tracking after idle-timer bookkeeping finishes (including on
		// the early-return path for streams that never entered activeRequests) so
		// CloseWithError cannot race ahead of the final idleTimer.Reset.
		defer c.onTrackedStreamClosed(id)
	}
	if _, ok := c.activeRequests[id]; !ok {
		return
	}
	delete(c.activeRequests, id)
	if len(c.activeRequests) == 0 && c.idleTimeout > 0 && !c.idleTimerClosed && c.handshakeComplete() {
		c.idleTimer.Reset(c.idleTimeout)
		c.logIdleTimer("reset")
	}
}

// stopIdleTimerQuietly permanently disables the idle timer without invoking the logger.
// It is safe to call from abrupt QUIC teardown callbacks while QUIC holds stream-map locks.
func (c *RawServerConn) stopIdleTimerQuietly() {
	if c.idleTimer == nil {
		return
	}
	c.rawConn.streamMx.Lock()
	c.idleTimerClosed = true
	c.idleTimer.Stop()
	c.rawConn.streamMx.Unlock()
}

func (c *RawServerConn) stopIdleTimer() {
	if c.idleTimer == nil {
		return
	}
	c.stopIdleTimerQuietly()
	c.logIdleTimer("stop")
}

// CloseWithError closes the connection with the given error code and message.
func (c *RawServerConn) CloseWithError(code quic.ApplicationErrorCode, msg string) error {
	c.stopIdleTimer()
	return c.rawConn.CloseWithError(code, msg)
}

// HandleRequestStream handles an HTTP/3 request on a bidirectional request stream.
// The stream can either be obtained by calling [quic.Conn.AcceptStream] on the underlying QUIC connection,
// or (internally) by using the server's stream accept loop.
func (c *RawServerConn) HandleRequestStream(str *quic.Stream) {
	_ = c.handleRequestStreamTracked(str)
}

func (c *RawServerConn) handleRequestStreamTracked(str *quic.Stream) (tracked bool) {
	work := c.rawConn.startQlogWork(c.qlogger, nil)
	defer work.done()

	hstr, err := c.rawConn.TrackStream(str)
	if err != nil {
		return false
	}
	c.handleRequestStream(hstr, &work)
	return true
}

func (c *RawServerConn) requestMaxHeaderBytes() int {
	if c.maxHeaderBytes <= 0 {
		return http.DefaultMaxHeaderBytes
	}
	return c.maxHeaderBytes
}

func (c *RawServerConn) openControlStream(settings *settingsFrame) (*quic.SendStream, error) {
	return c.rawConn.openControlStream(settings)
}

func (c *RawServerConn) handleRequestStream(str *stateTrackingStream, work *qlogWork) {
	var headerTimer *time.Timer
	if c.readHeaderTimeout > 0 {
		// Keep caller-owned read deadlines intact, including for the body.
		headerTimer = time.AfterFunc(c.readHeaderTimeout, func() {
			str.CancelRead(quic.StreamErrorCode(ErrCodeRequestIncomplete))
			str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestIncomplete))
		})
		defer headerTimer.Stop()
	}

	conn := c.rawConn
	qlogger := work.recorder
	decoder := c.decoder
	connCtx := c.serverContext
	maxHeaderBytes := c.requestMaxHeaderBytes()

	fp := &frameParser{closeConn: conn.CloseWithError, r: unclassifiedReader{r: str}, streamID: str.StreamID()}
	frame, err := fp.ParseNext(qlogger)
	if err != nil {
		if errors.Is(err, errPriorityUpdateForPush) {
			conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
			str.closeReceive(&quic.ApplicationError{
				ErrorCode: quic.ApplicationErrorCode(ErrCodeFrameUnexpected),
			})
			return
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameError), "")
			str.closeReceive(&quic.ApplicationError{
				ErrorCode: quic.ApplicationErrorCode(ErrCodeFrameError),
			})
			return
		}
		str.CancelRead(quic.StreamErrorCode(ErrCodeRequestIncomplete))
		str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestIncomplete))
		return
	}
	hf, ok := frame.(*headersFrame)
	if !ok {
		const msg = "expected first frame to be a HEADERS frame"
		conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), msg)
		str.closeReceive(&quic.ApplicationError{
			ErrorCode:    quic.ApplicationErrorCode(ErrCodeFrameUnexpected),
			ErrorMessage: msg,
		})
		return
	}
	req := c.handleRequestHeaders(str, hf, maxHeaderBytes, work)
	if req == nil {
		return
	}
	if headerTimer != nil && !headerTimer.Stop() {
		// The timeout callback owns cancellation; do not activate this request.
		return
	}
	// Incomplete headers do not suspend HTTP inactivity protection. Serialize
	// activation with stream removal and the post-handshake timer start.
	conn.streamMx.Lock()
	if _, tracked := conn.streams[str.StreamID()]; tracked {
		c.activeRequests[str.StreamID()] = struct{}{}
		if c.idleTimeout > 0 {
			c.idleTimer.Stop()
			c.logIdleTimer("stop")
		}
	}
	conn.streamMx.Unlock()
	connState := conn.ConnectionState().TLS
	req.TLS = &connState
	req.RemoteAddr = conn.RemoteAddr().String()

	// Check that the DATA frame content matches the Content-Length header (if set).
	// See section 4.1.2 of RFC 9114.
	contentLength := int64(-1)
	if _, ok := req.Header["Content-Length"]; ok && req.ContentLength >= 0 {
		contentLength = req.ContentLength
	}
	hstr := newStream(str, conn, nil, func(r io.Reader, hf *headersFrame, recorder qlogwriter.Recorder) error {
		trailers, err := decodeTrailers(r, hf, maxHeaderBytes, decoder, recorder, str.StreamID())
		if err != nil {
			return err
		}
		req.Trailer = trailers
		return nil
	}, qlogger)

	// We only use the client's priority for local scheduling.
	// A Priority response header is only transmitted so that potential intermediaries can use it,
	// it doesn't affect local scheduling.
	// This mirrors the behavior of HTTP/2, see https://github.com/golang/go/issues/75500.
	var urgency int8
	var incremental bool
	if values, ok := req.Header["Priority"]; !ok {
		urgency, incremental = defaultPriorityUrgency, !c.priorityAware.Load()
	} else {
		c.priorityAware.Store(true)
		urgency, incremental = parsePriority(strings.Join(values, ","))
	}
	hstr.qlogParent = work
	hstr.SetPriority(urgency, incremental)

	body := newRequestBody(hstr, contentLength, connCtx, conn.ReceivedSettings(), conn.Settings)
	req.Body = body

	if c.logger != nil {
		c.logger.Debug("handling request", "method", req.Method, "host", req.Host, "uri", req.RequestURI)
	}

	ctx, cancel := context.WithCancel(connCtx)
	req = req.WithContext(ctx)
	context.AfterFunc(str.Context(), cancel)

	r := newResponseWriter(hstr, conn, req.Method == http.MethodHead, c.logger)
	defer func() {
		// A hijacked stream transfers request resource ownership to the caller.
		if !r.wasStreamHijacked() && req.MultipartForm != nil {
			req.MultipartForm.RemoveAll()
		}
	}()
	handler := c.requestHandler
	if handler == nil {
		handler = http.DefaultServeMux
	}

	// It's the client's responsibility to decide which requests are eligible for 0-RTT.
	var panicked bool
	func() {
		defer func() {
			if p := recover(); p != nil {
				panicked = true
				if p == http.ErrAbortHandler {
					return
				}
				// Copied from net/http/server.go
				const size = 64 << 10
				buf := make([]byte, size)
				buf = buf[:runtime.Stack(buf, false)]
				logger := c.logger
				if logger == nil {
					logger = slog.Default()
				}
				logger.Error("http3: panic serving", "arg", p, "trace", string(buf))
			}
		}()
		handler.ServeHTTP(r, req)
	}()

	if r.wasStreamHijacked() {
		return
	}

	// abort the stream when there is a panic
	if panicked {
		str.CancelRead(quic.StreamErrorCode(ErrCodeInternalError))
		str.CancelWrite(quic.StreamErrorCode(ErrCodeInternalError))
		return
	}

	disposition := r.finishResponse()

	// If the EOF was read by the handler, CancelRead() is a no-op.
	str.CancelRead(quic.StreamErrorCode(ErrCodeNoError))
	switch disposition {
	case responseFinishClose:
		hstr.Close()
	case responseFinishReset:
		hstr.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
	case responseFinishAborted:
	}
}

// handleRequestHeaders owns the initial HEADERS role through decoding and
// disposition. Release charged capacity before logging or refusal I/O can block.
func (c *RawServerConn) handleRequestHeaders(str *stateTrackingStream, hf *headersFrame, maxHeaderBytes int, work *qlogWork) *http.Request {
	qlogger := work.recorder
	if hf.Length > uint64(maxHeaderBytes) {
		maybeQlogInvalidHeadersFrame(qlogger, str.StreamID(), hf.Length)
		// stop the client from sending more data
		str.CancelRead(quic.StreamErrorCode(ErrCodeExcessiveLoad))
		// send a 431 Response (Request Header Fields Too Large)
		c.rejectWithHeaderFieldsTooLarge(str, work)
		return nil
	}
	var hfs []qpack.HeaderField
	var readErr error
	req, err := func() (*http.Request, error) {
		headerBlock, err := c.readHeaderBlock(str, int(hf.Length))
		defer c.pendingHeaderBytes.Add(-int64(cap(headerBlock)))
		if err != nil {
			readErr = err
			return nil, err
		}
		var headerFields *[]qpack.HeaderField
		if qlogger != nil {
			hfs = make([]qpack.HeaderField, 0, 16)
			headerFields = &hfs
		}
		return requestFromHeaders(c.decoder.Decode(headerBlock), maxHeaderBytes, headerFields)
	}()
	if readErr != nil {
		maybeQlogInvalidHeadersFrame(qlogger, str.StreamID(), hf.Length)
		code := ErrCodeRequestIncomplete
		if errors.Is(readErr, errPendingHeadersTooLarge) {
			code = ErrCodeExcessiveLoad
		}
		str.CancelRead(quic.StreamErrorCode(code))
		str.CancelWrite(quic.StreamErrorCode(code))
		return nil
	}
	if qlogger != nil {
		qlogParsedHeadersFrame(qlogger, str.StreamID(), hf, hfs)
	}
	if err != nil {
		if errors.Is(err, errHeaderTooLarge) {
			// stop the client from sending more data
			str.CancelRead(quic.StreamErrorCode(ErrCodeExcessiveLoad))
			// send a 431 Response (Request Header Fields Too Large)
			c.rejectWithHeaderFieldsTooLarge(str, work)
			return nil
		}

		errCode := ErrCodeMessageError
		if _, ok := errors.AsType[*qpackError](err); ok {
			errCode = ErrCodeQPACKDecompressionFailed
		}
		str.CancelRead(quic.StreamErrorCode(errCode))
		str.CancelWrite(quic.StreamErrorCode(errCode))
		return nil
	}
	return req
}

var errPendingHeadersTooLarge = errors.New("http3: pending request headers exceed connection limit")

// readHeaderBlock grows with received data instead of reserving a peer-declared
// length. Buffer capacity, including space for the next read, is charged against
// one MaxHeaderBytes budget shared by all pending requests on the connection.
// The caller releases cap(b) after decoding, including on read failure.
func (c *RawServerConn) readHeaderBlock(r io.Reader, length int) (b []byte, err error) {
	for len(b) < length {
		if len(b) == cap(b) {
			next := min(length, 1024)
			if cap(b) > 0 {
				next = cap(b) + min(cap(b), length-cap(b))
			}
			delta := int64(next - cap(b))
			for {
				used := c.pendingHeaderBytes.Load()
				if delta > int64(c.requestMaxHeaderBytes())-used {
					return b, errPendingHeadersTooLarge
				}
				if c.pendingHeaderBytes.CompareAndSwap(used, used+delta) {
					break
				}
			}
			grown := make([]byte, len(b), next)
			copy(grown, b)
			b = grown
		}
		n, err := r.Read(b[len(b):cap(b)])
		b = b[:len(b)+n]
		if len(b) == length {
			return b, nil
		}
		if err != nil {
			return b, err
		}
	}
	return b, nil
}

func (c *RawServerConn) handleControlStream(_ *quic.ReceiveStream, fp *frameParser) {
	for {
		f, err := fp.ParseNext(c.qlogger)
		if err != nil {
			if errors.Is(err, errPriorityUpdateForPush) {
				// Server push is not supported. Since we never send PUSH_PROMISE frames,
				// the client can't reference a valid push ID.
				c.CloseWithError(quic.ApplicationErrorCode(ErrCodeIDError), "")
				return
			}
			_, isStreamError := errors.AsType[*quic.StreamError](err)
			if err == io.EOF || isStreamError {
				c.CloseWithError(quic.ApplicationErrorCode(ErrCodeClosedCriticalStream), "")
				return
			}
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameError), "")
			return
		}
		switch frame := f.(type) {
		case *priorityUpdateFrame:
			if frame.ElementID%4 != 0 {
				c.CloseWithError(quic.ApplicationErrorCode(ErrCodeIDError), "")
				return
			}
			c.priorityAware.Store(true)
			urgency, incremental := parsePriority(frame.PriorityFieldValue)
			c.rawConn.UpdateStreamPriority(quic.StreamID(frame.ElementID), urgency, incremental)
		case *goAwayFrame:
			// Server push is not supported, so there is no push state to update.
		default:
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
			return
		}
	}
}

func (c *RawServerConn) rejectWithHeaderFieldsTooLarge(str *stateTrackingStream, work *qlogWork) {
	hstr := newStream(str, c.rawConn, nil, nil, work.recorder)
	hstr.qlogParent = work
	defer hstr.Close()
	r := newResponseWriter(hstr, c.rawConn, false, c.logger)
	r.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
	r.Flush()
}

// HandleUnidirectionalStream handles an incoming unidirectional stream.
func (c *RawServerConn) HandleUnidirectionalStream(str *quic.ReceiveStream) {
	c.rawConn.handleUnidirectionalStream(str, true)
}
