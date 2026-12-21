package http3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/http3/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter"

	"github.com/quic-go/qpack"
)

type datagramStream interface {
	io.ReadWriteCloser
	CancelRead(quic.StreamErrorCode)
	CancelWrite(quic.StreamErrorCode)
	StreamID() quic.StreamID
	Context() context.Context
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	SetPriority(urgency int8, incremental bool)
	TryWriteAll([]byte) error
	SendDatagram(b []byte) error
	ReceiveDatagram(ctx context.Context) ([]byte, error)

	QUICStream() *quic.Stream
}

type trailerState uint8

const (
	trailerNotSeen trailerState = iota
	trailerFailed
	trailerParsed
)

// A Stream is an HTTP/3 stream.
//
// When writing to and reading from the stream, data is framed in HTTP/3 DATA frames.
// Read, write and datagram operations return stream and application errors as
// *[Error], possibly wrapped.
type Stream struct {
	datagramStream
	conn        *rawConn
	frameParser *frameParser

	buf          []byte // used as a temporary buffer when writing the HTTP/3 frame headers
	writeAborted bool   // the send side was canceled after a deadline interrupted a frame

	bytesRemainingInFrame uint64

	qlogger    qlogwriter.Recorder
	qlogParent *qlogWork

	parseTrailer func(io.Reader, *headersFrame, qlogwriter.Recorder) error
	trailerState trailerState
}

type deferredEOFReader interface {
	beginFramedRead()
	endFramedRead(error)
	readDeferringEOF([]byte) (int, error)
	finishReceive(error)
}

type unclassifiedReader struct {
	r deferredEOFReader
}

func (r unclassifiedReader) Read(b []byte) (int, error) {
	return r.r.readDeferringEOF(b)
}

func newStream(
	str datagramStream,
	conn *rawConn,
	trace *httptrace.ClientTrace,
	parseTrailer func(io.Reader, *headersFrame, qlogwriter.Recorder) error,
	qlogger qlogwriter.Recorder,
) *Stream {
	var frameReader io.Reader = str
	if r, ok := str.(deferredEOFReader); ok {
		frameReader = unclassifiedReader{r: r}
	}
	var closeConn func(quic.ApplicationErrorCode, string) error
	if conn != nil && conn.conn != nil {
		closeConn = conn.CloseWithError
	}
	return &Stream{
		datagramStream: str,
		conn:           conn,
		buf:            make([]byte, 16),
		qlogger:        qlogger,
		parseTrailer:   parseTrailer,
		frameParser: &frameParser{
			r:         &tracingReader{Reader: frameReader, trace: trace},
			streamID:  str.StreamID(),
			closeConn: closeConn,
		},
	}
}

func (s *Stream) readUnclassified(b []byte) (int, error) {
	if r, ok := s.datagramStream.(deferredEOFReader); ok {
		return r.readDeferringEOF(b)
	}
	return s.datagramStream.Read(b)
}

func (s *Stream) finishReceive(err error) {
	if r, ok := s.datagramStream.(deferredEOFReader); ok {
		r.finishReceive(err)
	}
}

func (s *Stream) closeFrameError() {
	if s.conn != nil && s.conn.conn != nil {
		s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameError), "")
	}
}

func (s *Stream) Read(b []byte) (_ int, retErr error) {
	work := s.conn.startQlogWork(s.qlogger, s.qlogParent)
	defer work.done()
	if r, ok := s.datagramStream.(deferredEOFReader); ok {
		r.beginFramedRead()
		defer func() { r.endFramedRead(retErr) }()
	}
	if s.bytesRemainingInFrame == 0 {
	parseLoop:
		for {
			frame, err := s.frameParser.ParseNext(work.recorder)
			if err != nil {
				if errors.Is(err, errPriorityUpdateForPush) {
					if s.conn != nil && s.conn.conn != nil {
						s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
					}
					s.finishReceive(err)
					return 0, err
				}
				if errors.Is(err, io.ErrUnexpectedEOF) {
					s.closeFrameError()
					s.finishReceive(io.ErrUnexpectedEOF)
					return 0, io.ErrUnexpectedEOF
				}
				if err == io.EOF {
					s.finishReceive(io.EOF)
					return 0, io.EOF
				}
				return 0, maybeReplaceError(err)
			}
			switch f := frame.(type) {
			case *dataFrame:
				if s.trailerState != trailerNotSeen {
					if s.trailerState == trailerParsed {
						if s.conn != nil && s.conn.conn != nil {
							s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
						}
						s.finishReceive(&quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(ErrCodeFrameUnexpected)})
					}
					return 0, errors.New("DATA frame received after trailers")
				}
				s.bytesRemainingInFrame = f.Length
				break parseLoop
			case *headersFrame:
				if s.trailerState != trailerNotSeen {
					maybeQlogInvalidHeadersFrame(work.recorder, s.StreamID(), f.Length)
					if s.trailerState == trailerParsed {
						if s.conn != nil && s.conn.conn != nil {
							s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
						}
						s.finishReceive(&quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(ErrCodeFrameUnexpected)})
					}
					return 0, errors.New("additional HEADERS frame received after trailers")
				}
				s.trailerState = trailerFailed
				err := s.parseTrailer(s.datagramStream, f, work.recorder)
				if err == nil {
					s.trailerState = trailerParsed
				} else if _, ok := errors.AsType[*trailerSemanticError](err); ok {
					s.CancelRead(quic.StreamErrorCode(ErrCodeMessageError))
					s.CancelWrite(quic.StreamErrorCode(ErrCodeMessageError))
				}
				return 0, maybeReplaceError(err)
			default:
				if s.conn != nil && s.conn.conn != nil {
					s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
				}
				s.finishReceive(&quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(ErrCodeFrameUnexpected)})
				// parseNextFrame skips over unknown frame types
				// Therefore, this condition is only entered when we parsed another known frame type.
				return 0, fmt.Errorf("peer sent an unexpected frame: %T", f)
			}
		}
	}

	var n int
	var err error
	if s.bytesRemainingInFrame < uint64(len(b)) {
		n, err = s.readUnclassified(b[:s.bytesRemainingInFrame])
	} else {
		n, err = s.readUnclassified(b)
	}
	s.bytesRemainingInFrame -= uint64(n)
	if err == io.EOF {
		if s.bytesRemainingInFrame > 0 {
			s.closeFrameError()
			s.finishReceive(io.ErrUnexpectedEOF)
			return n, io.ErrUnexpectedEOF
		}
		s.finishReceive(io.EOF)
		return n, io.EOF
	}
	return n, maybeReplaceError(err)
}

func (s *Stream) hasMoreData() bool {
	return s.bytesRemainingInFrame > 0
}

// Write sends b in a DATA frame. The returned count includes only payload bytes
// accepted by the underlying stream.
//
// If a deadline expires before the underlying stream accepts any frame bytes,
// the caller can clear the deadline and retry. If a deadline leaves the frame
// incomplete, Write cancels the send direction with H3_REQUEST_CANCELLED before
// returning. This can happen with a zero payload count if some header bytes
// were accepted. A complete frame, including an empty DATA frame, needs no reset.
func (s *Stream) Write(b []byte) (int, error) {
	work := s.conn.startQlogWork(s.qlogger, s.qlogParent)
	defer work.done()
	n, _, err := s.writeDataFrame(work.recorder, nil, b, true)
	return n, err
}

func (s *Stream) writeDataFrame(recorder qlogwriter.Recorder, prefix, payload []byte, writeEmptyPayload bool) (int, bool, error) {
	totalLen := len(prefix) + len(payload)
	s.buf = s.buf[:0]
	s.buf = (&dataFrame{Length: uint64(totalLen)}).Append(s.buf)
	if recorder != nil {
		recorder.RecordEvent(qlog.FrameCreated{
			StreamID: s.StreamID(),
			Raw: qlog.RawInfo{
				Length:        len(s.buf) + totalLen,
				PayloadLength: totalLen,
			},
			Frame: qlog.Frame{Frame: qlog.DataFrame{}},
		})
	}
	headerBytes, err := s.writeUnframed(s.buf)
	if err != nil {
		s.abortTimedOutFrame(err, headerBytes > 0 && (headerBytes < len(s.buf) || totalLen > 0))
		return 0, false, err
	}
	if len(prefix) > 0 {
		prefixBytes, err := s.writeUnframed(prefix)
		prefixDone := prefixBytes == len(prefix)
		if err != nil {
			s.abortTimedOutFrame(err, !prefixDone || len(payload) > 0)
			return 0, prefixDone, err
		}
	}
	if len(payload) > 0 || writeEmptyPayload {
		n, err := s.writeUnframed(payload)
		s.abortTimedOutFrame(err, n < len(payload))
		return n, true, err
	}
	return 0, true, nil
}

func (s *Stream) abortTimedOutFrame(err error, incomplete bool) {
	if incomplete && errors.Is(err, os.ErrDeadlineExceeded) {
		s.writeAborted = true
		s.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
	}
}

// Close closes the send direction. If a deadline already canceled an unfinished
// HTTP/3 frame, Close reports that cancellation.
func (s *Stream) Close() error {
	if s.writeAborted {
		return errors.New("http3: send direction canceled after a DATA frame write timed out")
	}
	return s.datagramStream.Close()
}

// TryWriteAll writes b in a DATA frame if the entire frame can be queued immediately.
// It returns [quic.ErrWouldBlock] without queueing anything otherwise.
func (s *Stream) TryWriteAll(b []byte) error {
	work := s.conn.startQlogWork(s.qlogger, s.qlogParent)
	defer work.done()
	data := make([]byte, 0, frameHeaderLen+len(b))
	data = (&dataFrame{Length: uint64(len(b))}).Append(data)
	data = append(data, b...)
	if err := s.datagramStream.TryWriteAll(data); err != nil {
		return maybeReplaceError(err)
	}
	if work.recorder != nil {
		work.recorder.RecordEvent(qlog.FrameCreated{
			StreamID: s.StreamID(),
			Raw: qlog.RawInfo{
				Length:        len(data),
				PayloadLength: len(b),
			},
			Frame: qlog.Frame{Frame: qlog.DataFrame{}},
		})
	}
	return nil
}

func (s *Stream) writeUnframed(b []byte) (int, error) {
	n, err := s.datagramStream.Write(b)
	return n, maybeReplaceError(err)
}

func (s *Stream) StreamID() quic.StreamID {
	return s.datagramStream.StreamID()
}

// SendDatagram sends an HTTP Datagram (RFC 9297).
// Once peer SETTINGS have arrived, it returns an error unless both endpoints enabled HTTP Datagrams.
func (s *Stream) SendDatagram(b []byte) error {
	return maybeReplaceError(s.datagramStream.SendDatagram(b))
}

// ReceiveDatagram receives an HTTP Datagram (RFC 9297).
// Multiple goroutines may call ReceiveDatagram concurrently. Only one caller
// receives each queued datagram. Which caller receives it is unspecified.
// All blocked calls wake when HTTP/3 records a terminal receive error.
// HTTP/3 may only observe a peer reset when the stream is read.
// A call reports the terminal error only when the queue is empty.
func (s *Stream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	// TODO: reject if datagrams are not negotiated (yet)
	b, err := s.datagramStream.ReceiveDatagram(ctx)
	return b, maybeReplaceError(err)
}

// A RequestStream is a low-level abstraction representing an HTTP/3 request stream.
// It decouples sending of the HTTP request from reading the HTTP response, allowing
// the application to optimistically use the stream (and, for example, send datagrams)
// before receiving the response.
//
// This is only needed for advanced use case, e.g. WebTransport and the various
// MASQUE proxying protocols.
// Read, write, datagram, header and response operations return stream and
// application errors as *[Error], possibly wrapped.
type RequestStream struct {
	str *Stream

	responseBody io.ReadCloser // set by ReadResponse

	decoder            *qpack.Decoder
	requestWriter      *requestWriter
	maxHeaderBytes     int
	reqDone            chan<- struct{}
	disableCompression bool
	response           *http.Response

	sentRequest   bool
	requestedGzip bool
	isConnect     bool
	isHead        bool
}

func newRequestStream(
	str *Stream,
	requestWriter *requestWriter,
	reqDone chan<- struct{},
	decoder *qpack.Decoder,
	disableCompression bool,
	maxHeaderBytes int,
	rsp *http.Response,
) *RequestStream {
	return &RequestStream{
		str:                str,
		requestWriter:      requestWriter,
		reqDone:            reqDone,
		decoder:            decoder,
		disableCompression: disableCompression,
		maxHeaderBytes:     maxHeaderBytes,
		response:           rsp,
	}
}

// Read reads data from the underlying stream.
//
// It can only be used after the request has been sent using [RequestStream.SendRequestHeader]
// and [RequestStream.ReadResponse] has returned the response.
func (s *RequestStream) Read(b []byte) (int, error) {
	if s.responseBody == nil {
		return 0, errors.New("http3: invalid use of RequestStream.Read before ReadResponse")
	}
	return s.responseBody.Read(b)
}

// StreamID returns the QUIC stream ID of the underlying QUIC stream.
func (s *RequestStream) StreamID() quic.StreamID {
	return s.str.StreamID()
}

// Write sends data to the stream as described by [Stream.Write].
//
// It can only be used after the request has been sent using [RequestStream.SendRequestHeader].
func (s *RequestStream) Write(b []byte) (int, error) {
	if !s.sentRequest {
		return 0, errors.New("http3: invalid use of RequestStream.Write before SendRequestHeader")
	}
	return s.str.Write(b)
}

// TryWriteAll writes b if the entire DATA frame can be queued immediately.
// It can only be used after the request has been sent using [RequestStream.SendRequestHeader].
func (s *RequestStream) TryWriteAll(b []byte) error {
	if !s.sentRequest {
		return errors.New("http3: invalid use of RequestStream.TryWriteAll before SendRequestHeader")
	}
	return s.str.TryWriteAll(b)
}

// Close closes the send direction as described by [Stream.Close].
// The receive direction remains open.
func (s *RequestStream) Close() error {
	return s.str.Close()
}

// CancelRead aborts receiving on this stream.
// See [quic.Stream.CancelRead] for more details.
func (s *RequestStream) CancelRead(errorCode quic.StreamErrorCode) {
	s.str.CancelRead(errorCode)
}

// CancelWrite aborts sending on this stream.
// See [quic.Stream.CancelWrite] for more details.
func (s *RequestStream) CancelWrite(errorCode quic.StreamErrorCode) {
	s.str.CancelWrite(errorCode)
}

// Context returns a context derived from the underlying QUIC stream's context.
// See [quic.Stream.Context] for more details.
func (s *RequestStream) Context() context.Context {
	return s.str.Context()
}

// SetReadDeadline sets the deadline for [RequestStream.Read] calls.
func (s *RequestStream) SetReadDeadline(t time.Time) error {
	return s.str.SetReadDeadline(t)
}

// SetWriteDeadline sets the deadline for [RequestStream.Write] calls.
func (s *RequestStream) SetWriteDeadline(t time.Time) error {
	return s.str.SetWriteDeadline(t)
}

// SetDeadline sets the read and write deadlines associated with the stream.
// It is equivalent to calling both [RequestStream.SetReadDeadline] and [RequestStream.SetWriteDeadline].
func (s *RequestStream) SetDeadline(t time.Time) error {
	return s.str.SetDeadline(t)
}

// SendDatagram sends a new HTTP Datagram (RFC 9297).
//
// After the channel returned by [ClientConn.ReceivedSettings] closes, SendDatagram
// returns an error unless both the client and server enabled HTTP Datagrams.
// It is recommended (though not required) to send the request before calling this method,
// as the server might drop datagrams which it can't associate with an existing request.
func (s *RequestStream) SendDatagram(b []byte) error {
	return s.str.SendDatagram(b)
}

// ReceiveDatagram receives an HTTP Datagram (RFC 9297).
// As with [Stream.ReceiveDatagram], concurrent calls are safe. Only one
// caller receives each queued datagram. Which caller receives it is unspecified.
//
// It is only possible if HTTP Datagram support was enabled using [Transport.EnableDatagrams].
func (s *RequestStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return s.str.ReceiveDatagram(ctx)
}

// SendRequestHeader sends the HTTP request.
//
// It can only be used for requests that don't have a request body.
// It is invalid to call it more than once.
func (s *RequestStream) SendRequestHeader(req *http.Request) error {
	if req.Body != nil && req.Body != http.NoBody {
		return errors.New("http3: invalid use of RequestStream.SendRequestHeader with a request that has a request body")
	}
	_, err := s.sendRequestHeader(req)
	return err
}

func (s *RequestStream) sendRequestHeader(req *http.Request) (writeAttempted bool, err error) {
	work := s.str.conn.startQlogWork(s.str.qlogger, s.str.qlogParent)
	defer work.done()
	if s.sentRequest {
		return false, errors.New("http3: invalid duplicate use of RequestStream.SendRequestHeader")
	}
	if !s.disableCompression && req.Method != http.MethodHead &&
		req.Header.Get("Accept-Encoding") == "" && req.Header.Get("Range") == "" {
		s.requestedGzip = true
	}
	s.isConnect = req.Method == http.MethodConnect
	s.isHead = req.Method == http.MethodHead
	s.sentRequest = true
	var buf bytes.Buffer
	if err := s.requestWriter.WriteRequestHeader(&buf, req, s.requestedGzip, s.str.StreamID(), work.recorder); err != nil {
		return false, err
	}
	if _, err := s.str.datagramStream.Write(buf.Bytes()); err != nil {
		return true, maybeReplaceError(err)
	}
	traceWroteHeaders(httptrace.ContextClientTrace(req.Context()))
	return true, nil
}

// sendRequestTrailer sends request trailers to the stream.
// It should be called after the request body has been fully written.
func (s *RequestStream) sendRequestTrailer(req *http.Request) error {
	work := s.str.conn.startQlogWork(s.str.qlogger, s.str.qlogParent)
	defer work.done()
	return maybeReplaceError(s.requestWriter.WriteRequestTrailer(s.str.datagramStream, req, s.str.StreamID(), work.recorder))
}

// ReadResponse reads the HTTP response from the stream.
//
// It must be called after sending the request using [RequestStream.SendRequestHeader].
// It is invalid to call it more than once.
// It doesn't set [http.Response.Request] or [http.Response.TLS].
func (s *RequestStream) ReadResponse() (*http.Response, error) {
	rsp, _, err := s.readResponse()
	return rsp, err
}

func (s *RequestStream) readResponse() (_ *http.Response, remoteStreamErr bool, retErr error) {
	work := s.str.conn.startQlogWork(s.str.qlogger, s.str.qlogParent)
	defer work.done()
	if !s.sentRequest {
		return nil, false, errors.New("http3: invalid use of RequestStream.ReadResponse before SendRequestHeader")
	}
	if r, ok := s.str.datagramStream.(deferredEOFReader); ok {
		r.beginFramedRead()
		defer func() { r.endFramedRead(retErr) }()
	}
	frame, err := s.str.frameParser.ParseNext(work.recorder)
	if err != nil {
		if errors.Is(err, errPriorityUpdateForPush) {
			if s.str.conn != nil && s.str.conn.conn != nil {
				s.str.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
			}
			s.str.finishReceive(err)
			return nil, false, err
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			s.str.closeFrameError()
			s.str.finishReceive(io.ErrUnexpectedEOF)
			return nil, false, fmt.Errorf("http3: parsing frame failed: %w", err)
		}
		strErr, isStreamErr := errors.AsType[*quic.StreamError](err)
		s.str.CancelRead(quic.StreamErrorCode(ErrCodeFrameError))
		s.str.CancelWrite(quic.StreamErrorCode(ErrCodeFrameError))
		return nil, isStreamErr && strErr.Remote, fmt.Errorf("http3: parsing frame failed: %w", maybeReplaceError(err))
	}
	hf, ok := frame.(*headersFrame)
	if !ok {
		if s.str.conn != nil && s.str.conn.conn != nil {
			s.str.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "expected first frame to be a HEADERS frame")
		}
		s.str.finishReceive(&quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(ErrCodeFrameUnexpected)})
		return nil, false, errors.New("http3: expected first frame to be a HEADERS frame")
	}
	if hf.Length > uint64(s.maxHeaderBytes) {
		maybeQlogInvalidHeadersFrame(work.recorder, s.str.StreamID(), hf.Length)
		s.str.CancelRead(quic.StreamErrorCode(ErrCodeFrameError))
		s.str.CancelWrite(quic.StreamErrorCode(ErrCodeFrameError))
		return nil, false, fmt.Errorf("http3: HEADERS frame too large: %d bytes (max: %d)", hf.Length, s.maxHeaderBytes)
	}
	// Grow the buffer as data arrives so a HEADERS prefix alone can't reserve the full frame length.
	var headerBlock bytes.Buffer
	if _, err := io.CopyN(&headerBlock, s.str.datagramStream, int64(hf.Length)); err != nil {
		if err == io.EOF && headerBlock.Len() > 0 {
			err = io.ErrUnexpectedEOF
		}
		strErr, isStreamErr := errors.AsType[*quic.StreamError](err)
		maybeQlogInvalidHeadersFrame(work.recorder, s.str.StreamID(), hf.Length)
		s.str.CancelRead(quic.StreamErrorCode(ErrCodeRequestIncomplete))
		s.str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestIncomplete))
		return nil, isStreamErr && strErr.Remote, fmt.Errorf("http3: failed to read response headers: %w", maybeReplaceError(err))
	}
	decodeFn := s.decoder.Decode(headerBlock.Bytes())
	var hfs []qpack.HeaderField
	var headerFields *[]qpack.HeaderField
	if work.recorder != nil {
		hfs = make([]qpack.HeaderField, 0, 16)
		headerFields = &hfs
	}
	res := s.response
	err = updateResponseFromHeaders(res, decodeFn, s.maxHeaderBytes, headerFields)
	if work.recorder != nil {
		qlogParsedHeadersFrame(work.recorder, s.str.StreamID(), hf, hfs)
	}
	if err != nil {
		errCode := ErrCodeMessageError
		if _, ok := errors.AsType[*qpackError](err); ok {
			errCode = ErrCodeQPACKDecompressionFailed
		}
		s.str.CancelRead(quic.StreamErrorCode(errCode))
		s.str.CancelWrite(quic.StreamErrorCode(errCode))
		return nil, false, fmt.Errorf("http3: invalid response: %w", err)
	}

	isInformational := res.StatusCode >= 100 && res.StatusCode < 200
	isNoContent := res.StatusCode == http.StatusNoContent
	isSuccessfulConnect := s.isConnect && res.StatusCode >= 200 && res.StatusCode < 300

	// Check that the DATA frame content matches the Content-Length header (if set).
	// See section 4.1.2 of RFC 9114.
	contentLength := res.ContentLength
	switch {
	case isSuccessfulConnect:
		// Tunnel data is not constrained by Content-Length (RFC 9110, section 9.3.6).
		contentLength = -1
	case s.isHead || isInformational || isNoContent || res.StatusCode == http.StatusNotModified:
		// These responses carry no content, regardless of Content-Length metadata.
		contentLength = 0
	}
	respBody := newResponseBody(s.str, contentLength, s.reqDone)

	// Rules for when to set Content-Length are defined in https://tools.ietf.org/html/rfc7230#section-3.3.2.
	if (isInformational || isNoContent || isSuccessfulConnect) && res.ContentLength == -1 {
		res.ContentLength = 0
	}
	if s.requestedGzip && !isSuccessfulConnect && res.Header.Get("Content-Encoding") == "gzip" {
		res.Header.Del("Content-Encoding")
		res.Header.Del("Content-Length")
		res.ContentLength = -1
		s.responseBody = newGzipReader(respBody)
		res.Uncompressed = true
	} else {
		s.responseBody = respBody
	}
	res.Body = s.responseBody
	return res, false, nil
}

type tracingReader struct {
	io.Reader
	readFirst bool
	trace     *httptrace.ClientTrace
}

func (r *tracingReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if n > 0 && !r.readFirst {
		traceGotFirstResponseByte(r.trace)
		r.readFirst = true
	}
	return n, err
}
