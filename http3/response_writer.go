package http3

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/textproto"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/GridCastIO/quicquic-go/http3/qlog"
	"github.com/quic-go/qpack"

	"golang.org/x/net/http/httpguts"
)

// HTTPStreamer allows an HTTP handler to take over an HTTP/3 stream.
// It is implemented by the [http.ResponseWriter] passed to HTTP/3 handlers.
// When a stream is taken over, it's the caller's responsibility to close the stream.
// The caller is also responsible for removing any multipart temporary files by calling
// RemoveAll on [http.Request.MultipartForm] when the form is no longer needed.
type HTTPStreamer interface {
	HTTPStream() *Stream
}

const maxSmallResponseSize = 4096

type responseWriter struct {
	str *Stream

	conn     *rawConn
	header   http.Header
	trailers map[string]struct{}
	status   int // status code passed to WriteHeader

	// for responses smaller than maxSmallResponseSize, we buffer calls to Write,
	// and automatically add the Content-Length header
	smallResponseBuf []byte

	contentLen         int64 // if handler set valid Content-Length header
	numWritten         int64 // bytes written
	contentLenExceeded bool  // sticky once a Write exceeds declared Content-Length
	headerComplete     bool  // set once WriteHeader is called with a status code >= 200
	headerWritten      bool  // set once the response header has been serialized to the stream
	isHead             bool
	trailerWritten     bool // set once the response trailers has been serialized to the stream

	hijacked bool // set on HTTPStream is called

	logger *slog.Logger
}

var (
	_ http.ResponseWriter = &responseWriter{}
	_ http.Flusher        = &responseWriter{}
	_ Settingser          = &responseWriter{}
	_ HTTPStreamer        = &responseWriter{}
	// make sure that we implement (some of the) methods used by the http.ResponseController
	_ interface {
		SetReadDeadline(time.Time) error
		SetWriteDeadline(time.Time) error
		Flush()
		FlushError() error
	} = &responseWriter{}
)

func newResponseWriter(str *Stream, conn *rawConn, isHead bool, logger *slog.Logger) *responseWriter {
	return &responseWriter{
		str:    str,
		conn:   conn,
		header: http.Header{},
		isHead: isHead,
		logger: logger,
	}
}

func (w *responseWriter) Header() http.Header {
	return w.header
}

func (w *responseWriter) WriteHeader(status int) {
	if w.headerComplete {
		return
	}

	// http status must be 3 digits
	if status < 100 || status > 999 {
		panic(fmt.Sprintf("invalid WriteHeader code %v", status))
	}
	w.status = status

	// immediately write 1xx headers
	if status < 200 {
		_, _ = w.writeHeader(status)
		return
	}

	// We're done with headers once we write a status >= 200.
	w.headerComplete = true
	// Add Date header.
	// This is what the standard library does.
	// Can be disabled by setting the Date header to nil.
	if _, ok := w.header["Date"]; !ok {
		w.header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	}
	// Content-Length checking
	// use ParseUint instead of ParseInt, as negative values are invalid
	if clen := w.header.Get("Content-Length"); clen != "" {
		if cl, err := strconv.ParseUint(clen, 10, 63); err == nil {
			w.contentLen = int64(cl)
		} else {
			// emit a warning for malformed Content-Length and remove it
			logger := w.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Error("Malformed Content-Length", "value", clen)
			w.header.Del("Content-Length")
		}
	}
}

func (w *responseWriter) sniffContentType(p []byte) {
	// If no content type, apply sniffing algorithm to body.
	// We can't use `w.header.Get` here since if the Content-Type was set to nil, we shouldn't do sniffing.
	_, haveType := w.header["Content-Type"]

	// If the Content-Encoding was set and is non-blank, we shouldn't sniff the body.
	hasCE := w.header.Get("Content-Encoding") != ""
	if !hasCE && !haveType && len(p) > 0 {
		w.header.Set("Content-Type", http.DetectContentType(p))
	}
}

func (w *responseWriter) Write(p []byte) (int, error) {
	bodyAllowed := bodyAllowedForStatus(w.status)
	if !w.headerComplete {
		w.sniffContentType(p)
		w.WriteHeader(http.StatusOK)
		bodyAllowed = true
	}
	if !bodyAllowed {
		return 0, http.ErrBodyNotAllowed
	}

	if w.contentLenExceeded || (w.contentLen != 0 && int64(len(p)) > w.contentLen-w.numWritten) {
		w.contentLenExceeded = true
		return 0, http.ErrContentLength
	}

	if w.isHead {
		w.numWritten += int64(len(p))
		return len(p), nil
	}

	if !w.headerWritten && !w.str.writeAborted {
		// Buffer small responses.
		// This allows us to automatically set the Content-Length field.
		if len(w.smallResponseBuf)+len(p) < maxSmallResponseSize {
			w.smallResponseBuf = append(w.smallResponseBuf, p...)
			w.numWritten += int64(len(p))
			return len(p), nil
		}
	}
	n, err := w.doWrite(p)
	w.numWritten += int64(n)
	return n, err
}

func (w *responseWriter) doWrite(p []byte) (int, error) {
	work := w.str.conn.startQlogWork(w.str.qlogger, w.str.qlogParent)
	defer work.done()
	if !w.headerWritten {
		w.sniffContentType(w.smallResponseBuf)
		written, err := w.writeHeader(w.status)
		if written {
			w.headerWritten = true
		}
		if w.str.writeAborted {
			w.smallResponseBuf = nil
		}
		if err != nil {
			return 0, err
		}
	}

	if len(w.smallResponseBuf)+len(p) == 0 {
		return 0, nil
	}
	n, flushedSmall, err := w.str.writeDataFrame(work.recorder, w.smallResponseBuf, p, false)
	if flushedSmall || w.str.writeAborted {
		w.smallResponseBuf = nil
	}
	return n, err
}

func (w *responseWriter) writeHeader(status int) (bool, error) {
	work := w.str.conn.startQlogWork(w.str.qlogger, w.str.qlogParent)
	defer work.done()
	var headerFields []qlog.HeaderField // only used for qlog
	var headers bytes.Buffer
	enc := qpack.NewEncoder(&headers)
	if err := enc.WriteField(qpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)}); err != nil {
		return false, err
	}
	if work.recorder != nil {
		headerFields = append(headerFields, qlog.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
	}

	// Collect trailer declarations locally so informational 1xx or unaccepted
	// HEADERS writes never mutate w.trailers.
	declared := w.declaredTrailers()

	for k, v := range w.header {
		if _, excluded := declared[k]; excluded {
			continue
		}
		// Ignore "Trailer:" prefixed headers
		if strings.HasPrefix(k, http.TrailerPrefix) {
			continue
		}
		for index := range v {
			name := strings.ToLower(k)
			value := v[index]
			if err := enc.WriteField(qpack.HeaderField{Name: name, Value: value}); err != nil {
				return false, err
			}
			if work.recorder != nil {
				headerFields = append(headerFields, qlog.HeaderField{Name: name, Value: value})
			}
		}
	}

	buf := make([]byte, 0, frameHeaderLen+headers.Len())
	buf = (&headersFrame{Length: uint64(headers.Len())}).Append(buf)
	buf = append(buf, headers.Bytes()...)

	if work.recorder != nil {
		qlogCreatedHeadersFrame(work.recorder, w.str.StreamID(), len(buf), headers.Len(), headerFields)
	}

	n, err := w.str.writeUnframed(buf)
	if n == len(buf) {
		if status >= 200 {
			w.trailers = declared
		}
		return true, err
	}
	w.str.abortTimedOutFrame(err, n > 0)
	return false, err
}

type responseFinishDisposition uint8

const (
	responseFinishClose responseFinishDisposition = iota
	responseFinishReset
	responseFinishAborted
)

func (w *responseWriter) hasUnsentResponseData() bool {
	return !w.headerWritten || len(w.smallResponseBuf) > 0
}

// finishResponse flushes any remaining final headers, buffered body bytes, and
// pending trailers at normal handler return, returning the final send-side
// disposition for the server stream.
func (w *responseWriter) finishResponse() responseFinishDisposition {
	if w.str.writeAborted {
		return responseFinishAborted
	}
	// Response not written to the client yet, set Content-Length.
	if !w.headerWritten {
		if _, haveCL := w.header["Content-Length"]; !haveCL {
			w.header.Set("Content-Length", strconv.FormatInt(w.numWritten, 10))
		}
	}
	if err := w.FlushError(); err != nil {
		if w.logger != nil {
			w.logger.Debug("could not flush to stream", "error", err)
		}
		if w.str.writeAborted {
			return responseFinishAborted
		}
		if errors.Is(err, os.ErrDeadlineExceeded) && w.hasUnsentResponseData() {
			return responseFinishReset
		}
	}
	if err := w.flushTrailers(); err != nil {
		if w.str.writeAborted {
			return responseFinishAborted
		}
		if errors.Is(err, os.ErrDeadlineExceeded) && !w.trailerWritten {
			return responseFinishReset
		}
	}
	return responseFinishClose
}

func (w *responseWriter) FlushError() error {
	if !w.headerComplete {
		w.WriteHeader(http.StatusOK)
	}
	_, err := w.doWrite(nil)
	return err
}

func (w *responseWriter) flushTrailers() error {
	if w.trailerWritten {
		return nil
	}
	err := w.writeTrailers()
	if err != nil && w.logger != nil {
		w.logger.Debug("could not write trailers", "error", err)
	}
	return err
}

func (w *responseWriter) Flush() {
	if err := w.FlushError(); err != nil {
		if w.logger != nil {
			w.logger.Debug("could not flush to stream", "error", err)
		}
	}
}

// declaredTrailers parses valid trailer names from the current Trailer header.
func (w *responseWriter) declaredTrailers() map[string]struct{} {
	vals, ok := w.header["Trailer"]
	if !ok {
		return nil
	}
	var declared map[string]struct{}
	for _, val := range vals {
		for trailer := range strings.SplitSeq(val, ",") {
			// We need to convert to the canonical header key value here because this will be called when using
			// headers.Add or headers.Set.
			trailer = textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(trailer))
			if !httpguts.ValidTrailerHeader(trailer) {
				// Forbidden by RFC 9110, section 6.5.1.
				if w.logger != nil {
					w.logger.Debug("ignoring invalid trailer", slog.String("header", trailer))
				}
				continue
			}
			if declared == nil {
				declared = make(map[string]struct{})
			}
			declared[trailer] = struct{}{}
		}
	}
	return declared
}

// writeTrailers will write trailers to the stream if there are any.
func (w *responseWriter) writeTrailers() error {
	work := w.str.conn.startQlogWork(w.str.qlogger, w.str.qlogParent)
	defer work.done()

	var prefixedKeys []string
	for k := range w.header {
		if strings.HasPrefix(k, http.TrailerPrefix) {
			prefixedKeys = append(prefixedKeys, k)
		}
	}
	if len(w.trailers) == 0 && len(prefixedKeys) == 0 {
		return nil
	}

	trailers := make(http.Header, len(w.trailers)+len(prefixedKeys))
	// Merge announced trailers before Trailer:-prefixed entries in a fixed order
	// so neither form overwrites the other and nil/empty entries contribute no values.
	for trailer := range w.trailers {
		if vals := w.header[trailer]; len(vals) > 0 {
			trailers[trailer] = append(trailers[trailer], vals...)
		}
	}
	slices.Sort(prefixedKeys)
	for _, k := range prefixedKeys {
		name := textproto.CanonicalMIMEHeaderKey(strings.TrimPrefix(k, http.TrailerPrefix))
		if !httpguts.ValidTrailerHeader(name) {
			if w.logger != nil {
				w.logger.Debug("ignoring invalid trailer", slog.String("header", name))
			}
			continue
		}
		if vals := w.header[k]; len(vals) > 0 {
			trailers[name] = append(trailers[name], vals...)
		}
	}
	if len(trailers) == 0 {
		return nil
	}

	written, err := writeTrailers(w.str.datagramStream, trailers, w.str.StreamID(), work.recorder)
	if written {
		w.trailerWritten = true
	}
	return maybeReplaceError(err)
}

func (w *responseWriter) HTTPStream() *Stream {
	w.hijacked = true
	w.Flush()
	if w.conn != nil && w.conn.onAbruptTakeoverReceive != nil {
		if s, ok := w.str.datagramStream.(*stateTrackingStream); ok {
			s.observeRawReceiveDone(w.conn.onAbruptTakeoverReceive)
		}
	}
	return w.str
}

func (w *responseWriter) wasStreamHijacked() bool { return w.hijacked }

func (w *responseWriter) ReceivedSettings() <-chan struct{} {
	return w.conn.ReceivedSettings()
}

func (w *responseWriter) Settings() *Settings {
	return w.conn.Settings()
}

func (w *responseWriter) SetReadDeadline(deadline time.Time) error {
	return w.str.SetReadDeadline(deadline)
}

func (w *responseWriter) SetWriteDeadline(deadline time.Time) error {
	return w.str.SetWriteDeadline(deadline)
}

// copied from http2/http2.go
// bodyAllowedForStatus reports whether a given response status code
// permits a body. See RFC 2616, section 4.4.
func bodyAllowedForStatus(status int) bool {
	switch {
	case status >= 100 && status <= 199:
		return false
	case status == http.StatusNoContent:
		return false
	case status == http.StatusNotModified:
		return false
	}
	return true
}
