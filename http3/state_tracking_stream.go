package http3

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/internal/streamack"
)

const streamDatagramQueueLen = 32

// stateTrackingStream is an implementation of quic.Stream that delegates
// to an underlying stream
// it takes care of proxying send and receive errors onto an implementation of
// the errorSetter interface (intended to be occupied by a datagrammer)
// it is also responsible for clearing the stream based on its ID from its
// parent connection, this is done through the streamClearer interface when
// both the send and receive sides are closed
type stateTrackingStream struct {
	*quic.Stream

	sendDatagram func([]byte) error
	hasData      chan struct{}
	queue        [][]byte // TODO: use a ring buffer

	mx                   sync.Mutex
	sendErr              error
	recvErr              error
	rawReceiveObserved   bool
	framedReads          int
	rawEOFArrived        bool
	classifiedEOF        error
	cancelWhileFramedErr error

	clearer streamClearer
}

var _ datagramStream = &stateTrackingStream{}

type streamClearer interface {
	clearStream(quic.StreamID)
}

func newStateTrackingStream(s *quic.Stream, clearer streamClearer, sendDatagram func([]byte) error) *stateTrackingStream {
	t := &stateTrackingStream{
		Stream:       s,
		clearer:      clearer,
		sendDatagram: sendDatagram,
		hasData:      make(chan struct{}, 1),
	}

	context.AfterFunc(s.Context(), func() {
		t.closeSend(context.Cause(s.Context()))
	})

	return t
}

func (s *stateTrackingStream) closeSend(e error) {
	s.mx.Lock()
	defer s.mx.Unlock()

	// clear the stream the first time both the send
	// and receive are finished
	if s.sendErr == nil {
		if s.recvErr != nil {
			s.clearer.clearStream(s.StreamID())
		}
		s.sendErr = e
	}
}

func (s *stateTrackingStream) closeReceive(e error) {
	s.mx.Lock()
	defer s.mx.Unlock()

	// clear the stream the first time both the send
	// and receive are finished
	if s.recvErr == nil {
		if s.sendErr != nil {
			s.clearer.clearStream(s.StreamID())
		}
		s.recvErr = e
		// Wake all datagram receivers. Under mx, recvErr prevents both
		// a second close and further signals from enqueue or dequeue.
		close(s.hasData)
	}
}

func (s *stateTrackingStream) Close() error {
	s.closeSend(errors.New("write on closed stream"))
	return s.Stream.Close()
}

func (s *stateTrackingStream) CancelWrite(e quic.StreamErrorCode) {
	s.closeSend(&quic.StreamError{StreamID: s.StreamID(), ErrorCode: e})
	s.Stream.CancelWrite(e)
}

func (s *stateTrackingStream) Write(b []byte) (int, error) {
	n, err := s.Stream.Write(b)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.closeSend(err)
	}
	return n, err
}

func (s *stateTrackingStream) TryWriteAll(b []byte) error {
	err := s.Stream.TryWriteAll(b)
	if err != nil && !errors.Is(err, quic.ErrWouldBlock) {
		s.closeSend(err)
	}
	return err
}

func (s *stateTrackingStream) CancelRead(e quic.StreamErrorCode) {
	cancelErr := &quic.StreamError{StreamID: s.StreamID(), ErrorCode: e}
	s.mx.Lock()
	if s.framedReads > 0 {
		// Keep an active framed read responsible for classifying any
		// deferred FIN before releasing stream tracking; still unblock the
		// underlying QUIC read immediately.
		if s.cancelWhileFramedErr == nil {
			s.cancelWhileFramedErr = cancelErr
		}
		s.mx.Unlock()
		s.Stream.CancelRead(e)
		return
	}
	observed := s.rawReceiveObserved
	pending := s.rawEOFArrived
	if pending {
		s.rawEOFArrived = false
		if s.classifiedEOF == nil {
			s.classifiedEOF = io.EOF
		}
	}
	s.mx.Unlock()
	if observed {
		// For observed opt-in takeovers, ReceiveStream owns the authoritative
		// receive disposition (local CancelRead vs. abrupt closeForShutdown)
		// and invokes closeReceive via the registered callback. If an earlier
		// framed read returned without committing that one-shot EOF callback,
		// commit it now.
		if pending {
			s.closeReceive(io.EOF)
		}
		s.Stream.CancelRead(e)
		return
	}
	if pending {
		s.closeReceive(io.EOF)
	} else {
		s.closeReceive(cancelErr)
	}
	s.Stream.CancelRead(e)
}

func (s *stateTrackingStream) beginFramedRead() {
	s.mx.Lock()
	s.framedReads++
	s.mx.Unlock()
}

func (s *stateTrackingStream) endFramedRead(readErr error) {
	s.mx.Lock()
	s.framedReads--
	var commitErr error
	if s.framedReads == 0 {
		cancelErr := s.cancelWhileFramedErr
		s.cancelWhileFramedErr = nil
		if s.rawEOFArrived {
			switch {
			case readErr != nil && !errors.Is(readErr, os.ErrDeadlineExceeded):
				if errors.Is(readErr, io.EOF) {
					commitErr = io.EOF
				} else {
					commitErr = readErr
				}
			case cancelErr != nil:
				commitErr = io.EOF
			}
			if commitErr != nil {
				s.rawEOFArrived = false
				if s.classifiedEOF == nil {
					s.classifiedEOF = commitErr
				}
			}
		} else if cancelErr != nil && !s.rawReceiveObserved && s.recvErr == nil {
			// Ordinary stream was cancelled during a framed read that exited
			// without consuming FIN. Retire receive tracking now.
			commitErr = cancelErr
		}
	}
	s.mx.Unlock()
	if commitErr != nil {
		s.closeReceive(commitErr)
	}
}

func (s *stateTrackingStream) Read(b []byte) (int, error) {
	n, err := s.Stream.Read(b)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.finishReceive(err)
	}
	return n, err
}

// readDeferringEOF reads from the underlying stream without retiring receive
// tracking on io.EOF, allowing the HTTP/3 framing layer to classify a truncated
// frame (and close the connection with H3_FRAME_ERROR) before clearStream can
// trigger graceful GOAWAY shutdown or opt-in server drain with H3_NO_ERROR.
func (s *stateTrackingStream) readDeferringEOF(b []byte) (int, error) {
	n, err := s.Stream.Read(b)
	if err == io.EOF {
		s.mx.Lock()
		if !s.rawReceiveObserved && s.recvErr == nil {
			s.rawEOFArrived = true
		}
		s.mx.Unlock()
	} else if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.finishReceive(err)
	}
	return n, err
}

func (s *stateTrackingStream) finishReceive(err error) {
	s.mx.Lock()
	if !s.rawReceiveObserved {
		s.rawEOFArrived = false
		if s.classifiedEOF == nil {
			s.classifiedEOF = err
		}
		s.mx.Unlock()
		s.closeReceive(err)
		return
	}
	if s.classifiedEOF == nil {
		s.classifiedEOF = err
	}
	arrived := s.rawEOFArrived
	if arrived {
		s.rawEOFArrived = false
		err = s.classifiedEOF
	}
	s.mx.Unlock()
	if arrived {
		s.closeReceive(err)
	}
}

func (s *stateTrackingStream) SendDatagram(b []byte) error {
	s.mx.Lock()
	sendErr := s.sendErr
	s.mx.Unlock()
	if sendErr != nil {
		return sendErr
	}
	// The context can close before the asynchronous closeSend callback runs.
	if err := context.Cause(s.Context()); err != nil {
		return err
	}

	return s.sendDatagram(b)
}

func (s *stateTrackingStream) signalHasDatagram() {
	select {
	case s.hasData <- struct{}{}:
	default:
	}
}

func (s *stateTrackingStream) enqueueDatagram(data []byte) {
	s.mx.Lock()
	defer s.mx.Unlock()

	if s.recvErr != nil {
		return
	}
	if len(s.queue) >= streamDatagramQueueLen {
		return
	}
	s.queue = append(s.queue, data)
	s.signalHasDatagram()
}

func (s *stateTrackingStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
start:
	s.mx.Lock()
	if len(s.queue) > 0 {
		data := s.queue[0]
		s.queue[0] = nil
		s.queue = s.queue[1:]
		// Arrivals can share one notification. Wake another receiver if
		// data remains, unless closeReceive already woke everyone.
		if len(s.queue) > 0 && s.recvErr == nil {
			s.signalHasDatagram()
		}
		s.mx.Unlock()
		return data, nil
	}
	if receiveErr := s.recvErr; receiveErr != nil {
		s.mx.Unlock()
		return nil, receiveErr
	}
	s.mx.Unlock()

	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-s.hasData:
	}
	goto start
}

func (s *stateTrackingStream) QUICStream() *quic.Stream {
	return s.Stream
}

// observeRawReceiveDone registers a one-shot ReceiveStream completion callback
// on stream takeover so callers reading EOF or calling CancelRead directly on
// QUICStream() still release rawConn stream tracking exactly once.
// On abrupt connection shutdown (ReceiveStream.closeForShutdown), onAbrupt is
// invoked before closeReceive so drain tracking fails closed.
func (s *stateTrackingStream) observeRawReceiveDone(onAbrupt func(error)) {
	s.mx.Lock()
	if s.recvErr != nil || s.rawReceiveObserved {
		s.mx.Unlock()
		return
	}
	s.rawReceiveObserved = true
	s.mx.Unlock()
	streamack.NotifyReceiveDone(s.Stream, func(err error, abrupt bool) {
		if abrupt && onAbrupt != nil {
			onAbrupt(err)
		}
		if err == nil {
			err = io.EOF
		}
		if !abrupt && err == io.EOF {
			s.mx.Lock()
			if s.classifiedEOF != nil {
				err = s.classifiedEOF
			} else if s.framedReads > 0 {
				s.rawEOFArrived = true
				s.mx.Unlock()
				return
			}
			s.mx.Unlock()
		}
		s.closeReceive(err)
	})
}
