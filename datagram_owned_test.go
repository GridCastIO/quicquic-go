package quic

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

func newOwnedDatagramTestConn() *Conn {
	c := &Conn{peerParams: &wire.TransportParameters{MaxDatagramFrameSize: 65535}, version: protocol.Version1, config: &Config{EnableDatagrams: true}}
	c.datagramQueue = newDatagramQueue(func() {}, utils.DefaultLogger)
	c.setPeerDatagramLimit(65535)
	c.maxPayloadSizeEstimate.Store(1192)
	return c
}

func TestSendDatagramOwnedContextTransferAndCopying(t *testing.T) {
	for _, ordinary := range []bool{false, true} {
		c := newOwnedDatagramTestConn()
		payload := []byte("one independent record")
		var err error
		if ordinary {
			err = c.SendDatagramContext(t.Context(), payload)
		} else {
			err = c.SendDatagramOwnedContextV1(t.Context(), payload)
		}
		if err != nil {
			t.Fatalf("admission: got %v, want nil", err)
		}
		frame := c.datagramQueue.Peek()
		if frame == nil || !bytes.Equal(frame.Data, payload) {
			t.Fatal("payload: got missing or changed record, want original bytes")
		}
		if ordinary {
			payload[0] = 'X'
			if frame.Data[0] != 'o' {
				t.Fatal("copying admission: got caller mutation, want isolated payload")
			}
		} else if &frame.Data[0] != &payload[0] {
			t.Fatal("owned admission: got copied allocation, want transferred allocation")
		}
	}
	c := newOwnedDatagramTestConn()
	if err := c.SendDatagramOwnedContextV1(t.Context(), nil); err != nil {
		t.Fatalf("empty admission: got %v, want nil", err)
	}
	c = newOwnedDatagramTestConn()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.SendDatagramOwnedContextV1(ctx, make([]byte, 65536)); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled validation: got %v, want canceled", err)
	}
	if c.datagramQueue.Peek() != nil {
		t.Fatal("canceled admission: got queued frame, want none")
	}
}

func TestSendDatagramOwnedContextBlockedCancellationAndSeal(t *testing.T) {
	for _, stop := range []string{"cancel", "deadline", "seal"} {
		seal := stop == "seal"
		synctest.Test(t, func(t *testing.T) {
			c := newOwnedDatagramTestConn()
			for range maxDatagramSendQueueLen {
				if err := c.SendDatagramOwnedContextV1(context.Background(), []byte("queued")); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- c.SendDatagramOwnedContextV1(ctx, []byte("must not commit")) }()
			synctest.Wait()
			if seal {
				c.SealDatagramAdmissionV1(nil)
				c.SealDatagramAdmissionV1(nil)
				c.datagramQueue.CloseWithError(errors.New("later connection error"))
			} else if stop == "cancel" {
				cancel()
			} else {
				time.Sleep(5 * time.Millisecond)
			}
			synctest.Wait()
			err := <-done
			if seal && !errors.Is(err, net.ErrClosed) {
				t.Fatalf("sealed wait: got %v, want closed", err)
			}
			want := context.Canceled
			if stop == "deadline" {
				want = context.DeadlineExceeded
			}
			if !seal && !errors.Is(err, want) {
				t.Fatalf("canceled wait: got %v, want %v", err, want)
			}
			if c.datagramQueue.sendQueue.Len() != maxDatagramSendQueueLen {
				t.Fatalf("failed admission queue: got %d, want %d", c.datagramQueue.sendQueue.Len(), maxDatagramSendQueueLen)
			}
			if seal {
				c.datagramQueue.Pop()
				if err := c.SendDatagramOwnedContextV1(context.Background(), nil); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("admission after seal with capacity: got %v, want closed", err)
				}
			}
		})
	}
}

func TestSealDatagramAdmissionFence(t *testing.T) {
	c := newOwnedDatagramTestConn()
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		wg.Go(func() { results <- c.SendDatagramOwnedContextV1(t.Context(), []byte("racing")) })
	}
	c.SealDatagramAdmissionV1(nil)
	c.datagramQueue.sendMx.Lock()
	before := c.datagramQueue.sendQueue.Len()
	c.datagramQueue.sendMx.Unlock()
	wg.Wait()
	for range 8 {
		if err := <-results; err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("racing admission: got %v, want nil or closed", err)
		}
	}
	if err := c.SendDatagramOwnedContextV1(t.Context(), []byte("after")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("post-seal admission: got %v, want closed", err)
	}
	c.datagramQueue.sendMx.Lock()
	got := c.datagramQueue.sendQueue.Len()
	c.datagramQueue.sendMx.Unlock()
	if got != before {
		t.Fatalf("post-seal queue: got %d, want %d", got, before)
	}
}

func TestSealDatagramAdmissionWithoutQueue(t *testing.T) {
	c := new(Conn)
	c.SealDatagramAdmissionV1(nil)
	c.SealDatagramAdmissionV1(nil)
}

func TestSealDatagramAdmissionPreservesReason(t *testing.T) {
	c := newOwnedDatagramTestConn()
	reason := errors.New("owner sealed")
	c.SealDatagramAdmissionV1(reason)
	c.SealDatagramAdmissionV1(errors.New("later owner"))
	c.datagramQueue.CloseWithError(errors.New("later connection"))
	if err := c.SendDatagramOwnedContextV1(t.Context(), []byte("late")); err != reason {
		t.Fatalf("sealed cause: got %v, want %v", err, reason)
	}
}

func TestSealDatagramAdmissionDisabledSupport(t *testing.T) {
	send := newOwnedDatagramTestConn()
	send.setPeerDatagramLimit(0)
	send.SealDatagramAdmissionV1(nil)
	if err := send.SendDatagramOwnedContextV1(t.Context(), []byte("disabled")); err == nil || err.Error() != "datagram support disabled" {
		t.Fatalf("disabled send: got %v, want datagram support disabled", err)
	}
	send.datagramQueue.CloseWithError(errors.New("later close"))

	receive := newOwnedDatagramTestConn()
	receive.config.EnableDatagrams = false
	receive.SealDatagramAdmissionV1(nil)
	if payload, err := receive.ReceiveDatagram(t.Context()); payload != nil || err == nil || err.Error() != "datagram support disabled" {
		t.Fatalf("disabled receive: got %q/%v, want nil/datagram support disabled", payload, err)
	}
	receive.datagramQueue.CloseWithError(errors.New("later close"))
}

func TestSealDatagramAdmissionReceiveDraining(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newOwnedDatagramTestConn()
		reason := errors.New("owner sealed")
		type result struct {
			payload []byte
			err     error
		}
		done := make(chan result, 1)
		go func() {
			payload, err := c.ReceiveDatagram(context.Background())
			done <- result{payload, err}
		}()
		synctest.Wait()
		c.SealDatagramAdmissionV1(reason)
		synctest.Wait()
		got := <-done
		if got.payload != nil || got.err != reason {
			t.Fatalf("blocked receive: got %q/%v, want nil/%v", got.payload, got.err, reason)
		}
		c.datagramQueue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("after seal")})
		if payload, err := c.ReceiveDatagram(t.Context()); string(payload) != "after seal" || err != nil {
			t.Fatalf("later receive: got %q/%v, want after seal/nil", payload, err)
		}
		if payload, err := c.ReceiveDatagram(t.Context()); payload != nil || err != reason {
			t.Fatalf("empty receive: got %q/%v, want nil/%v", payload, err, reason)
		}
	})

	c := newOwnedDatagramTestConn()
	c.datagramQueue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("before seal")})
	c.SealDatagramAdmissionV1(nil)
	if payload, err := c.ReceiveDatagram(t.Context()); string(payload) != "before seal" || err != nil {
		t.Fatalf("queued receive: got %q/%v, want before seal/nil", payload, err)
	}
}

func TestSealDatagramAdmissionConcurrentConnectionClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newOwnedDatagramTestConn()
		for range maxDatagramSendQueueLen {
			if err := c.SendDatagramOwnedContextV1(t.Context(), []byte("queued")); err != nil {
				t.Fatal(err)
			}
		}
		blocked := make(chan error, 1)
		go func() { blocked <- c.SendDatagramOwnedContextV1(context.Background(), []byte("blocked")) }()
		synctest.Wait()
		sealReason, closeReason := errors.New("owner sealed"), errors.New("connection closed")
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() { <-start; c.SealDatagramAdmissionV1(sealReason) })
		wg.Go(func() { <-start; c.datagramQueue.CloseWithError(closeReason) })
		close(start)
		wg.Wait()
		synctest.Wait()
		winner := <-blocked
		if winner != sealReason && winner != closeReason {
			t.Fatalf("concurrent cause: got %v, want %v or %v", winner, sealReason, closeReason)
		}
		if got := c.datagramQueue.sendQueue.Len(); got != maxDatagramSendQueueLen {
			t.Fatalf("blocked admission: got queue length %d, want %d", got, maxDatagramSendQueueLen)
		}
		c.SealDatagramAdmissionV1(errors.New("later seal"))
		c.datagramQueue.CloseWithError(errors.New("later close"))
		if err := c.SendDatagramOwnedContextV1(t.Context(), nil); err != winner {
			t.Fatalf("later admission cause: got %v, want %v", err, winner)
		}
	})
}

func TestSealAndDiscardUnsentDatagramsV1(t *testing.T) {
	t.Run("discards queued frames wakes blocked sender with distinct sentinel and notifies packer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			hasDataCalls := 0
			c := newOwnedDatagramTestConn()
			c.datagramQueue = newDatagramQueue(func() { hasDataCalls++ }, utils.DefaultLogger)
			c.setPeerDatagramLimit(65535)

			for range maxDatagramSendQueueLen {
				if err := c.SendDatagramOwnedContextV1(context.Background(), []byte("queued")); err != nil {
					t.Fatal(err)
				}
			}
			beforeHasData := hasDataCalls

			blocked := make(chan error, 1)
			go func() {
				blocked <- c.SendDatagram([]byte("blocked"))
			}()
			synctest.Wait()

			dropped := c.SealAndDiscardUnsentDatagramsV1(nil)
			if dropped != maxDatagramSendQueueLen {
				t.Fatalf("dropped frames: got %d, want %d", dropped, maxDatagramSendQueueLen)
			}
			if hasDataCalls <= beforeHasData {
				t.Fatalf("hasData after discard: got %d, want > %d", hasDataCalls, beforeHasData)
			}
			if got := c.datagramQueue.Peek(); got != nil {
				t.Fatalf("peek after discard: got %v, want nil", got)
			}
			if got := c.datagramQueue.sendDrops.Load(); got != maxDatagramSendQueueLen {
				t.Fatalf("sendDrops: got %d, want %d", got, maxDatagramSendQueueLen)
			}

			err := <-blocked
			if !errors.Is(err, ErrDatagramAdmissionSealedV1) {
				t.Fatalf("blocked sender: got %v, want ErrDatagramAdmissionSealedV1", err)
			}
			if errors.Is(err, net.ErrClosed) {
				t.Fatalf("sentinel must be distinct from net.ErrClosed: got %v", err)
			}
			if err := c.SendDatagram([]byte("after")); !errors.Is(err, ErrDatagramAdmissionSealedV1) {
				t.Fatalf("post-seal send: got %v, want ErrDatagramAdmissionSealedV1", err)
			}
			if again := c.SealAndDiscardUnsentDatagramsV1(nil); again != 0 {
				t.Fatalf("second discard: got %d, want 0", again)
			}
		})
	})

	t.Run("preserves genuine transport close error while still discarding queued frames", func(t *testing.T) {
		c := newOwnedDatagramTestConn()
		for range 4 {
			if err := c.SendDatagramOwnedContextV1(t.Context(), []byte("queued")); err != nil {
				t.Fatal(err)
			}
		}
		transportErr := errors.New("genuine transport failure")
		c.datagramQueue.CloseWithError(transportErr)

		dropped := c.SealAndDiscardUnsentDatagramsV1(nil)
		if dropped != 4 {
			t.Fatalf("dropped after transport close: got %d, want 4", dropped)
		}
		if got := c.datagramQueue.Peek(); got != nil {
			t.Fatalf("peek after discard: got %v, want nil", got)
		}
		if err := c.SendDatagram([]byte("after")); !errors.Is(err, transportErr) {
			t.Fatalf("first cause must remain transport error: got %v, want %v", err, transportErr)
		}
	})

	t.Run("discards queued frames after earlier SealDatagramAdmissionV1 while preserving first cause", func(t *testing.T) {
		c := newOwnedDatagramTestConn()
		for range 3 {
			if err := c.SendDatagramOwnedContextV1(t.Context(), []byte("queued")); err != nil {
				t.Fatal(err)
			}
		}
		priorReason := errors.New("prior seal")
		c.SealDatagramAdmissionV1(priorReason)
		if got := c.datagramQueue.sendQueue.Len(); got != 3 {
			t.Fatalf("queue after SealDatagramAdmissionV1: got %d, want 3", got)
		}

		dropped := c.SealAndDiscardUnsentDatagramsV1(nil)
		if dropped != 3 {
			t.Fatalf("dropped after prior seal: got %d, want 3", dropped)
		}
		if err := c.SendDatagram([]byte("after")); err != priorReason {
			t.Fatalf("first seal cause: got %v, want %v", err, priorReason)
		}
	})

	t.Run("pop and dropUnfit remain safe after concurrent discard", func(t *testing.T) {
		c := newOwnedDatagramTestConn()
		if err := c.SendDatagramOwnedContextV1(t.Context(), []byte("in-flight")); err != nil {
			t.Fatal(err)
		}
		peeked := c.datagramQueue.Peek()
		if peeked == nil || string(peeked.Data) != "in-flight" {
			t.Fatalf("peeked frame: got %v, want in-flight", peeked)
		}
		if dropped := c.SealAndDiscardUnsentDatagramsV1(nil); dropped != 1 {
			t.Fatalf("dropped: got %d, want 1", dropped)
		}
		// Must not panic or double-count sendDrops when packer finishes the peeked frame.
		c.datagramQueue.Pop()
		c.datagramQueue.dropUnfit()
		if got := c.datagramQueue.sendDrops.Load(); got != 1 {
			t.Fatalf("sendDrops after Pop/dropUnfit: got %d, want 1", got)
		}
		if string(peeked.Data) != "in-flight" {
			t.Fatalf("peeked payload mutated: got %q, want in-flight", peeked.Data)
		}
	})

	t.Run("absent queue is harmless no-op and receive draining remains available", func(t *testing.T) {
		emptyConn := new(Conn)
		if dropped := emptyConn.SealAndDiscardUnsentDatagramsV1(nil); dropped != 0 {
			t.Fatalf("nil queue drop count: got %d, want 0", dropped)
		}

		c := newOwnedDatagramTestConn()
		c.datagramQueue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("queued-rx")})
		c.SealAndDiscardUnsentDatagramsV1(nil)
		payload, err := c.ReceiveDatagram(t.Context())
		if err != nil || string(payload) != "queued-rx" {
			t.Fatalf("queued receive: got %q/%v, want queued-rx/nil", payload, err)
		}
		payload, err = c.ReceiveDatagram(t.Context())
		if payload != nil || !errors.Is(err, ErrDatagramAdmissionSealedV1) {
			t.Fatalf("empty receive after seal: got %q/%v, want nil/ErrDatagramAdmissionSealedV1", payload, err)
		}
	})

	t.Run("wakes parked empty receiver and drains later inbound payload under first cause", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newOwnedDatagramTestConn()
			type rxResult struct {
				payload []byte
				err     error
			}
			rxDone := make(chan rxResult, 1)
			go func() {
				p, err := c.ReceiveDatagram(context.Background())
				rxDone <- rxResult{payload: p, err: err}
			}()
			synctest.Wait()

			c.SealAndDiscardUnsentDatagramsV1(nil)
			synctest.Wait()

			got := <-rxDone
			if got.payload != nil || !errors.Is(got.err, ErrDatagramAdmissionSealedV1) {
				t.Fatalf("parked empty receive: got %q/%v, want nil/ErrDatagramAdmissionSealedV1", got.payload, got.err)
			}

			c.datagramQueue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("late-inbound")})
			payload, err := c.ReceiveDatagram(context.Background())
			if err != nil || string(payload) != "late-inbound" {
				t.Fatalf("late inbound receive: got %q/%v, want late-inbound/nil", payload, err)
			}
			payload, err = c.ReceiveDatagram(context.Background())
			if payload != nil || !errors.Is(err, ErrDatagramAdmissionSealedV1) {
				t.Fatalf("subsequent empty receive: got %q/%v, want nil/ErrDatagramAdmissionSealedV1", payload, err)
			}
		})
	})

	t.Run("post-seal pre-admission precedence preserves canceled context and oversized error", func(t *testing.T) {
		c := newOwnedDatagramTestConn()
		c.SealAndDiscardUnsentDatagramsV1(nil)

		// Valid payload reaches queue check and observes first seal cause.
		if err := c.SendDatagram([]byte("valid")); !errors.Is(err, ErrDatagramAdmissionSealedV1) {
			t.Fatalf("valid post-seal send: got %v, want ErrDatagramAdmissionSealedV1", err)
		}

		// Oversized payload fails size validation before queue admission check.
		var tooLarge *DatagramTooLargeError
		if err := c.SendDatagram(make([]byte, 2000)); !errors.As(err, &tooLarge) {
			t.Fatalf("oversized post-seal send: got %v, want *DatagramTooLargeError", err)
		}

		// Already-canceled context fails before payload validation and queue check.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := c.SendDatagramContext(ctx, []byte("canceled")); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled post-seal send: got %v, want context.Canceled", err)
		}
	})
}
