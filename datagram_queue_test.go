package quic

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDatagramQueuePeekAndPop(t *testing.T) {
	var queued []struct{}
	queue := newDatagramQueue(func() { queued = append(queued, struct{}{}) }, utils.DefaultLogger)
	require.Nil(t, queue.Peek())
	require.Empty(t, queued)
	require.NoError(t, queue.Add(&wire.DatagramFrame{Data: []byte("foo")}))
	require.Len(t, queued, 1)
	require.Equal(t, &wire.DatagramFrame{Data: []byte("foo")}, queue.Peek())
	// calling peek again returns the same datagram
	require.Equal(t, &wire.DatagramFrame{Data: []byte("foo")}, queue.Peek())
	queue.Pop()
	require.Nil(t, queue.Peek())
}

func TestDatagramQueueSendQueueLength(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := newDatagramQueue(func() {}, utils.DefaultLogger)

		for range maxDatagramSendQueueLen {
			require.NoError(t, queue.Add(&wire.DatagramFrame{Data: []byte{0}}))
		}
		errChan := make(chan error, 1)
		go func() { errChan <- queue.Add(&wire.DatagramFrame{Data: []byte("foobar")}) }()

		synctest.Wait()

		select {
		case <-errChan:
			t.Fatal("expected to not receive error")
		default:
		}

		// peeking doesn't remove the datagram from the queue...
		require.NotNil(t, queue.Peek())
		synctest.Wait()
		select {
		case <-errChan:
			t.Fatal("expected to not receive error")
		default:
		}

		// ...but popping does
		queue.Pop()
		synctest.Wait()
		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("timeout")
		}
		// pop all the remaining datagrams
		for range maxDatagramSendQueueLen - 1 {
			queue.Pop()
		}
		f := queue.Peek()
		require.NotNil(t, f)
		require.Equal(t, &wire.DatagramFrame{Data: []byte("foobar")}, f)
	})
}

func TestDatagramQueueReceive(t *testing.T) {
	queue := newDatagramQueue(func() {}, utils.DefaultLogger)

	// receive frames that were received earlier
	queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("foo")})
	queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("bar")})
	data, err := queue.Receive(context.Background())
	require.NoError(t, err)
	require.Equal(t, []byte("foo"), data)
	data, err = queue.Receive(context.Background())
	require.NoError(t, err)
	require.Equal(t, []byte("bar"), data)
}

func TestDatagramReceiveOverflowNoAllocation(t *testing.T) {
	logger := utils.DefaultLogger.WithPrefix("overflow")
	logger.SetLogLevel(utils.LogLevelNothing)
	queue := newDatagramQueue(func() {}, logger)
	frame := &wire.DatagramFrame{Data: make([]byte, 1071)}
	for range maxDatagramRcvQueueLen {
		queue.HandleDatagramFrame(frame)
	}
	require.Zero(t, testing.AllocsPerRun(100, func() {
		queue.HandleDatagramFrame(frame)
	}))
}

func TestDatagramReceiveOverflowFIFO(t *testing.T) {
	queue := newDatagramQueue(func() {}, utils.DefaultLogger)
	for i := range maxDatagramRcvQueueLen + 1 {
		queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{byte(i)}})
	}
	// Overflow drops new data; admitted payloads retain FIFO order.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for i := range maxDatagramRcvQueueLen {
		data, err := queue.Receive(ctx)
		require.NoError(t, err)
		require.Equal(t, []byte{byte(i)}, data)
	}
	require.Empty(t, queue.rcvQueue)
	require.Zero(t, queue.receiveQueueLen())
	canceled, stop := context.WithCancel(ctx)
	stop()
	_, err := queue.Receive(canceled)
	require.ErrorIs(t, err, context.Canceled)
	// Admission resumes after draining, including an empty datagram.
	queue.HandleDatagramFrame(&wire.DatagramFrame{})
	data, err := queue.Receive(ctx)
	require.NoError(t, err)
	require.Empty(t, data)
}

// The queue admits a fixed 1,024 payloads and counts each one it refuses.
func TestDatagramReceiveOverflowCount(t *testing.T) {
	const depth, refused = 1024, 37
	require.Equal(t, depth, maxDatagramRcvQueueLen)
	queue := newDatagramQueue(func() {}, utils.DefaultLogger)
	for i := range depth + refused {
		queue.HandleDatagramFrame(&wire.DatagramFrame{Data: binary.BigEndian.AppendUint16(nil, uint16(i))})
	}
	require.EqualValues(t, refused, queue.receiveDrops())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for i := range depth {
		data, err := queue.Receive(ctx)
		require.NoError(t, err)
		require.Equal(t, binary.BigEndian.AppendUint16(nil, uint16(i)), data)
	}
	require.Empty(t, queue.rcvQueue)
	require.Zero(t, queue.receiveQueueLen())
	cancel()
	_, err := queue.Receive(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.EqualValues(t, refused, queue.receiveDrops())
}

// Payloads discarded when the receive phase opens are not full-queue discards.
func TestDatagramReceiveDropsExcludeInvalidation(t *testing.T) {
	queue := newDatagramQueue(func() {}, utils.DefaultLogger)
	for range maxDatagramRcvQueueLen + 2 {
		queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("x")})
	}
	require.EqualValues(t, 2, queue.receiveDrops())
	queue.invalidateReceived()
	require.EqualValues(t, 2, queue.receiveDrops())
	require.Empty(t, queue.rcvQueue)
	require.Zero(t, queue.receiveQueueLen())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := queue.Receive(ctx)
	require.ErrorIs(t, err, context.Canceled, "invalidation empties the queue")
	// The emptied queue admits a full queue again, and counts only what follows.
	for range maxDatagramRcvQueueLen + 1 {
		queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("y")})
	}
	require.EqualValues(t, 3, queue.receiveDrops())
}

// Once delivered, a payload is no longer referenced by the queue's storage, so
// a drained queue pins no payload memory. The check reads the storage itself
// rather than waiting on the garbage collector.
func TestDatagramReceiveReleasesDelivered(t *testing.T) {
	queue := newDatagramQueue(func() {}, utils.DefaultLogger)
	const n = 5
	for i := range n {
		queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{byte(i)}})
	}
	storage := queue.rcvQueue // shares the backing array the queue reslices
	require.Len(t, storage, n)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for i := range n {
		data, err := queue.Receive(ctx)
		require.NoError(t, err)
		require.Equal(t, []byte{byte(i)}, data)
		require.Nil(t, storage[i], "delivered slot %d still references its payload", i)
		for j := i + 1; j < n; j++ {
			require.Equal(t, []byte{byte(j)}, storage[j], "undelivered slot %d", j)
		}
	}
}

func TestDatagramReceivePayloadOwnership(t *testing.T) {
	queue := newDatagramQueue(func() {}, utils.DefaultLogger)
	input := bytes.Repeat([]byte{'a'}, 1071)
	frame := &wire.DatagramFrame{Data: input}
	queue.HandleDatagramFrame(frame)
	for i := range input {
		input[i] = 'b'
	}
	first, err := queue.Receive(context.Background())
	require.NoError(t, err)
	require.Equal(t, bytes.Repeat([]byte{'a'}, 1071), first)
	queue.HandleDatagramFrame(frame)
	second, err := queue.Receive(context.Background())
	require.NoError(t, err)
	require.Equal(t, bytes.Repeat([]byte{'b'}, 1071), second)
	second[0] = 'c'
	require.Equal(t, bytes.Repeat([]byte{'a'}, 1071), first)
	require.Equal(t, byte('b'), input[0])
}

func TestDatagramReceiveConcurrentProducerDrainer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := newDatagramQueue(func() {}, utils.DefaultLogger)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		go func() {
			for i := range maxDatagramRcvQueueLen {
				queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{byte(i)}})
			}
		}()
		for i := range maxDatagramRcvQueueLen {
			data, err := queue.Receive(ctx)
			require.NoError(t, err)
			require.Equal(t, []byte{byte(i)}, data)
		}
	})
}

func TestDatagramReceiveRefillDrain(t *testing.T) {
	queue := newDatagramQueue(func() {}, utils.DefaultLogger)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for cycle := range 16 {
		for i := range maxDatagramRcvQueueLen {
			queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{byte(cycle), byte(i)}})
		}
		// Leave most entries queued, then refill past the admission limit.
		const drained = 17
		for i := range drained {
			data, err := queue.Receive(ctx)
			require.NoError(t, err)
			require.Equal(t, []byte{byte(cycle), byte(i)}, data)
		}
		for i := range drained + 1 {
			queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{byte(cycle), byte(maxDatagramRcvQueueLen + i)}})
		}
		for i := drained; i < maxDatagramRcvQueueLen+drained; i++ {
			data, err := queue.Receive(ctx)
			require.NoError(t, err)
			require.Equal(t, []byte{byte(cycle), byte(i)}, data)
		}
		require.Empty(t, queue.rcvQueue)
		require.Zero(t, queue.receiveQueueLen())
	}
}

func TestDatagramQueueReceiveBlocking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := newDatagramQueue(func() {}, utils.DefaultLogger)

		// block until a new frame is received
		type result struct {
			data []byte
			err  error
		}
		resultChan := make(chan result, 1)
		go func() {
			data, err := queue.Receive(context.Background())
			resultChan <- result{data, err}
		}()

		synctest.Wait()

		select {
		case <-resultChan:
			t.Fatal("expected to not receive result")
		default:
		}
		queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("foobar")})
		synctest.Wait()
		select {
		case result := <-resultChan:
			require.NoError(t, result.err)
			require.Equal(t, []byte("foobar"), result.data)
		default:
			t.Fatal("should have received a datagram frame")
		}

		// unblock when the context is canceled
		ctx, cancel := context.WithCancel(context.Background())
		errChan := make(chan error, 1)
		go func() {
			_, err := queue.Receive(ctx)
			errChan <- err
		}()

		synctest.Wait()
		select {
		case <-errChan:
			t.Fatal("expected to not receive error")
		default:
		}

		cancel()
		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, context.Canceled)
		default:
			t.Fatal("should have received a context canceled error")
		}
	})
}

func TestDatagramQueueClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := newDatagramQueue(func() {}, utils.DefaultLogger)

		for range maxDatagramSendQueueLen {
			require.NoError(t, queue.Add(&wire.DatagramFrame{Data: []byte{0}}))
		}
		errChan1 := make(chan error, 1)
		go func() { errChan1 <- queue.Add(&wire.DatagramFrame{Data: []byte("foobar")}) }()
		errChan2 := make(chan error, 1)
		go func() {
			_, err := queue.Receive(context.Background())
			errChan2 <- err
		}()

		queue.CloseWithError(assert.AnError)
		synctest.Wait()

		select {
		case err := <-errChan1:
			require.ErrorIs(t, err, assert.AnError)
		default:
			t.Fatal("should have received an error")
		}

		select {
		case err := <-errChan2:
			require.ErrorIs(t, err, assert.AnError)
		default:
			t.Fatal("should have received an error")
		}
	})
}

func TestDatagramQueueAddAfterClose(t *testing.T) {
	for _, tc := range []struct {
		name  string
		depth int
	}{
		{name: "empty", depth: 0},
		{name: "partly occupied", depth: maxDatagramSendQueueLen - 1},
		{name: "full", depth: maxDatagramSendQueueLen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var notifications int
			queue := newDatagramQueue(func() { notifications++ }, utils.DefaultLogger)
			for range tc.depth {
				require.NoError(t, queue.Add(&wire.DatagramFrame{Data: []byte("queued")}))
			}
			queue.CloseWithError(assert.AnError)

			err := queue.Add(&wire.DatagramFrame{Data: []byte("late")})
			require.Error(t, err)
			require.Same(t, assert.AnError, err)
			require.Equal(t, tc.depth, notifications)
			for range tc.depth {
				require.Equal(t, []byte("queued"), queue.Peek().Data)
				queue.Pop()
			}
			require.Nil(t, queue.Peek())
		})
	}
}

func TestDatagramQueueBlockedAddAroundClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var notifications int
		queue := newDatagramQueue(func() { notifications++ }, utils.DefaultLogger)
		for range maxDatagramSendQueueLen {
			require.NoError(t, queue.Add(&wire.DatagramFrame{Data: []byte("queued")}))
		}
		result := make(chan error, 1)
		go func() { result <- queue.Add(&wire.DatagramFrame{Data: []byte("late")}) }()
		synctest.Wait()

		// Publish capacity and closure before Add can retry admission. Either
		// wakeup may win its select; both must reject the new frame.
		queue.sendMx.Lock()
		_ = queue.sendQueue.PopFront()
		queue.sent <- struct{}{}
		queue.CloseWithError(assert.AnError)
		queue.sendMx.Unlock()
		synctest.Wait()

		err := <-result
		require.Error(t, err)
		require.Same(t, assert.AnError, err)
		require.Equal(t, maxDatagramSendQueueLen, notifications)
		for range maxDatagramSendQueueLen - 1 {
			require.Equal(t, []byte("queued"), queue.Peek().Data)
			queue.Pop()
		}
		require.Nil(t, queue.Peek())
	})
}

// receiveQueueLen mirrors the number of received payloads awaiting Receive
// after every push, pop and clear, so handlePacket can read it without the
// queue's mutex.
func TestDatagramQueueReceiveLenMirrorsQueue(t *testing.T) {
	queue := newDatagramQueue(func() {}, utils.DefaultLogger)
	require.Zero(t, queue.receiveQueueLen())

	for i := range 3 {
		queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{byte(i)}})
		require.Equal(t, i+1, queue.receiveQueueLen())
	}
	// A payload refused by a full queue is not mirrored.
	for range maxDatagramRcvQueueLen - 3 {
		queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("x")})
	}
	queue.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte("overflow")})
	require.Equal(t, maxDatagramRcvQueueLen, queue.receiveQueueLen())

	_, err := queue.Receive(context.Background())
	require.NoError(t, err)
	require.Equal(t, maxDatagramRcvQueueLen-1, queue.receiveQueueLen())

	queue.invalidateReceived()
	require.Zero(t, queue.receiveQueueLen())
}

func TestDatagramQueueBulkPruneWakesMultipleWaiters(t *testing.T) {
	t.Run("discardOversized_wakes_all_fitting_waiters_within_freed_capacity", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			queue := newDatagramQueue(func() {}, utils.DefaultLogger)
			defer queue.CloseWithError(assert.AnError)

			// Queue 125 fitting frames and 3 oversized frames (total 128).
			const droppedCount = 3
			const survivingCount = maxDatagramSendQueueLen - droppedCount
			for i := range survivingCount {
				require.NoError(t, queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           []byte{'s', byte(i)},
				}))
			}
			for range droppedCount {
				require.NoError(t, queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'x'}, 200),
				}))
			}

			// Park 3 fitting waiters (m == k == 3).
			waiterErrs := make([]chan error, droppedCount)
			for i := range waiterErrs {
				ch := make(chan error, 1)
				waiterErrs[i] = ch
				payload := []byte{'w', byte(i)}
				go func() {
					ch <- queue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: payload})
				}()
			}
			synctest.Wait()
			for i, ch := range waiterErrs {
				select {
				case err := <-ch:
					t.Fatalf("waiter %d completed before prune with %v", i, err)
				default:
				}
			}

			// Bulk prune drops all 3 oversized frames, freeing 3 slots.
			queue.discardOversized(100, protocol.Version1)
			synctest.Wait()

			for i, ch := range waiterErrs {
				select {
				case err := <-ch:
					require.NoError(t, err)
				default:
					t.Fatalf("waiter %d remained parked despite freed capacity", i)
				}
			}
			require.EqualValues(t, droppedCount, queue.sendDrops.Load())

			// Surviving queued frames keep FIFO order ahead of admitted waiters.
			for i := range survivingCount {
				f := queue.Peek()
				require.NotNil(t, f)
				require.Equal(t, []byte{'s', byte(i)}, f.Data)
				queue.Pop()
			}
			admitted := make(map[byte]bool, droppedCount)
			for range droppedCount {
				f := queue.Peek()
				require.NotNil(t, f)
				require.Len(t, f.Data, 2)
				require.Equal(t, byte('w'), f.Data[0])
				admitted[f.Data[1]] = true
				queue.Pop()
			}
			require.Len(t, admitted, droppedCount)
			require.Nil(t, queue.Peek())
		})
	})

	t.Run("discardOversized_bounded_capacity_leaves_excess_waiters_blocked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			queue := newDatagramQueue(func() {}, utils.DefaultLogger)
			defer queue.CloseWithError(assert.AnError)

			const freedSlots = 2
			const totalWaiters = 4
			for range maxDatagramSendQueueLen - freedSlots {
				require.NoError(t, queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'s'}, 50),
				}))
			}
			for range freedSlots {
				require.NoError(t, queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'x'}, 200),
				}))
			}

			type waiter struct {
				cancel context.CancelFunc
				errCh  chan error
			}
			waiters := make([]waiter, totalWaiters)
			for i := range waiters {
				ctx, cancel := context.WithCancel(context.Background())
				ch := make(chan error, 1)
				waiters[i] = waiter{cancel: cancel, errCh: ch}
				payload := []byte{'w', byte(i)}
				go func() {
					ch <- queue.AddContext(ctx, &wire.DatagramFrame{DataLenPresent: true, Data: payload})
				}()
				synctest.Wait()
			}

			queue.discardOversized(100, protocol.Version1)
			synctest.Wait()

			completed := make([]bool, totalWaiters)
			completedCount := 0
			for i, w := range waiters {
				select {
				case err := <-w.errCh:
					require.NoError(t, err)
					completed[i] = true
					completedCount++
				default:
				}
			}
			require.Equal(t, freedSlots, completedCount, "only waiters within freed capacity may admit")
			require.Equal(t, maxDatagramSendQueueLen, queue.sendQueue.Len())

			// Free one more slot: exactly one remaining waiter should admit.
			queue.Pop()
			synctest.Wait()
			for i, w := range waiters {
				if completed[i] {
					continue
				}
				select {
				case err := <-w.errCh:
					require.NoError(t, err)
					completed[i] = true
					completedCount++
				default:
				}
			}
			require.Equal(t, freedSlots+1, completedCount)
			require.Equal(t, maxDatagramSendQueueLen, queue.sendQueue.Len())

			// Cancel the final blocked waiter and confirm it exits with context.Canceled.
			var lastIdx int
			for i, done := range completed {
				if !done {
					lastIdx = i
					break
				}
			}
			waiters[lastIdx].cancel()
			synctest.Wait()
			select {
			case err := <-waiters[lastIdx].errCh:
				require.ErrorIs(t, err, context.Canceled)
			default:
				t.Fatal("canceled excess waiter did not unblock")
			}
			for _, w := range waiters {
				w.cancel()
			}
		})
	})

	t.Run("setPeerFrameLimit_bulk_prune_wakes_multiple_fitting_waiters", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			queue := newDatagramQueue(func() {}, utils.DefaultLogger)
			defer queue.CloseWithError(assert.AnError)

			const freedSlots = 3
			for range maxDatagramSendQueueLen - freedSlots {
				require.NoError(t, queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'s'}, 50),
				}))
			}
			for range freedSlots {
				require.NoError(t, queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'x'}, 400),
				}))
			}

			fittingErrs := make([]chan error, freedSlots)
			for i := range fittingErrs {
				ch := make(chan error, 1)
				fittingErrs[i] = ch
				payload := bytes.Repeat([]byte{byte('a' + i)}, 80)
				go func() {
					ch <- queue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: payload})
				}()
				synctest.Wait()
			}

			queue.setPeerFrameLimit(200, protocol.Version1)
			require.EqualValues(t, 200, queue.effectivePeerFrameLimit())
			synctest.Wait()

			for i, ch := range fittingErrs {
				select {
				case err := <-ch:
					require.NoError(t, err)
				default:
					t.Fatalf("fitting waiter %d remained parked after setPeerFrameLimit bulk prune", i)
				}
			}
			require.Equal(t, maxDatagramSendQueueLen, queue.sendQueue.Len())
			require.EqualValues(t, freedSlots, queue.sendDrops.Load())
		})
	})

	t.Run("single_token_with_multiple_free_slots_wakes_all_matching_waiters", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			queue := newDatagramQueue(func() {}, utils.DefaultLogger)
			defer queue.CloseWithError(assert.AnError)

			for range maxDatagramSendQueueLen {
				require.NoError(t, queue.Add(&wire.DatagramFrame{Data: []byte("queued")}))
			}

			waiterErrs := make([]chan error, 2)
			for i := range waiterErrs {
				ch := make(chan error, 1)
				waiterErrs[i] = ch
				payload := []byte{'c', byte(i)}
				go func() {
					ch <- queue.Add(&wire.DatagramFrame{Data: payload})
				}()
				synctest.Wait()
			}

			// Simulate two Pop calls coalescing into a single buffered-1 h.sent wakeup
			// token before parked waiters acquire sendMx.
			queue.sendMx.Lock()
			_ = queue.sendQueue.PopFront()
			_ = queue.sendQueue.PopFront()
			queue.signalSendCapacityLocked()
			queue.sendMx.Unlock()
			synctest.Wait()

			for i, ch := range waiterErrs {
				select {
				case err := <-ch:
					require.NoError(t, err)
				default:
					t.Fatalf("waiter %d remained parked after coalesced multi-slot release", i)
				}
			}
			require.Equal(t, maxDatagramSendQueueLen, queue.sendQueue.Len())
		})
	})
}

type countingErrContext struct {
	context.Context
	errChecks atomic.Int32
}

func (c *countingErrContext) Err() error {
	c.errChecks.Add(1)
	return c.Context.Err()
}

func TestDatagramQueuePeerLimitDecreaseWakeup(t *testing.T) {
	t.Run("zero_drop_decrease_wakes_multiple_oversized_and_reparks_fitting_without_spinning", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			queue := newDatagramQueue(func() {}, utils.DefaultLogger)
			defer queue.CloseWithError(assert.AnError)

			queue.setPeerFrameLimit(wire.MaxDatagramSize, protocol.Version1)
			for range maxDatagramSendQueueLen {
				require.NoError(t, queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'q'}, 50),
				}))
			}

			const oversizedCount = 3
			oversizedErrs := make([]chan error, oversizedCount)
			for i := range oversizedErrs {
				ch := make(chan error, 1)
				oversizedErrs[i] = ch
				payload := bytes.Repeat([]byte{byte('O' + i)}, 500)
				go func() {
					ch <- queue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: payload})
				}()
				synctest.Wait()
			}

			const fittingCount = 2
			fittingCtxs := make([]*countingErrContext, fittingCount)
			fittingErrs := make([]chan error, fittingCount)
			for i := range fittingErrs {
				fctx := &countingErrContext{Context: context.Background()}
				fittingCtxs[i] = fctx
				ch := make(chan error, 1)
				fittingErrs[i] = ch
				payload := bytes.Repeat([]byte{byte('a' + i)}, 100)
				go func() {
					ch <- queue.AddContext(fctx, &wire.DatagramFrame{DataLenPresent: true, Data: payload})
				}()
				synctest.Wait()
				require.EqualValues(t, 1, fctx.errChecks.Load())
			}

			// Lower peer limit to 200: all 128 queued 50B frames survive (0 dropped).
			queue.setPeerFrameLimit(200, protocol.Version1)
			synctest.Wait()

			require.Equal(t, maxDatagramSendQueueLen, queue.sendQueue.Len())
			require.Zero(t, queue.sendDrops.Load())

			for i, ch := range oversizedErrs {
				var tooLarge *DatagramTooLargeError
				select {
				case err := <-ch:
					require.ErrorAs(t, err, &tooLarge)
					require.EqualValues(t, 197, tooLarge.MaxDatagramPayloadSize)
				default:
					t.Fatalf("oversized waiter %d remained parked after zero-drop peer-limit decrease", i)
				}
			}

			// Fitting waiters woke once, revalidated, and re-parked cleanly without spinning.
			for i, ch := range fittingErrs {
				select {
				case err := <-ch:
					t.Fatalf("fitting waiter %d unblocked prematurely with %v", i, err)
				default:
				}
				require.EqualValues(t, 2, fittingCtxs[i].errChecks.Load(), "fitting waiter %d should re-park after one recheck", i)
			}

			// Pop two slots: both fitting waiters admit cleanly.
			queue.Pop()
			queue.Pop()
			synctest.Wait()

			for i, ch := range fittingErrs {
				select {
				case err := <-ch:
					require.NoError(t, err)
				default:
					t.Fatalf("fitting waiter %d did not admit after Pop", i)
				}
			}
			require.Equal(t, maxDatagramSendQueueLen, queue.sendQueue.Len())
		})
	})

	t.Run("consecutive_zero_drop_decreases_repark_then_reject", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			queue := newDatagramQueue(func() {}, utils.DefaultLogger)
			defer queue.CloseWithError(assert.AnError)

			queue.setPeerFrameLimit(wire.MaxDatagramSize, protocol.Version1)
			for range maxDatagramSendQueueLen {
				require.NoError(t, queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'q'}, 50),
				}))
			}

			senderCtx := &countingErrContext{Context: context.Background()}
			errCh := make(chan error, 1)
			go func() {
				errCh <- queue.AddContext(senderCtx, &wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'p'}, 500),
				})
			}()
			synctest.Wait()
			select {
			case err := <-errCh:
				t.Fatalf("sender did not park on full queue: %v", err)
			default:
			}
			require.EqualValues(t, 1, senderCtx.errChecks.Load())

			// First zero-drop decrease to 600: all 50B queued frames and the parked
			// 500B sender still fit (503 <= 600), so the sender must wake, recheck
			// once, re-register on a new decrease channel, and re-park without spinning.
			queue.setPeerFrameLimit(600, protocol.Version1)
			synctest.Wait()

			require.Equal(t, maxDatagramSendQueueLen, queue.sendQueue.Len())
			require.Zero(t, queue.sendDrops.Load())
			select {
			case err := <-errCh:
				t.Fatalf("parked sender unblocked prematurely after first decrease with %v", err)
			default:
			}
			require.EqualValues(t, 2, senderCtx.errChecks.Load(), "parked sender should re-park after one recheck")

			// Second zero-drop decrease to 200: all 50B queued frames still survive,
			// while the parked 500B sender must wake from its re-registered channel
			// and return DatagramTooLargeError(197) before any dequeue, cancel, or close.
			queue.setPeerFrameLimit(200, protocol.Version1)
			synctest.Wait()

			require.Equal(t, maxDatagramSendQueueLen, queue.sendQueue.Len())
			require.Zero(t, queue.sendDrops.Load())
			var tooLarge *DatagramTooLargeError
			select {
			case err := <-errCh:
				require.ErrorAs(t, err, &tooLarge)
				require.EqualValues(t, 197, tooLarge.MaxDatagramPayloadSize)
			default:
				t.Fatal("parked sender remained parked after second zero-drop peer-limit decrease")
			}
			require.EqualValues(t, 3, senderCtx.errChecks.Load(), "parked sender should reject on its second wakeup without spinning")
		})
	})

	t.Run("initial_limit_installation_wakes_parked_waiters", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			limit       protocol.ByteCount
			wantErr     error
			wantTooBig  bool
			fittingKeep bool
		}{
			{name: "lowered_200", limit: 200, wantTooBig: true, fittingKeep: true},
			{name: "limit_one", limit: 1, wantErr: errDatagramPeerFrameLimitSmall},
			{name: "disabled_zero", limit: 0, wantErr: errDatagramSupportDisabled},
			{name: "disabled_invalid", limit: protocol.InvalidByteCount, wantErr: errDatagramSupportDisabled},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					// Fresh queue before installation: readback reports 0, direct Add retains fixture behavior.
					queue := newDatagramQueue(func() {}, utils.DefaultLogger)
					defer queue.CloseWithError(assert.AnError)
					require.Zero(t, queue.effectivePeerFrameLimit())

					for range maxDatagramSendQueueLen {
						require.NoError(t, queue.Add(&wire.DatagramFrame{
							DataLenPresent: true,
							Data:           bytes.Repeat([]byte{'q'}, 50),
						}))
					}

					oversizedErrCh := make(chan error, 1)
					go func() {
						oversizedErrCh <- queue.Add(&wire.DatagramFrame{
							DataLenPresent: true,
							Data:           bytes.Repeat([]byte{'o'}, 500),
						})
					}()
					synctest.Wait()

					fittingErrCh := make(chan error, 1)
					go func() {
						fittingErrCh <- queue.Add(&wire.DatagramFrame{
							DataLenPresent: true,
							Data:           bytes.Repeat([]byte{'f'}, 100),
						})
					}()
					synctest.Wait()

					queue.setPeerFrameLimit(tc.limit, protocol.Version1)
					synctest.Wait()

					assertReject := func(label string, ch chan error) {
						t.Helper()
						select {
						case err := <-ch:
							if tc.wantTooBig {
								var tooLarge *DatagramTooLargeError
								require.ErrorAs(t, err, &tooLarge, label)
								require.EqualValues(t, 197, tooLarge.MaxDatagramPayloadSize, label)
							} else {
								require.ErrorIs(t, err, tc.wantErr, label)
							}
						default:
							t.Fatalf("%s remained parked after initial setPeerFrameLimit(%d)", label, tc.limit)
						}
					}

					assertReject("oversized waiter", oversizedErrCh)
					if tc.fittingKeep {
						select {
						case err := <-fittingErrCh:
							t.Fatalf("fitting waiter unblocked prematurely with %v", err)
						default:
						}
						queue.Pop()
						synctest.Wait()
						select {
						case err := <-fittingErrCh:
							require.NoError(t, err)
						default:
							t.Fatal("fitting waiter did not admit after Pop")
						}
					} else {
						assertReject("fitting waiter", fittingErrCh)
						require.Nil(t, queue.Peek())
					}
				})
			})
		}
	})

	t.Run("non_decreasing_limit_does_not_wake_parked_waiters", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			queue := newDatagramQueue(func() {}, utils.DefaultLogger)
			defer queue.CloseWithError(assert.AnError)

			queue.setPeerFrameLimit(200, protocol.Version1)
			for range maxDatagramSendQueueLen {
				require.NoError(t, queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'q'}, 50),
				}))
			}

			wctx := &countingErrContext{Context: context.Background()}
			errCh := make(chan error, 1)
			go func() {
				errCh <- queue.AddContext(wctx, &wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'f'}, 100),
				})
			}()
			synctest.Wait()
			require.EqualValues(t, 1, wctx.errChecks.Load())

			// Same limit and increased limit must not spuriously wake parked waiters.
			queue.setPeerFrameLimit(200, protocol.Version1)
			synctest.Wait()
			require.EqualValues(t, 1, wctx.errChecks.Load(), "equal peer limit should not wake parked waiter")

			queue.setPeerFrameLimit(wire.MaxDatagramSize, protocol.Version1)
			synctest.Wait()
			require.EqualValues(t, 1, wctx.errChecks.Load(), "increased peer limit should not wake parked waiter")

			select {
			case err := <-errCh:
				t.Fatalf("waiter unexpectedly returned with %v", err)
			default:
			}

			queue.Pop()
			synctest.Wait()
			require.NoError(t, <-errCh)

			// Equivalent disabled limits (0 <-> InvalidByteCount) remain no-ops and disabled.
			queue.setPeerFrameLimit(0, protocol.Version1)
			require.Zero(t, queue.effectivePeerFrameLimit())
			queue.setPeerFrameLimit(protocol.InvalidByteCount, protocol.Version1)
			require.Zero(t, queue.effectivePeerFrameLimit())
			queue.setPeerFrameLimit(0, protocol.Version1)
			require.ErrorIs(t, queue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte{}}), errDatagramSupportDisabled)
		})
	})

	t.Run("validation_rejection_with_available_capacity_relays_sent_wakeup", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			queue := newDatagramQueue(func() {}, utils.DefaultLogger)
			defer queue.CloseWithError(assert.AnError)

			queue.setPeerFrameLimit(wire.MaxDatagramSize, protocol.Version1)
			for range maxDatagramSendQueueLen {
				require.NoError(t, queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'q'}, 50),
				}))
			}

			// Park the oversized waiter as the sole h.sent receiver.
			oversizedErrCh := make(chan error, 1)
			go func() {
				oversizedErrCh <- queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'o'}, 500),
				})
			}()
			synctest.Wait()

			// Stage one free slot, a lowered peer limit, and one capacity token on h.sent
			// without broadcasting peerLimitDecreased. The parked oversized waiter must
			// consume that sole h.sent token, reject on validatePeerDatagramFrameLimit,
			// and leave a replacement capacity token on h.sent.
			queue.sendMx.Lock()
			_ = queue.sendQueue.PopFront()
			queue.peerFrameLimit.Store(encodePeerFrameLimit(200))
			queue.signalSendCapacityLocked()
			queue.sendMx.Unlock()
			synctest.Wait()

			var tooLarge *DatagramTooLargeError
			select {
			case err := <-oversizedErrCh:
				require.ErrorAs(t, err, &tooLarge)
				require.EqualValues(t, 197, tooLarge.MaxDatagramPayloadSize)
			default:
				t.Fatal("parked oversized waiter did not wake from h.sent")
			}

			select {
			case <-queue.sent:
			default:
				t.Fatal("rejected parked oversized waiter did not relay replacement token on h.sent")
			}
			require.Equal(t, maxDatagramSendQueueLen-1, queue.sendQueue.Len())
		})
	})

	t.Run("concurrent_decreases_pop_cancel_and_close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			queue := newDatagramQueue(func() {}, utils.DefaultLogger)
			queue.setPeerFrameLimit(wire.MaxDatagramSize, protocol.Version1)
			for range maxDatagramSendQueueLen {
				require.NoError(t, queue.Add(&wire.DatagramFrame{
					DataLenPresent: true,
					Data:           bytes.Repeat([]byte{'q'}, 50),
				}))
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			const producerCount = 4
			producerCtx := &countingErrContext{Context: ctx}
			var wg sync.WaitGroup
			for producer := range producerCount {
				wg.Go(func() {
					for i := range 100 {
						var size int
						if (i+producer)%2 == 0 {
							size = 500
						} else {
							size = 50
						}
						_ = queue.AddContext(producerCtx, &wire.DatagramFrame{
							DataLenPresent: true,
							Data:           make([]byte, size),
						})
					}
				})
			}

			// Synchronize that every producer has entered AddContext and parked on the
			// full queue before concurrent limit decreases, pops, cancellation, and close.
			synctest.Wait()
			require.Equal(t, maxDatagramSendQueueLen, queue.sendQueue.Len())
			require.EqualValues(t, producerCount, producerCtx.errChecks.Load())

			for _, limit := range []protocol.ByteCount{400, 400, 600, 200, 100, 1, 0, protocol.InvalidByteCount} {
				queue.setPeerFrameLimit(limit, protocol.Version1)
				for range 8 {
					if queue.Peek() == nil {
						break
					}
					queue.Pop()
				}
			}
			cancel()
			queue.CloseWithError(assert.AnError)
			wg.Wait()
			require.Nil(t, queue.Peek())
		})
	})
}

func TestDatagramQueuePopFittingBoundedUnderConcurrentRefills(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := newDatagramQueue(func() {}, utils.DefaultLogger)
		// Fill the queue with oversized frames.
		for range maxDatagramSendQueueLen {
			require.NoError(t, queue.Add(&wire.DatagramFrame{
				DataLenPresent: true,
				Data:           bytes.Repeat([]byte{'x'}, 200),
			}))
		}

		// Park concurrent producers trying to refill oversized frames as soon as capacity frees.
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for {
					if err := queue.AddContext(ctx, &wire.DatagramFrame{
						DataLenPresent: true,
						Data:           bytes.Repeat([]byte{'y'}, 200),
					}); err != nil {
						return
					}
				}
			})
		}
		synctest.Wait()

		// popFitting holds sendMx for a single bounded drain of the existing backlog and
		// returns promptly even with concurrent oversized producers parked on AddContext.
		f, discarded := queue.popFitting(100, true, protocol.Version1)
		require.Nil(t, f)
		require.True(t, discarded)

		cancel()
		queue.CloseWithError(assert.AnError)
		wg.Wait()
	})
}

func TestDatagramQueueEmptyFastPathTransitions(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	checkLen := func(want int) {
		t.Helper()
		require.Equal(t, want, q.sendQueue.Len())
		require.Equal(t, want, int(q.sendLen.Load()))
	}

	checkLen(0)
	require.Nil(t, q.Peek())
	f, discarded := q.popFitting(1200, true, protocol.Version1)
	require.Nil(t, f)
	require.False(t, discarded)

	// Admission and refused oversized dequeue leave sendLen unchanged.
	big := &wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{'a'}, 100)}
	require.NoError(t, q.Add(big))
	checkLen(1)
	require.Equal(t, big, q.Peek())
	f, discarded = q.popFitting(20, false, protocol.Version1)
	require.Nil(t, f)
	require.False(t, discarded)
	checkLen(1)
	require.Equal(t, big, q.Peek())

	// Successful dequeue updates sendLen.
	small := &wire.DatagramFrame{DataLenPresent: true, Data: []byte("ok")}
	require.NoError(t, q.Add(small))
	checkLen(2)
	f, discarded = q.popFitting(20, true, protocol.Version1)
	require.Equal(t, small, f)
	require.True(t, discarded)
	checkLen(0)
	require.Nil(t, q.Peek())

	// Complete discard drain updates sendLen to 0.
	require.NoError(t, q.Add(&wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{'x'}, 100)}))
	checkLen(1)
	f, discarded = q.popFitting(20, true, protocol.Version1)
	require.Nil(t, f)
	require.True(t, discarded)
	checkLen(0)
	require.Nil(t, q.Peek())

	// Partial pruning and pruning to empty both keep sendLen exact.
	keep := &wire.DatagramFrame{DataLenPresent: true, Data: []byte("keep")}
	require.NoError(t, q.Add(&wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{'b'}, 100)}))
	require.NoError(t, q.Add(keep))
	checkLen(2)
	q.discardOversized(20, protocol.Version1)
	checkLen(1)
	require.Equal(t, keep, q.Peek())
	q.discardOversized(2, protocol.Version1)
	checkLen(0)
	require.Nil(t, q.Peek())
	f, discarded = q.popFitting(1200, true, protocol.Version1)
	require.Nil(t, f)
	require.False(t, discarded)

	// sealAndDiscardUnsent empties queue and updates sendLen to 0.
	require.NoError(t, q.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("small")}))
	checkLen(1)
	require.Equal(t, 1, q.sealAndDiscardUnsent(assert.AnError))
	checkLen(0)
	require.Nil(t, q.Peek())
	f, discarded = q.popFitting(1200, true, protocol.Version1)
	require.Nil(t, f)
	require.False(t, discarded)
}
