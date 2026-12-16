package quic

import (
	"fmt"
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestEmissionResultQueueWakeup(t *testing.T) {
	for _, gso := range []bool{false, true} {
		for _, occupied := range []int{sendQueueCapacity - 1, sendQueueCapacity} {
			t.Run(fmt.Sprintf("gso=%t/occupied=%d", gso, occupied), func(t *testing.T) {
				tc := newEmissionTestConnection(t, gso)
				c := tc.conn
				q := c.emission.queue.(*sendQueue)
				for range occupied {
					buf := getPacketBuffer()
					buf.Data = append(buf.Data, 0xff)
					q.Send(buf, 0, protocol.ECNUnsupported, sendMetadata{})
				}
				require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("send opportunity")}))
				result := c.emission.advance(monotime.Now(), gso)
				require.NoError(t, result.err)
				require.Equal(t, emissionQueueFull, result.stop)
				require.Equal(t, occupied < sendQueueCapacity, result.progress)
				require.Equal(t, q.Available(), result.available)
				require.True(t, q.WouldBlock())
				pn, _ := c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
				require.EqualValues(t, sendQueueCapacity-occupied, pn)
				tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).Times(sendQueueCapacity)
				close(q.closeCalled)
				require.NoError(t, q.Run())
				select {
				case <-result.available:
				default:
					t.Fatal("worker progress did not signal the returned wakeup")
				}
			})
		}
	}

	// Verify send continuation when queue capacity returns between WouldBlock and finish's capacity recheck
	// after local CID rotation queues RETIRE_CONNECTION_ID on the final slot.
	for _, gso := range []bool{false, true} {
		for _, drainBeforeFinish := range []bool{true, false} {
			name := fmt.Sprintf("gso=%t/rotation_final_slot/drain_before_finish=%t", gso, drainBeforeFinish)
			t.Run(name, func(t *testing.T) {
				tc := newEmissionTestConnection(t, gso)
				c := tc.conn
				c.connIDManager.ChangeInitialConnID(protocol.ParseConnectionID([]byte{0x11, 0x22, 0x33, 0x44}))
				c.connIDManager.SetHandshakeComplete()
				spareCID := protocol.ParseConnectionID([]byte{0xaa, 0xbb, 0xcc, 0xdd})
				tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any())
				require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
					SequenceNumber:      1,
					ConnectionID:        spareCID,
					StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4},
				}))

				q := c.emission.queue.(*sendQueue)
				for range sendQueueCapacity - 1 {
					buf := getPacketBuffer()
					buf.Data = append(buf.Data, 0xff)
					q.Send(buf, 0, protocol.ECNUnsupported, sendMetadata{})
				}
				var drainedBuf *packetBuffer
				if drainBeforeFinish {
					c.emission.queue = &drainOnAvailableSender{
						sendQueue: q,
						onAvailable: func() {
							if drainedBuf == nil {
								entry := <-q.queue
								drainedBuf = entry.buf
							}
						},
					}
				}
				defer func() {
					if drainedBuf != nil {
						drainedBuf.Release()
					}
					for len(q.queue) > 0 {
						entry := <-q.queue
						entry.release()
					}
				}()

				require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("rotation on final slot")}))
				// Drain any pre-existing sendingScheduled token so only result.retry can schedule sending.
				select {
				case <-c.sendingScheduled:
				default:
				}

				now := monotime.Now()
				result := c.triggerSending(now)
				require.NoError(t, result.err)
				require.True(t, result.progress)
				require.EqualValues(t, 1, c.connIDManager.activeSequenceNumber)
				require.True(t, c.connIDManager.HasRetireConnectionIDFrame())

				if !drainBeforeFinish {
					require.Equal(t, emissionQueueFull, result.stop)
					require.Equal(t, q.Available(), result.available)
					require.False(t, result.retry)
					require.Equal(t, blockModeHardBlocked, c.blocked)
					select {
					case <-c.sendingScheduled:
						t.Fatal("still-full queue must not schedule immediate retry")
					default:
					}
					return
				}

				require.Nil(t, result.available)
				require.True(t, result.retry)
				require.Equal(t, blockModeNone, c.blocked)
				select {
				case <-c.sendingScheduled:
				default:
					t.Fatal("writable queue after emissionQueueFull must schedule retry")
				}

				// Restore plain sendQueue and run the scheduled retry with no new application write,
				// incoming packet, or timer: RETIRE_CONNECTION_ID(0) must be emitted on the rotated CID.
				c.emission.queue = q
				// Drain the prefilled dummy entries and the first emitted datagram packet so we inspect only the retry packet.
				for len(q.queue) > 0 {
					entry := <-q.queue
					entry.release()
				}
				retryResult := c.triggerSending(now)
				require.NoError(t, retryResult.err)
				require.True(t, retryResult.progress)
				require.False(t, c.connIDManager.HasRetireConnectionIDFrame())

				var retiredSeqs []uint64
				for len(q.queue) > 0 {
					entry := <-q.queue
					data := append([]byte(nil), entry.buf.Data...)
					entry.release()
					require.Equal(t, spareCID, protocol.ParseConnectionID(data[1:1+spareCID.Len()]))
					frames, err := decodeSchedulingFrames(data, spareCID.Len())
					require.NoError(t, err)
					for _, f := range frames {
						if r, ok := f.(*wire.RetireConnectionIDFrame); ok {
							retiredSeqs = append(retiredSeqs, r.SequenceNumber)
						}
					}
				}
				require.Equal(t, []uint64{0}, retiredSeqs)
			})
		}
	}
}

type drainOnAvailableSender struct {
	*sendQueue
	onAvailable func()
}

func (s *drainOnAvailableSender) Available() <-chan struct{} {
	ch := s.sendQueue.Available()
	if s.onAvailable != nil {
		s.onAvailable()
	}
	return ch
}

// Recovery still registers real packets; only its next permitted send mode is
// controlled, so this fixture can observe each policy outcome deterministically.
type emissionRecoveryOutcome struct {
	ackhandler.SentPacketHandler
	mode     ackhandler.SendMode
	deadline monotime.Time
}

func (h emissionRecoveryOutcome) SendMode(monotime.Time) ackhandler.SendMode { return h.mode }
func (h emissionRecoveryOutcome) TimeUntilSend() monotime.Time               { return h.deadline }

func TestEmissionResultRecoveryOutcome(t *testing.T) {
	for _, gso := range []bool{false, true} {
		for _, tt := range []struct {
			name string
			mode ackhandler.SendMode
			stop emissionStop
		}{
			{"congestion", ackhandler.SendAck, emissionCongestionLimited},
			{"hard blocked", ackhandler.SendNone, emissionHardBlocked},
			{"pacing", ackhandler.SendPacingLimited, emissionPaced},
			{"probe pending", ackhandler.SendPTOAppData, emissionProbePending},
		} {
			t.Run(fmt.Sprintf("gso=%t/%s", gso, tt.name), func(t *testing.T) {
				tc := newEmissionTestConnection(t, gso)
				c := tc.conn
				now := monotime.Now()
				deadline := now.Add(time.Millisecond)
				c.sentPacketHandler = emissionRecoveryOutcome{c.sentPacketHandler, tt.mode, deadline}
				require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("one real packet")}))
				result := c.emission.advance(now, gso)
				require.NoError(t, result.err)
				require.True(t, result.progress)
				require.Equal(t, tt.stop, result.stop)
				require.Nil(t, result.available)
				if tt.mode == ackhandler.SendPacingLimited {
					require.Equal(t, deadline, result.deadline)
				} else {
					require.True(t, result.deadline.IsZero())
				}
				q := c.emission.queue.(*sendQueue)
				require.Len(t, q.queue, 1)
				tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)
				close(q.closeCalled)
				require.NoError(t, q.Run())
			})
		}
	}
}

func TestEmissionResultConnection(t *testing.T) {
	for _, gso := range []bool{false, true} {
		t.Run(fmt.Sprintf("gso=%t", gso), func(t *testing.T) {
			tc := newEmissionTestConnection(t, gso)
			c := tc.conn
			result := c.triggerSending(monotime.Now())
			require.NoError(t, result.err)
			require.False(t, result.progress)
			require.Equal(t, emissionNoData, result.stop)
			require.Nil(t, result.available)
			// The second is longer, so it cannot join the first's batch as a short segment.
			for _, payload := range []string{"first packet", "the next packet"} {
				require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte(payload)}))
			}
			c.receivedPackets.PushBack(receivedPacket{})
			result = c.triggerSending(monotime.Now())
			require.NoError(t, result.err)
			require.True(t, result.progress)
			require.Equal(t, emissionReceivePending, result.stop)
			require.Equal(t, deadlineSendImmediately, c.pacingDeadline)
			require.NotNil(t, c.datagramQueue.Peek())
			c.receivedPackets.PopFront()
			q := c.emission.queue.(*sendQueue)
			tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)
			close(q.closeCalled)
			require.NoError(t, q.Run())
		})
	}
}

func TestEmissionEmptyCallerBuffer(t *testing.T) {
	for _, gso := range []bool{false, true} {
		t.Run(fmt.Sprintf("gso=%t", gso), func(t *testing.T) {
			c := newEmissionTestConnection(t, gso).conn
			observed := observeEmissionBuffers(t, gso)
			result := c.emission.advance(monotime.Now(), gso)
			require.NoError(t, result.err)
			require.False(t, result.progress)
			require.Equal(t, emissionNoData, result.stop)
			require.Len(t, *observed, 1)
			require.Zero(t, (*observed)[0].refCount)
			require.Empty(t, c.emission.queue.(*sendQueue).queue)
		})
	}
}

// Change only the ECN policy after a real registration, retaining recovery and
// construction so output demonstrates the boundary between the two batches.
type emissionECNTransition struct{ ackhandler.SentPacketHandler }

func (h emissionECNTransition) ECNMode(bool) protocol.ECN {
	pn, _ := h.PeekPacketNumber(protocol.Encryption1RTT)
	if pn == 0 {
		return protocol.ECT0
	}
	return protocol.ECNNon
}

func TestEmissionECNBatchBoundary(t *testing.T) {
	tc := newEmissionTestConnection(t, true)
	c := tc.conn
	c.sentPacketHandler = emissionECNTransition{c.sentPacketHandler}
	_, pnLen := c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
	size := 1200 - int(wire.ShortHeaderLen(c.connIDManager.Get(), pnLen)) - 7 - 3
	for range 2 {
		require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, size)}))
	}
	result := c.emission.advance(monotime.Now(), true)
	require.NoError(t, result.err)
	require.True(t, result.progress)
	q := c.emission.queue.(*sendQueue)
	require.Len(t, q.queue, 2)
	for _, want := range []protocol.ECN{protocol.ECT0, protocol.ECNNon} {
		entry := <-q.queue
		require.Equal(t, want, entry.ecn)
		// Each batch holds one full-size packet: no segment size, but the
		// buffer stays in the large tier.
		require.Zero(t, entry.gsoSize)
		require.Len(t, entry.buf.Data, 1200)
		require.Equal(t, protocol.MaxLargePacketBufferSize, cap(entry.buf.Data))
		entry.buf.Release()
	}
}
