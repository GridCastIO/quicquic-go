package quic

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type ackOutcome uint8

const (
	ackOutcomeAccepted ackOutcome = iota
	ackOutcomeFailed
	ackOutcomeDiscarded
)

// expectQueuedAckOutcome verifies the exact protected-ACK outcome, distinguishing
// discard (rules out peer proof) from socket failure (still permits peer proof).
func expectQueuedAckOutcome(t *testing.T, buf *packetBuffer, end int) func(ackOutcome) {
	t.Helper()
	received, wake := bindQueuedAck(t, buf, end)
	return func(want ackOutcome) {
		t.Helper()
		require.Len(t, wake, 1)
		proof := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}}
		now := monotime.Now()
		switch want {
		case ackOutcomeAccepted:
			require.False(t, received.IsPotentiallyDuplicateOnPath(0, 130))
			allow, _ := received.AckRangeAdmission(130)
			require.True(t, allow)
			require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, true))
		case ackOutcomeFailed:
			// Must check peer-proof eligibility before GetAckFrame clears socket receipt.
			require.True(t, received.AcknowledgeAckSubmission(proof, now), "failed write must still permit peer proof")
		case ackOutcomeDiscarded:
			require.False(t, received.AcknowledgeAckSubmission(proof, now), "discarded write must rule out peer proof")
			allow, _ := received.AckRangeAdmission(130)
			require.False(t, allow)
			require.NotNil(t, received.GetAckFrame(protocol.Encryption1RTT, now, true))
		default:
			t.Fatalf("unexpected ackOutcome %d", want)
		}
	}
}

type recordedBatchCall struct {
	bufs [][]byte
	oob  []byte
	addr *net.UDPAddr
}

func newExternalBatchTestSendConn(
	raw rawConn,
	peer *net.UDPAddr,
	info packetInfo,
	onBatch func(call int, bufs [][]byte, oob []byte, addr *net.UDPAddr) (int, error),
) (*sconn, *[]recordedBatchCall, *sync.Mutex) {
	var mu sync.Mutex
	var calls []recordedBatchCall
	ext := &externalPacketConn{
		rawConn: raw,
		config: &externalPacketIO{
			sendBatch: func(bufs [][]byte, oob []byte, addr *net.UDPAddr) (int, error) {
				copied := make([][]byte, len(bufs))
				for i, b := range bufs {
					copied[i] = bytes.Clone(b)
				}
				mu.Lock()
				callIdx := len(calls)
				calls = append(calls, recordedBatchCall{
					bufs: copied,
					oob:  bytes.Clone(oob),
					addr: addr,
				})
				mu.Unlock()
				return onBatch(callIdx, bufs, oob, addr)
			},
		},
	}
	sc := newSendConn(ext, peer, info, utils.DefaultLogger)
	return sc, &calls, &mu
}

func TestSendQueueGenerationExternalBatchDiscardsStaleAndPreservesOrder(t *testing.T) {
	peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
	peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
	peerOld := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 30), Port: 6000}
	localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
	localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}
	localOld := packetInfo{addr: netip.MustParseAddr("127.0.0.3")}

	t.Run("all stale batch is discarded without socket submission", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
			sc, calls, _ := newExternalBatchTestSendConn(raw, peerA, localA, func(_ int, bufs [][]byte, _ []byte, _ *net.UDPAddr) (int, error) {
				t.Error("stale batch must never reach sendBatch")
				return len(bufs), nil
			})
			q := newSendQueue(sc, nil)

			credit := newLocalSendCredit()
			r0 := credit.reserve(100, 1000, true, false)
			r1 := credit.reserve(200, 1000, true, false)
			b0 := getPacketWithContents([]byte("stale-0"))
			b1 := getPacketWithContents([]byte("stale-1"))
			checkAck := expectQueuedAckOutcome(t, b0, len(b0.Data))

			q.Send(b0, 0, protocol.ECNUnsupported, sendMetadata{pathGeneration: 0, credit: r0})
			q.Send(b1, 0, protocol.ECNUnsupported, sendMetadata{pathGeneration: 0, credit: r1})

			credit.resetGeneration(1)
			rNew := credit.reserve(50, 1000, false, false) // gen-1 control reservation must survive old-gen completion
			sc.rebindRoute(peerB, localB, 1)

			startAndFinishQueue(t, q, nil)

			require.Empty(t, *calls)
			require.Empty(t, raw.snapshot())
			require.Zero(t, b0.refCount)
			require.Zero(t, b1.refCount)
			checkAck(ackOutcomeDiscarded) // unsubmitted protected ACK reports discard

			credit.mu.Lock()
			pending, current := credit.pending, credit.current
			credit.mu.Unlock()
			require.Equal(t, protocol.ByteCount(50), pending, "old-gen discard must release only old-gen reservations")
			require.Equal(t, protocol.ByteCount(50), current, "old-gen discard must preserve new-gen current credit")
			rNew.complete()
		})
	})

	t.Run("mixed generation queue discards stale prefix and batches surviving tail on promoted snapshot", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
			sc, calls, _ := newExternalBatchTestSendConn(raw, peerA, localA, func(_ int, bufs [][]byte, _ []byte, _ *net.UDPAddr) (int, error) {
				return len(bufs), nil
			})
			q := newSendQueue(sc, nil)

			bufs := []*packetBuffer{
				getPacketWithContents([]byte("g0-a")),
				getPacketWithContents([]byte("g0-b")),
				getPacketWithContents([]byte("g1-a")),
				getPacketWithContents([]byte("g1-b")),
			}
			q.Send(bufs[0], 0, protocol.ECNUnsupported, sendMetadata{pathGeneration: 0})
			q.Send(bufs[1], 0, protocol.ECNUnsupported, sendMetadata{pathGeneration: 0})
			sc.rebindRoute(peerB, localB, 1)
			q.Send(bufs[2], 0, protocol.ECNUnsupported, sendMetadata{pathGeneration: 1})
			q.Send(bufs[3], 0, protocol.ECNUnsupported, sendMetadata{pathGeneration: 1})

			startAndFinishQueue(t, q, nil)

			require.Empty(t, raw.snapshot())
			require.Len(t, *calls, 1)
			require.Equal(t, [][]byte{[]byte("g1-a"), []byte("g1-b")}, (*calls)[0].bufs)
			require.Equal(t, peerB, (*calls)[0].addr)
			requireEqualOOB(t, localB.OOB(), (*calls)[0].oob)
			for _, b := range bufs {
				require.Zero(t, b.refCount)
			}
		})
	})

	t.Run("interleaved mixed-generation group preserves surviving order and filters stale middle entry", func(t *testing.T) {
		raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
		sc, calls, _ := newExternalBatchTestSendConn(raw, peerA, localA, func(_ int, bufs [][]byte, _ []byte, _ *net.UDPAddr) (int, error) {
			return len(bufs), nil
		})
		sc.rebindRoute(peerB, localB, 1)
		q := newSendQueue(sc, nil).(*sendQueue)

		group := []queueEntry{
			{buf: getPacketWithContents([]byte("g1-first")), ecn: protocol.ECNUnsupported, metadata: sendMetadata{pathGeneration: 1}},
			{buf: getPacketWithContents([]byte("g0-stale")), ecn: protocol.ECNUnsupported, metadata: sendMetadata{pathGeneration: 0}},
			{buf: getPacketWithContents([]byte("g1-second")), ecn: protocol.ECNUnsupported, metadata: sendMetadata{pathGeneration: 1}},
			{buf: getPacketWithContents([]byte("g1-third")), ecn: protocol.ECNUnsupported, metadata: sendMetadata{pathGeneration: 1}},
		}
		require.NoError(t, q.sendBatchEntries(group, sc))

		writes := raw.snapshot()
		require.Len(t, writes, 1, "isolated surviving entry before stale entry writes scalar on promoted snapshot")
		require.Equal(t, []byte("g1-first"), writes[0].data)
		require.Equal(t, peerB, writes[0].addr)
		requireEqualOOB(t, localB.OOB(), writes[0].oob)

		require.Len(t, *calls, 1, "contiguous surviving tail batches together")
		require.Equal(t, [][]byte{[]byte("g1-second"), []byte("g1-third")}, (*calls)[0].bufs)
		require.Equal(t, peerB, (*calls)[0].addr)
		requireEqualOOB(t, localB.OOB(), (*calls)[0].oob)

		for _, e := range group {
			require.Zero(t, e.buf.refCount)
		}
	})

	t.Run("targeted entry retains explicit tuple across generation promotion in batch stream", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
			sc, calls, _ := newExternalBatchTestSendConn(raw, peerA, localA, func(_ int, bufs [][]byte, _ []byte, _ *net.UDPAddr) (int, error) {
				return len(bufs), nil
			})
			q := newSendQueue(sc, nil)

			stale := getPacketWithContents([]byte("stale-untargeted"))
			targeted := getPacketWithContents([]byte("pinned-response"))
			fresh0 := getPacketWithContents([]byte("fresh-0"))
			fresh1 := getPacketWithContents([]byte("fresh-1"))

			q.Send(stale, 0, protocol.ECNUnsupported, sendMetadata{pathGeneration: 0})
			q.Send(targeted, 0, protocol.ECNUnsupported, sendMetadata{
				pathGeneration: 0,
				target:         newSendTarget(peerOld, localOld),
			})
			sc.rebindRoute(peerB, localB, 1)
			q.Send(fresh0, 0, protocol.ECNUnsupported, sendMetadata{pathGeneration: 1})
			q.Send(fresh1, 0, protocol.ECNUnsupported, sendMetadata{pathGeneration: 1})

			startAndFinishQueue(t, q, nil)

			writes := raw.snapshot()
			require.Len(t, writes, 1)
			require.Equal(t, []byte("pinned-response"), writes[0].data)
			require.Equal(t, peerOld, writes[0].addr)
			requireEqualOOB(t, localOld.OOB(), writes[0].oob)

			require.Len(t, *calls, 1)
			require.Equal(t, [][]byte{[]byte("fresh-0"), []byte("fresh-1")}, (*calls)[0].bufs)
			require.Equal(t, peerB, (*calls)[0].addr)
			requireEqualOOB(t, localB.OOB(), (*calls)[0].oob)
			for _, b := range []*packetBuffer{stale, targeted, fresh0, fresh1} {
				require.Zero(t, b.refCount)
			}
		})
	})
}

func TestSendQueueGenerationShortBatchReevaluatesRetryAndTail(t *testing.T) {
	peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
	peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
	localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
	localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}

	for _, ackAt := range []int{0, 1} {
		name := "ack in accepted prefix"
		if ackAt == 1 {
			name = "ack in discarded unaccepted retry"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
				var sc *sconn
				sc, calls, _ := newExternalBatchTestSendConn(raw, peerA, localA, func(call int, _ [][]byte, _ []byte, _ *net.UDPAddr) (int, error) {
					assert.Zero(t, call, "tail of stale generation must not re-enter sendBatch")
					// Simulate ordinary promotion completing while the kernel accepts only a prefix on peerA.
					sc.rebindRoute(peerB, localB, 1)
					return 1, nil
				})
				q := newSendQueue(sc, nil)

				credit := newLocalSendCredit()
				bufs := make([]*packetBuffer, 4)
				var checkAck func(ackOutcome)
				for i := range bufs {
					bufs[i] = getPacketWithContents([]byte{'p', byte('0' + i)})
					if i == ackAt {
						checkAck = expectQueuedAckOutcome(t, bufs[i], len(bufs[i].Data))
					}
					res := credit.reserve(50, 1000, true, false)
					q.Send(bufs[i], 0, protocol.ECNUnsupported, sendMetadata{pathGeneration: 0, credit: res})
				}

				startAndFinishQueue(t, q, nil)

				require.Len(t, *calls, 1)
				require.Equal(t, peerA, (*calls)[0].addr)
				requireEqualOOB(t, localA.OOB(), (*calls)[0].oob)
				require.Empty(t, raw.snapshot(), "first unaccepted entry must be discarded on fresh-snapshot scalar retry")
				if ackAt == 0 {
					checkAck(ackOutcomeAccepted)
				} else {
					checkAck(ackOutcomeDiscarded)
				}
				for _, b := range bufs {
					require.Zero(t, b.refCount)
				}
				credit.mu.Lock()
				pending := credit.pending
				credit.mu.Unlock()
				require.Zero(t, pending)
			})
		})
	}

	t.Run("short batch discards stale retry and submits surviving gen1 tail on promoted snapshot", func(t *testing.T) {
		raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
		var sc *sconn
		sc, calls, _ := newExternalBatchTestSendConn(raw, peerA, localA, func(call int, bufs [][]byte, _ []byte, _ *net.UDPAddr) (int, error) {
			if call == 0 {
				sc.rebindRoute(peerB, localB, 1)
				return 1, nil
			}
			return len(bufs), nil
		})
		q := newSendQueue(sc, nil).(*sendQueue)

		group := []queueEntry{
			{buf: getPacketWithContents([]byte("g0-accepted")), ecn: protocol.ECNUnsupported, metadata: sendMetadata{pathGeneration: 0}},
			{buf: getPacketWithContents([]byte("g0-unaccepted")), ecn: protocol.ECNUnsupported, metadata: sendMetadata{pathGeneration: 0}},
			{buf: getPacketWithContents([]byte("g1-tail-0")), ecn: protocol.ECNUnsupported, metadata: sendMetadata{pathGeneration: 1}},
			{buf: getPacketWithContents([]byte("g1-tail-1")), ecn: protocol.ECNUnsupported, metadata: sendMetadata{pathGeneration: 1}},
		}
		require.NoError(t, q.sendBatchEntries(group, sc))

		require.Empty(t, raw.snapshot(), "g0-unaccepted must be discarded on scalar retry")
		require.Len(t, *calls, 2)
		require.Equal(t, [][]byte{[]byte("g0-accepted"), []byte("g0-unaccepted")}, (*calls)[0].bufs)
		require.Equal(t, peerA, (*calls)[0].addr)
		requireEqualOOB(t, localA.OOB(), (*calls)[0].oob)
		require.Equal(t, [][]byte{[]byte("g1-tail-0"), []byte("g1-tail-1")}, (*calls)[1].bufs)
		require.Equal(t, peerB, (*calls)[1].addr)
		requireEqualOOB(t, localB.OOB(), (*calls)[1].oob)
		for _, e := range group {
			require.Zero(t, e.buf.refCount)
		}
	})
}

func TestSendQueueGenerationBatchIndeterminateErrorPreservesHandling(t *testing.T) {
	peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
	peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
	localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
	localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}

	for _, tc := range []struct {
		name     string
		ackIndex int
		want     ackOutcome
	}{
		{name: "accepted prefix ack stays accepted", ackIndex: 0, want: ackOutcomeAccepted},
		{name: "offered suffix ack reports failure", ackIndex: 1, want: ackOutcomeFailed},
		{name: "unoffered tail ack reports discard on release", ackIndex: 2, want: ackOutcomeDiscarded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
			var sc *sconn
			sc, calls, _ := newExternalBatchTestSendConn(raw, peerA, localA, func(_ int, _ [][]byte, _ []byte, _ *net.UDPAddr) (int, error) {
				sc.rebindRoute(peerB, localB, 1)
				return 1, assert.AnError
			})
			q := newSendQueue(sc, nil).(*sendQueue)

			group := []queueEntry{
				{buf: getPacketWithContents([]byte("g0-0")), ecn: protocol.ECNUnsupported, metadata: sendMetadata{pathGeneration: 0}},
				{buf: getPacketWithContents([]byte("g0-1")), ecn: protocol.ECNUnsupported, metadata: sendMetadata{pathGeneration: 0}},
				{buf: getPacketWithContents([]byte("g1-tail")), ecn: protocol.ECNUnsupported, metadata: sendMetadata{pathGeneration: 1}},
			}
			checkAck := expectQueuedAckOutcome(t, group[tc.ackIndex].buf, len(group[tc.ackIndex].buf.Data))

			err := q.sendBatchEntries(group, sc)
			require.ErrorIs(t, err, assert.AnError)
			require.Len(t, *calls, 1)
			require.Empty(t, raw.snapshot(), "indeterminate batch error must never retry suffix")
			checkAck(tc.want)
			for _, e := range group {
				require.Zero(t, e.buf.refCount)
			}
		})
	}
}

func TestSendQueueGenerationScalarAccountingAndGSOSnapshot(t *testing.T) {
	peerA := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
	peerB := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 5000}
	localA := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
	localB := packetInfo{addr: netip.MustParseAddr("127.0.0.2")}

	t.Run("stale scalar discard settles ACK discard, keeps terminal receipt unpublished, and preserves new-gen credit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
			sc := newSendConn(raw, peerA, localA, utils.DefaultLogger)
			feedback := &handshakeSendFeedback{wakeup: make(chan struct{}, 1)}
			q := newSendQueue(sc, feedback)

			credit := newLocalSendCredit()
			oldRes := credit.reserve(1200, 4000, true, false)
			credit.resetGeneration(1)
			newRes := credit.reserve(300, 4000, false, false)

			receipt := &pathAbandonReceipt{wakeup: make(chan struct{}, 1)}
			staleBuf := getPacketWithContents(make([]byte, 1300))
			checkAck := expectQueuedAckOutcome(t, staleBuf, len(staleBuf.Data))

			sc.rebindRoute(peerB, localB, 1)
			q.Send(staleBuf, 0, protocol.ECNNon, sendMetadata{
				pathGeneration:   0,
				credit:           oldRes,
				handshake:        true,
				terminalReceipts: []*pathAbandonReceipt{receipt},
			})

			startAndFinishQueue(t, q, nil)

			require.Empty(t, raw.snapshot())
			require.Zero(t, staleBuf.refCount)
			checkAck(ackOutcomeDiscarded)
			require.True(t, receipt.acceptedAt().IsZero(), "discarded terminal receipt must never report transmission")
			_, hasFeedback := feedback.take()
			require.False(t, hasFeedback)

			credit.mu.Lock()
			pending, current := credit.pending, credit.current
			credit.mu.Unlock()
			require.Equal(t, protocol.ByteCount(300), pending)
			require.Equal(t, protocol.ByteCount(300), current)
			newRes.complete()
		})
	})

	t.Run("bound GSO attempt finishes fallback segments on bound snapshot while stale queued entry is discarded", func(t *testing.T) {
		if !platformSupportsGSO {
			t.Skip("GSO is not supported on this platform")
		}
		synctest.Test(t, func(t *testing.T) {
			var mu sync.Mutex
			var writes []recordedPacketWrite
			var sc *sconn
			raw := &gsoRebindRawConn{
				onWrite: func(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
					mu.Lock()
					writes = append(writes, recordedPacketWrite{
						data:    bytes.Clone(p),
						addr:    addr,
						oob:     bytes.Clone(oob),
						gsoSize: gsoSize,
						ecn:     ecn,
					})
					mu.Unlock()
					if gsoSize != 0 {
						sc.rebindRoute(peerB, localB, 1)
						return 0, errGSO
					}
					return len(p), nil
				},
			}
			sc = newSendConn(raw, peerA, localA, utils.DefaultLogger)
			q := newSendQueue(sc, nil)

			gsoBuf := getPacketWithContents([]byte("aaaabbbb"))
			staleBuf := getPacketWithContents([]byte("stale-after-gso"))
			freshBuf := getPacketWithContents([]byte("fresh-after-gso"))
			q.Send(gsoBuf, 4, protocol.ECNNon, sendMetadata{pathGeneration: 0})
			q.Send(staleBuf, 0, protocol.ECNNon, sendMetadata{pathGeneration: 0})
			q.Send(freshBuf, 0, protocol.ECNNon, sendMetadata{pathGeneration: 1})

			startAndFinishQueue(t, q, nil)

			// Expect: initial GSO attempt on peerA + 2 scalar fallback segments on peerA + freshBuf on peerB.
			require.Len(t, writes, 4)
			for i := range 3 {
				require.Equal(t, peerA, writes[i].addr, "GSO attempt and scalar fallback must stay on bound snapshot")
				requireEqualOOB(t, localA.OOB(), writes[i].oob)
			}
			require.Equal(t, []byte("aaaa"), writes[1].data)
			require.Equal(t, []byte("bbbb"), writes[2].data)
			require.Equal(t, []byte("fresh-after-gso"), writes[3].data)
			require.Equal(t, peerB, writes[3].addr)
			requireEqualOOB(t, localB.OOB(), writes[3].oob)
			for _, b := range []*packetBuffer{gsoBuf, staleBuf, freshBuf} {
				require.Zero(t, b.refCount)
			}
		})
	})

	t.Run("successful scalar submission publishes terminal receipt and keeps ACK accepted", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
			sc := newSendConn(raw, peerA, localA, utils.DefaultLogger)
			sc.rebindRoute(peerB, localB, 1)
			q := newSendQueue(sc, nil)

			receipt := &pathAbandonReceipt{wakeup: make(chan struct{}, 1)}
			buf := getPacketWithContents([]byte("current-gen-ok"))
			checkAck := expectQueuedAckOutcome(t, buf, len(buf.Data))
			q.Send(buf, 0, protocol.ECNNon, sendMetadata{
				pathGeneration:   1,
				terminalReceipts: []*pathAbandonReceipt{receipt},
			})

			startAndFinishQueue(t, q, nil)

			writes := raw.snapshot()
			require.Len(t, writes, 1)
			require.Equal(t, peerB, writes[0].addr)
			requireEqualOOB(t, localB.OOB(), writes[0].oob)
			require.Zero(t, buf.refCount)
			checkAck(ackOutcomeAccepted)
			require.False(t, receipt.acceptedAt().IsZero())
			require.False(t, receipt.acceptedAt().After(monotime.Now()))
		})
	})
}

type gsoRebindRawConn struct {
	rawConn
	onWrite func(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) (int, error)
}

func (*gsoRebindRawConn) LocalAddr() net.Addr            { return &net.UDPAddr{} }
func (*gsoRebindRawConn) capabilities() connCapabilities { return connCapabilities{GSO: true} }
func (c *gsoRebindRawConn) WritePacket(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	return c.onWrite(p, addr, oob, gsoSize, ecn)
}

type noopBenchmarkRawConn struct{ rawConn }

func (noopBenchmarkRawConn) LocalAddr() net.Addr            { return &net.UDPAddr{} }
func (noopBenchmarkRawConn) capabilities() connCapabilities { return connCapabilities{} }
func (noopBenchmarkRawConn) WritePacket(p []byte, _ net.Addr, _ []byte, _ uint16, _ protocol.ECN) (int, error) {
	return len(p), nil
}

func BenchmarkSendQueueLegacySubmission(b *testing.B) {
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4433}

	b.Run("sconn_scalar", func(b *testing.B) {
		sc := newSendConn(noopBenchmarkRawConn{}, peer, packetInfo{}, utils.DefaultLogger)
		q := newSendQueue(sc, nil)
		done := make(chan error, 1)
		go func() { done <- q.Run() }()
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			for q.WouldBlock() {
				<-q.Available()
			}
			buf := getPacketBuffer()
			buf.Data = buf.Data[:1200]
			q.Send(buf, 0, protocol.ECNNon, sendMetadata{})
		}
		b.StopTimer()
		q.Close()
		if err := <-done; err != nil {
			b.Fatal(err)
		}
	})

	b.Run("sconn_external_batch", func(b *testing.B) {
		ext := &externalPacketConn{
			rawConn: noopBenchmarkRawConn{},
			config: &externalPacketIO{
				sendBatch: func(bufs [][]byte, _ []byte, _ *net.UDPAddr) (int, error) {
					return len(bufs), nil
				},
			},
		}
		sc := newSendConn(ext, peer, packetInfo{}, utils.DefaultLogger)
		q := newSendQueue(sc, nil)
		done := make(chan error, 1)
		go func() { done <- q.Run() }()
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			for q.WouldBlock() {
				<-q.Available()
			}
			buf := getPacketBuffer()
			buf.Data = buf.Data[:1200]
			q.Send(buf, 0, protocol.ECNNon, sendMetadata{})
		}
		b.StopTimer()
		q.Close()
		if err := <-done; err != nil {
			b.Fatal(err)
		}
	})
}
