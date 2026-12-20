package quic

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestConnectionStatsLoss(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		for _, disposition := range []string{"submitted", "discarded", "pending", "late write", "uncertain", "late uncertain", "target uncertain"} {
			t.Run(controller+"/"+disposition, func(t *testing.T) {
				c := bbrDepthTestConnection(t, controller, false).conn
				q := c.emission.queue.(*sendQueue)
				writer := newSendQueue(&fakeBatchSendConn{}, nil).(*sendQueue)
				h := c.sentPacketHandler
				const level = protocol.Encryption1RTT
				now := monotime.Now()
				before := c.ConnectionStats()
				var numbers [4]protocol.PacketNumber
				var size uint64
				var held queueEntry
				for i := range numbers {
					numbers[i], _ = h.PeekPacketNumber(level)
					require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, 900+i)}))
					r := c.triggerSending(now.Add(time.Duration(i) * 20 * time.Millisecond))
					require.NoError(t, r.err)
					require.Len(t, q.queue, 1)
					entry := <-q.queue
					if i == 0 {
						size = uint64(entry.buf.Len())
					}
					if i == 0 && disposition == "discarded" {
						entry.release()
						continue
					}
					if i == 0 && (disposition == "pending" || disposition == "late write" || disposition == "late uncertain") {
						held = entry
						if disposition != "pending" {
							defer entry.release()
						}
						continue
					}
					if i == 0 && (disposition == "uncertain" || disposition == "target uncertain") {
						if disposition == "target uncertain" {
							entry.metadata.target = &sendTarget{}
						}
						writeUncertainLoss(t, entry)
						entry.release()
						continue
					}
					err := writer.writeEntry(entry)
					entry.release()
					require.NoError(t, err)
				}
				ack := func(first, last protocol.PacketNumber, at time.Duration) {
					t.Helper()
					_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: first, Largest: last}}}, level, now.Add(at))
					require.NoError(t, err)
				}
				// The generator can intentionally skip a number before the fourth send.
				ack(numbers[1], numbers[2], 95*time.Millisecond)
				ack(numbers[3], numbers[3], 100*time.Millisecond)
				require.False(t, h.QueueProbePacket(level), "the withheld packet must have left outstanding flight")
				got := c.ConnectionStats()
				if disposition == "submitted" || disposition == "uncertain" || disposition == "target uncertain" {
					require.Equal(t, before.PacketsLost+1, got.PacketsLost)
					require.Equal(t, before.BytesLost+size, got.BytesLost)
				} else {
					require.Equal(t, before.PacketsLost, got.PacketsLost)
					require.Equal(t, before.BytesLost, got.BytesLost)
				}
				if disposition == "pending" {
					held.release()
					require.Equal(t, before.PacketsLost, c.ConnectionStats().PacketsLost)
					require.Equal(t, before.BytesLost, c.ConnectionStats().BytesLost)
				}
				if disposition == "late uncertain" {
					writeUncertainLoss(t, held)
					require.Equal(t, before.BytesLost+size, c.ConnectionStats().BytesLost)
				}
				if disposition == "late write" {
					require.NoError(t, writer.writeEntry(held))
					require.Equal(t, before.BytesLost+size, c.ConnectionStats().BytesLost)
				}
				for _, at := range []time.Duration{101 * time.Millisecond, 102 * time.Millisecond} {
					ack(numbers[0], numbers[0], at)
					got = c.ConnectionStats()
					require.Equal(t, before.PacketsLost, got.PacketsLost)
					require.Equal(t, before.BytesLost, got.BytesLost)
				}
			})
		}
	}
}

func TestConnectionStatsSegmentLoss(t *testing.T) {
	tc, now := newGSOEmissionTest(t, false)
	c := tc.conn
	size := gsoDatagramPayloadSize(tc)
	queueGSOTestDatagrams(t, c, gsoTestPayloads(size, size, size, size, size))
	const level = protocol.Encryption1RTT
	h := c.sentPacketHandler

	require.NoError(t, c.triggerSending(now).err)
	q := c.emission.queue.(*sendQueue)
	require.Len(t, q.queue, 1)
	e := <-q.queue
	defer e.release()
	require.Len(t, decodeGSOTestWrite(t, c, e).packets, 5)
	writer := newSendQueue(&fakeBatchSendConn{}, nil).(*sendQueue)
	require.NoError(t, writer.writeEntry(e))
	_, last, _, _, err := wire.ParseShortHeader(e.buf.Data[4*int(e.gsoSize):], c.connIDManager.Get().Len())
	require.NoError(t, err)
	_, err = h.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: last, Largest: last}}}, level, now.Add(100*time.Millisecond))
	require.NoError(t, err)
	require.EqualValues(t, 2, c.ConnectionStats().PacketsLost)
	require.EqualValues(t, 2400, c.ConnectionStats().BytesLost)
}

type uncertainLossWriter struct{ fakeBatchSendConn }

func (w *uncertainLossWriter) WriteTo(p []byte, _ net.Addr, _ packetInfo) error {
	return w.Write(p, 0, protocol.ECNNon)
}

func writeUncertainLoss(t *testing.T, e queueEntry) {
	t.Helper()
	failure := errors.New("unknown progress")
	conn := &uncertainLossWriter{}
	conn.writeErr = func(int, []byte) error { return failure }
	err := newSendQueue(conn, nil).(*sendQueue).writeEntry(e)
	require.Len(t, conn.writes, 1)
	if e.metadata.target == nil {
		require.ErrorIs(t, err, failure)
	} else {
		require.NoError(t, err)
	}
}

func TestConnectionStatsBatchLoss(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
		want    int
	}{
		{"denied tail", errNetworkAdmissionDenied, 1},
		{"uncertain tail", errors.New("unknown progress"), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bbrDepthTestConnection(t, "reno", false).conn
			q := c.emission.queue.(*sendQueue)
			now := monotime.Now()
			const level = protocol.Encryption1RTT
			h := c.sentPacketHandler
			var entries []queueEntry
			var last protocol.PacketNumber
			for i := range 5 {
				last, _ = h.PeekPacketNumber(level)
				require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, 900+i)}))
				require.NoError(t, c.triggerSending(now.Add(time.Duration(i)*20*time.Millisecond)).err)
				require.Len(t, q.queue, 1)
				entries = append(entries, <-q.queue)
			}
			wantBytes := uint64(0)
			for _, entry := range entries[:tc.want] {
				wantBytes += uint64(entry.buf.Len())
			}
			conn := &fakeBatchSendConn{accept: func(_ int, _ [][]byte) (int, error) { return 1, tc.failure }}
			writer := newSendQueue(conn, nil).(*sendQueue)
			require.ErrorIs(t, writer.sendBatchEntries(entries[:2], conn), tc.failure)
			for _, entry := range entries[2:] {
				err := writer.writeEntry(entry)
				entry.release()
				require.NoError(t, err)
			}
			_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: last, Largest: last}}}, level, now.Add(time.Second))
			require.NoError(t, err)
			require.EqualValues(t, tc.want, c.ConnectionStats().PacketsLost)
			require.Equal(t, wantBytes, c.ConnectionStats().BytesLost)
		})
	}
}

func TestConnectionStatsCoalescedLoss(t *testing.T) {
	for _, disposition := range []string{"submitted", "discarded"} {
		t.Run(disposition, func(t *testing.T) {
			c := newSizedHandshakeEmissionConnection(t, false, 1200).conn
			now := monotime.Now()
			q := c.emission.queue.(*sendQueue)
			writer := newSendQueue(&fakeBatchSendConn{}, nil).(*sendQueue)
			var original uint64
			var first [2]protocol.PacketNumber
			for i := range 4 {
				c.retransmissionQueue.addInitial(&wire.PingFrame{})
				c.cryptoStreamManager.handshakeStream.Write([]byte("handshake payload"))
				require.NoError(t, c.triggerSending(now.Add(time.Duration(i)*20*time.Millisecond)).err)
				require.Len(t, q.queue, 1)
				entry := <-q.queue
				hdrs, more := parsePacket(t, entry.buf.Data)
				require.Len(t, hdrs, 2)
				require.Empty(t, more)
				require.Equal(t, protocol.PacketTypeInitial, hdrs[0].Type)
				require.Equal(t, protocol.PacketTypeHandshake, hdrs[1].Type)
				if i == 0 {
					original = uint64(entry.buf.Len())
					first = [2]protocol.PacketNumber{hdrs[0].PacketNumber, hdrs[1].PacketNumber}
					if disposition == "discarded" {
						entry.release()
						continue
					}
				}
				err := writer.writeEntry(entry)
				entry.release()
				require.NoError(t, err)
			}
			for i, level := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake} {
				_, err := c.sentPacketHandler.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: first[i] + 1, Largest: first[i] + 3}}}, level, now.Add(time.Second))
				require.NoError(t, err)
				require.False(t, c.sentPacketHandler.QueueProbePacket(level))
			}
			got := c.ConnectionStats()
			if disposition == "submitted" {
				require.EqualValues(t, 2, got.PacketsLost)
				require.Equal(t, original, got.BytesLost)
			} else {
				require.Zero(t, got.PacketsLost)
				require.Zero(t, got.BytesLost)
			}
		})
	}
}
