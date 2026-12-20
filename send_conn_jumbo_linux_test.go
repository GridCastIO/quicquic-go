//go:build linux

package quic

import (
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/sys/unix"
)

// Linux v6.12 udp_send_skb returns EINVAL for a segment above the path MTU,
// as well as for unrelated invalid arguments. Only a scalar retry resolves it.
// https://github.com/torvalds/linux/blob/v6.12/net/ipv4/udp.c#L875
func TestJumboGSOInvalidArgumentAttribution(t *testing.T) {
	for _, tc := range []struct {
		name    string
		segment uint16
		scalar  error
		calls   int
		refused bool
		fatal   error
		wantGSO bool
	}{
		{"oversized segment", 2000, unix.EMSGSIZE, 2, true, nil, true},
		{"segmentation unsupported", 2000, nil, 3, false, nil, false},
		{"unrelated scalar failure", 2000, unix.EINVAL, 2, false, unix.EINVAL, true},
		{"standard unchanged", 1400, nil, 1, false, unix.EINVAL, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := NewMockRawConn(gomock.NewController(t))
			raw.EXPECT().LocalAddr().Return(&net.UDPAddr{})
			raw.EXPECT().capabilities().Return(connCapabilities{DF: true, GSO: true}).AnyTimes()
			calls := 0
			raw.EXPECT().WritePacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), protocol.ECNNon).DoAndReturn(func(b []byte, _ net.Addr, _ []byte, gso uint16, _ protocol.ECN) (int, error) {
				calls++
				if gso != 0 {
					return 0, &os.SyscallError{Syscall: "sendmsg", Err: unix.EINVAL}
				}
				return len(b), tc.scalar
			}).Times(tc.calls)
			conn := newSendConn(raw, &net.UDPAddr{}, packetInfo{}, utils.DefaultLogger)
			feedback := &packetSizeFeedback{wakeup: make(chan struct{}, 1)}
			q := newSendQueue(conn, nil).(*sendQueue)
			q.refusals = feedback
			buf := getPacketBufferForCeiling(8972)
			buf.Data = buf.Data[:2*int(tc.segment)]
			q.Send(buf, tc.segment, protocol.ECNNon, sendMetadata{pathGeneration: 7})
			close(q.closeCalled)
			err := q.Run()
			if tc.fatal == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.fatal)
			}
			require.Equal(t, tc.wantGSO, conn.capabilities().GSO)
			require.Equal(t, tc.calls, calls)
			generation, size, pending := feedback.take()
			require.Equal(t, tc.refused, pending)
			if pending {
				require.EqualValues(t, 7, generation)
				require.EqualValues(t, tc.segment, size)
			}
		})
	}
}

func TestSendQueueAckPermissionRetryProgress(t *testing.T) {
	for _, tt := range []struct {
		name    string
		segment uint16
		written int
	}{
		{name: "small scalar after reported progress", written: 512},
		{name: "small scalar with no progress"},
		{name: "jumbo GSO fallback after reported progress", segment: 2000, written: 512},
		{name: "jumbo GSO fallback with no progress", segment: 2000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := NewMockRawConn(gomock.NewController(t))
			raw.EXPECT().LocalAddr()
			peer := &net.UDPAddr{}
			queue := newSendQueue(newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger), nil).(*sendQueue)
			buf := getLargePacketBuffer()
			carrierLength := 1200
			buf.Data = buf.Data[:carrierLength]
			if tt.segment != 0 {
				carrierLength = int(tt.segment)
				buf.Data = buf.Data[:2*carrierLength]
			}
			received, wake := bindQueuedAck(t, buf, carrierLength)
			first := raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), tt.segment, protocol.ECNNon).
				Return(tt.written, os.NewSyscallError("sendmsg", unix.EPERM))
			if tt.segment == 0 {
				gomock.InOrder(first,
					raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, unix.EMSGSIZE),
				)
			} else {
				gomock.InOrder(first,
					raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), tt.segment, protocol.ECNNon).Return(0, errGSO),
					raw.EXPECT().WritePacket(buf.Data[:carrierLength], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, unix.EMSGSIZE),
				)
			}
			queue.Send(buf, tt.segment, protocol.ECNNon, sendMetadata{})
			close(queue.closeCalled)
			require.NoError(t, queue.Run())
			require.Len(t, wake, 1)

			proof := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}}
			now := monotime.Now()
			if tt.written > 0 {
				require.True(t, received.AcknowledgeAckSubmission(proof, now))
				require.Zero(t, received.GetAlarmTimeout(), "peer confirmation settles the possibly submitted report")
			} else {
				require.False(t, received.AcknowledgeAckSubmission(proof, now))
				if tt.segment != 0 {
					receipt := received.JumboAckRefusalAwaitingMTU()
					require.NotNil(t, receipt)
					receipt.ReleaseJumboSizeRefusal()
				}
				require.NotNil(t, received.GetAckFrame(protocol.Encryption1RTT, now, true))
			}
		})
	}
}

func TestSendQueueGSOScalarFallbackSizeFeedback(t *testing.T) {
	einvalErr := &os.SyscallError{Syscall: "sendmsg", Err: unix.EINVAL}
	for _, tc := range []struct {
		name           string
		gsoErr         error
		segment        uint16
		prefixSegments int
		tailSize       int
		mtuProbe       bool
		wantPending    bool
		wantSize       protocol.ByteCount
	}{
		{
			name:           "small scalar tail after accepted jumbo prefix publishes no jumbo feedback",
			gsoErr:         errGSO,
			segment:        2000,
			prefixSegments: 1,
			tailSize:       1200,
			wantPending:    false,
		},
		{
			name:           "max standard scalar tail after accepted jumbo prefix publishes no jumbo feedback",
			gsoErr:         errGSO,
			segment:        2000,
			prefixSegments: 1,
			tailSize:       protocol.MaxPacketBufferSize,
			wantPending:    false,
		},
		{
			name:           "jumbo scalar tail publishes its actual length",
			gsoErr:         errGSO,
			segment:        2000,
			prefixSegments: 1,
			tailSize:       1700,
			wantPending:    true,
			wantSize:       1700,
		},
		{
			name:           "small scalar tail after jumbo EINVAL fallback publishes no jumbo feedback",
			gsoErr:         einvalErr,
			segment:        2000,
			prefixSegments: 1,
			tailSize:       1200,
			wantPending:    false,
		},
		{
			name:           "jumbo scalar tail after jumbo EINVAL fallback publishes its actual length",
			gsoErr:         einvalErr,
			segment:        2000,
			prefixSegments: 1,
			tailSize:       1700,
			wantPending:    true,
			wantSize:       1700,
		},
		{
			name:           "refused full-size jumbo scalar segment publishes its length",
			gsoErr:         errGSO,
			segment:        2000,
			prefixSegments: 0,
			tailSize:       1200,
			wantPending:    true,
			wantSize:       2000,
		},
		{
			name:           "direct whole-GSO EMSGSIZE uses declared segment size",
			gsoErr:         unix.EMSGSIZE,
			segment:        2000,
			prefixSegments: 1,
			tailSize:       1200,
			wantPending:    true,
			wantSize:       2000,
		},
		{
			name:           "MTU probe excludes refused jumbo scalar tail",
			gsoErr:         errGSO,
			segment:        2000,
			prefixSegments: 1,
			tailSize:       1700,
			mtuProbe:       true,
			wantPending:    false,
		},
		{
			name:           "MTU probe excludes direct whole-GSO EMSGSIZE",
			gsoErr:         unix.EMSGSIZE,
			segment:        2000,
			prefixSegments: 1,
			tailSize:       1200,
			mtuProbe:       true,
			wantPending:    false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := NewMockRawConn(gomock.NewController(t))
			raw.EXPECT().LocalAddr().Return(&net.UDPAddr{})
			peer := &net.UDPAddr{}
			buf := getPacketBufferForCeiling(8972)
			seg := int(tc.segment)
			buf.Data = buf.Data[:seg+tc.tailSize]
			calls := []any{
				raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), tc.segment, protocol.ECNNon).Return(0, tc.gsoErr),
			}
			if tc.gsoErr != unix.EMSGSIZE {
				if tc.prefixSegments == 0 {
					calls = append(calls,
						raw.EXPECT().WritePacket(buf.Data[:seg], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, unix.EMSGSIZE),
					)
				} else {
					calls = append(calls,
						raw.EXPECT().WritePacket(buf.Data[:seg], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(seg, nil),
						raw.EXPECT().WritePacket(buf.Data[seg:], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, unix.EMSGSIZE),
					)
				}
			}
			gomock.InOrder(calls...)

			conn := newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger)
			feedback := &packetSizeFeedback{wakeup: make(chan struct{}, 1)}
			q := newSendQueue(conn, nil).(*sendQueue)
			q.refusals = feedback
			q.Send(buf, tc.segment, protocol.ECNNon, sendMetadata{
				pathGeneration: 7,
				mtuProbe:       tc.mtuProbe,
			})
			close(q.closeCalled)
			require.NoError(t, q.Run())

			generation, size, pending := feedback.take()
			require.Equal(t, tc.wantPending, pending)
			if tc.wantPending {
				require.EqualValues(t, 7, generation)
				require.Equal(t, tc.wantSize, size)
			}
		})
	}
}

func TestSendQueueGSOScalarFallbackAckAndFeedback(t *testing.T) {
	t.Run("jumbo scalar tail publishes feedback before waking refused ACK owner", func(t *testing.T) {
		raw := NewMockRawConn(gomock.NewController(t))
		raw.EXPECT().LocalAddr().Return(&net.UDPAddr{})
		peer := &net.UDPAddr{}
		buf := getPacketBufferForCeiling(8972)
		buf.Data = buf.Data[:2000+1700]
		h, wake := bindQueuedAck(t, buf, len(buf.Data))
		now := monotime.Now()
		proof := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}}

		feedback := &packetSizeFeedback{wakeup: make(chan struct{}, 1)}
		checkpointHit := false
		q := newSendQueue(newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger), nil).(*sendQueue)
		q.refusals = &ackRefusalFeedbackCheckpoint{
			packetSizeFeedback: feedback,
			beforePublish: func() {
				checkpointHit = true
				require.Empty(t, feedback.wakeup)
				require.Empty(t, wake, "MTU feedback must be published before waking the ACK owner")
				require.False(t, h.AcknowledgeAckSubmission(proof, now))
				require.Nil(t, h.JumboAckRefusalAwaitingMTU())
			},
		}
		gomock.InOrder(
			raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), uint16(2000), protocol.ECNNon).Return(0, errGSO),
			raw.EXPECT().WritePacket(buf.Data[:2000], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(2000, nil),
			raw.EXPECT().WritePacket(buf.Data[2000:], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, unix.EMSGSIZE),
		)
		q.Send(buf, 2000, protocol.ECNNon, sendMetadata{pathGeneration: 9})
		close(q.closeCalled)
		require.NoError(t, q.Run())

		require.True(t, checkpointHit)
		require.Len(t, wake, 1)
		generation, size, pending := feedback.take()
		require.True(t, pending)
		require.EqualValues(t, 9, generation)
		require.EqualValues(t, 1700, size)
		receipt := h.JumboAckRefusalAwaitingMTU()
		require.NotNil(t, receipt)
		receipt.ReleaseJumboSizeRefusal()
		require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, monotime.Now(), true))
	})

	t.Run("small scalar tail keeps paced ACK refusal and publishes no jumbo feedback", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			raw := NewMockRawConn(gomock.NewController(t))
			raw.EXPECT().LocalAddr().Return(&net.UDPAddr{})
			peer := &net.UDPAddr{}
			buf := getPacketBufferForCeiling(8972)
			buf.Data = buf.Data[:2000+1200]
			h, wake := bindQueuedAck(t, buf, len(buf.Data))
			now := monotime.Now()
			pto := utils.NewRTTStats().PTO(true)
			// Establish an initial size refusal so the second refusal is paced by PTO.
			publishTestSizeRefusal(buf.ackReport.receipt, now)
			require.NotNil(t, h.GetAckFrame(protocol.Encryption1RTT, now, true))
			buf.ackReport.receipt = h.TakeAckSubmission(1)

			feedback := &packetSizeFeedback{wakeup: make(chan struct{}, 1)}
			q := newSendQueue(newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger), nil).(*sendQueue)
			q.refusals = feedback
			gomock.InOrder(
				raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), uint16(2000), protocol.ECNNon).Return(0, errGSO),
				raw.EXPECT().WritePacket(buf.Data[:2000], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(2000, nil),
				raw.EXPECT().WritePacket(buf.Data[2000:], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, unix.EMSGSIZE),
			)
			q.Send(buf, 2000, protocol.ECNNon, sendMetadata{pathGeneration: 9})
			startAndFinishQueue(t, q, nil)

			_, _, pending := feedback.take()
			require.False(t, pending)
			require.Len(t, wake, 1)
			require.Nil(t, h.JumboAckRefusalAwaitingMTU())
			require.Equal(t, now.Add(pto), h.GetAlarmTimeout())
		})
	})

	t.Run("accepted prefix completes ACK while refused small tail publishes no jumbo feedback", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			raw := NewMockRawConn(gomock.NewController(t))
			raw.EXPECT().LocalAddr().Return(&net.UDPAddr{})
			peer := &net.UDPAddr{}
			buf := getPacketBufferForCeiling(8972)
			buf.Data = buf.Data[:2000+1200]
			h, wake := bindQueuedAck(t, buf, 2000)

			feedback := &packetSizeFeedback{wakeup: make(chan struct{}, 1)}
			q := newSendQueue(newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger), nil).(*sendQueue)
			q.refusals = feedback
			gomock.InOrder(
				raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), uint16(2000), protocol.ECNNon).Return(0, errGSO),
				raw.EXPECT().WritePacket(buf.Data[:2000], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(2000, nil),
				raw.EXPECT().WritePacket(buf.Data[2000:], peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, unix.EMSGSIZE),
			)
			q.Send(buf, 2000, protocol.ECNNon, sendMetadata{pathGeneration: 9})
			startAndFinishQueue(t, q, nil)

			_, _, pending := feedback.take()
			require.False(t, pending)
			require.Len(t, wake, 1)
			require.Nil(t, h.JumboAckRefusalAwaitingMTU())
			require.Zero(t, h.GetAlarmTimeout())
			require.Nil(t, h.GetAckFrame(protocol.Encryption1RTT, monotime.Now(), true))
		})
	})
}

// Observe the successful prefix from inside the final write, before the
// fallback can return or settle the train as a whole.
func TestSendQueueGSOScalarLossProgress(t *testing.T) {
	tc, now := newGSOEmissionTest(t, false)
	c := tc.conn
	size := gsoDatagramPayloadSize(tc)
	queueGSOTestDatagrams(t, c, gsoTestPayloads(size, size, size, size, size))
	require.NoError(t, c.triggerSending(now).err)
	q := c.emission.queue.(*sendQueue)
	require.Len(t, q.queue, 1)
	entry := <-q.queue

	require.Len(t, decodeGSOTestWrite(t, c, entry).packets, 5)
	segment := int(entry.gsoSize)
	_, fourth, _, _, err := wire.ParseShortHeader(entry.buf.Data[3*segment:], c.connIDManager.Get().Len())
	require.NoError(t, err)
	raw := NewMockRawConn(gomock.NewController(t))
	raw.EXPECT().LocalAddr()
	peer := &net.UDPAddr{}
	writer := newSendQueue(newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger), nil).(*sendQueue)
	gomock.InOrder(
		raw.EXPECT().WritePacket(entry.buf.Data, peer, gomock.Any(), entry.gsoSize, entry.ecn).Return(0, errGSO),
		raw.EXPECT().WritePacket(gomock.Any(), peer, gomock.Any(), uint16(0), entry.ecn).Return(segment, nil).Times(4),
		raw.EXPECT().WritePacket(gomock.Any(), peer, gomock.Any(), uint16(0), entry.ecn).DoAndReturn(func([]byte, net.Addr, []byte, uint16, protocol.ECN) (int, error) {
			_, err := c.sentPacketHandler.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: fourth, Largest: fourth}}}, protocol.Encryption1RTT, now.Add(100*time.Millisecond))
			require.NoError(t, err)
			require.EqualValues(t, 1, c.ConnectionStats().PacketsLost)
			require.EqualValues(t, segment, c.ConnectionStats().BytesLost)
			return 0, unix.EMSGSIZE
		}),
	)
	err = writer.writeEntry(entry)
	entry.release()
	require.NoError(t, err)
	require.EqualValues(t, 1, c.ConnectionStats().PacketsLost)

	// A newer ACK crosses the time threshold for every remaining packet
	// in the train. The refused fifth packet retires without a charge.
	queueGSOTestDatagrams(t, c, gsoTestPayloads(size))
	require.NoError(t, c.triggerSending(now.Add(200*time.Millisecond)).err)
	require.Len(t, q.queue, 1)
	later := <-q.queue
	defer later.release()
	_, pn, _, _, err := wire.ParseShortHeader(later.buf.Data, c.connIDManager.Get().Len())
	require.NoError(t, err)
	require.NoError(t, newSendQueue(&fakeBatchSendConn{}, nil).(*sendQueue).writeEntry(later))
	_, err = c.sentPacketHandler.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}, protocol.Encryption1RTT, now.Add(300*time.Millisecond))
	require.NoError(t, err)
	require.False(t, c.sentPacketHandler.QueueProbePacket(protocol.Encryption1RTT))
	require.EqualValues(t, 3, c.ConnectionStats().PacketsLost)
	require.EqualValues(t, 3*segment, c.ConnectionStats().BytesLost)
}
