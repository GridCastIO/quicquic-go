//go:build linux

package quic

import (
	"net"
	"os"
	"testing"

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
