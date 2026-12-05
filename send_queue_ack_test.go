package quic

import (
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func fillProtectedAckRanges(t *testing.T, received *ackhandler.ReceivedPacketHandler) {
	t.Helper()
	require.NoError(t, received.HandleAckFrequency(&wire.AckFrequencyFrame{RequestMaxAckDelay: time.Millisecond}))
	for i := range protocol.MaxNumAckRanges {
		require.NoError(t, received.ReceivedPacket(protocol.PacketNumber(2*i), protocol.ECNNon, protocol.Encryption1RTT, monotime.Now(), true))
	}
}

func bindQueuedAck(t *testing.T, buf *packetBuffer, end int) (*ackhandler.ReceivedPacketHandler, chan struct{}) {
	t.Helper()
	received := ackhandler.NewReceivedPacketHandler(utils.DefaultLogger)
	received.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	fillProtectedAckRanges(t, received)
	require.NotNil(t, received.GetAckFrame(protocol.Encryption1RTT, monotime.Now(), true))
	wake := make(chan struct{}, 1)
	report := received.TakeAckSubmission(0)
	require.NotNil(t, report)
	buf.ackReport = &queuedAckReport{receipt: report, wake: wake, end: end}
	return received, wake
}

func expectQueuedAck(t *testing.T, buf *packetBuffer, end int) func(accepted bool) {
	t.Helper()
	received, wake := bindQueuedAck(t, buf, end)
	return func(accepted bool) {
		t.Helper()
		require.Len(t, wake, 1)
		require.False(t, received.IsPotentiallyDuplicateOnPath(0, 130))
		allow, _ := received.AckRangeAdmission(130)
		require.Equal(t, accepted, allow)
		retry := received.GetAckFrame(protocol.Encryption1RTT, monotime.Now(), true)
		require.Equal(t, !accepted, retry != nil)
	}
}

// Only the Windows OOB write owner qualifies this return-count quirk.
type zeroCountScalarConn struct{ *MockRawConn }

func (zeroCountScalarConn) scalarZeroMayHaveSubmitted(net.Addr) bool { return true }

func TestSendQueueAmbiguousScalarAck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw := NewMockRawConn(gomock.NewController(t))
		raw.EXPECT().LocalAddr()
		peer := &net.UDPAddr{}
		// Both the registered external socket and the address policy still own
		// their ordinary write. Neither can resolve the wrapper's result.
		wrapped := &packetPolicyConn{rawConn: &externalPacketConn{rawConn: zeroCountScalarConn{raw}, config: &externalPacketIO{}}}
		q := newSendQueue(newSendConn(wrapped, peer, packetInfo{}, utils.DefaultLogger), nil)
		buf := getPacketWithContents([]byte("ack"))
		received, wake := bindQueuedAck(t, buf, len(buf.Data))
		raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, nil)
		q.Send(buf, 0, protocol.ECNNon, sendMetadata{})
		startAndFinishQueue(t, q, nil)
		require.Len(t, wake, 1)
		allow, _ := received.AckRangeAdmission(130)
		require.False(t, allow, "a zero-byte callback cannot retire the protected ranges")
		now := monotime.Now()
		require.Nil(t, received.GetAckFrame(protocol.Encryption1RTT, now, true), "the socket completion alone must not issue another copy")
		require.True(t, received.GetAlarmTimeout().After(now))
	})
}

func TestSendQueueAckBatchAcceptedPrefix(t *testing.T) {
	for _, tc := range []struct {
		name    string
		carrier int
		want    bool
	}{
		{"accepted prefix", 0, true},
		{"unknown suffix", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn := &fakeBatchSendConn{accept: func(int, [][]byte) (int, error) { return 1, assert.AnError }}
				q := newSendQueue(conn, nil)
				var check func(bool)
				for i := range 2 {
					buf := getPacketWithContents([]byte{byte(i)})
					if i == tc.carrier {
						check = expectQueuedAck(t, buf, 1)
					}
					q.Send(buf, 0, protocol.ECNNon, sendMetadata{})
				}
				startAndFinishQueue(t, q, assert.AnError)
				check(tc.want)
				require.Empty(t, conn.writes)
			})
		})
	}
}

func TestSendQueueAckScalarAndGSO(t *testing.T) {
	for _, tc := range []struct {
		name string
		gso  uint16
		end  int
		n    int
		want bool
	}{
		{"scalar accepted", 0, 6, 6, true},
		{"scalar short", 0, 6, 3, false},
		{"GSO accepted", 3, 6, 6, true},
		{"GSO short", 3, 3, 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw := NewMockRawConn(gomock.NewController(t))
				raw.EXPECT().LocalAddr()
				peer := &net.UDPAddr{}
				q := newSendQueue(newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger), nil)
				buf := getPacketWithContents([]byte("abcdef"))
				check := expectQueuedAck(t, buf, tc.end)
				raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), tc.gso, protocol.ECNNon).Return(tc.n, nil)
				q.Send(buf, tc.gso, protocol.ECNNon, sendMetadata{})
				startAndFinishQueue(t, q, nil)
				check(tc.want)
			})
		})
	}
}
