package quic

import (
	"bytes"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/testutils"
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

func expectQueuedAck(t *testing.T, buf *packetBuffer, end int) func(accepted bool) {
	t.Helper()
	received := ackhandler.NewReceivedPacketHandler(utils.DefaultLogger)
	received.EnableAckFrequency(time.Millisecond, utils.NewRTTStats())
	fillProtectedAckRanges(t, received)
	require.NotNil(t, received.GetAckFrame(protocol.Encryption1RTT, monotime.Now(), true))
	wake := make(chan struct{}, 1)
	report := received.TakeAckSubmission()
	require.NotNil(t, report)
	buf.ackReport = &queuedAckReport{receipt: report, wake: wake, end: end}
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

func TestOrdinaryAckRetriesRefusedJumboDatagram(t *testing.T) {
	if !isSendMsgSizeErr(testutils.SendMsgSizeErr) {
		t.Skip("socket size refusal feedback is unavailable on this platform")
	}
	synctest.Test(t, func(t *testing.T) {
		config := &Config{InitialPacketSize: 1232, EnableDatagrams: true}
		require.NoError(t, config.ConfigureAckFrequencyV1(true, 0))
		tc := newConfiguredEmissionTestConnection(t, false, config)
		c := tc.conn
		setJumboRefusalEmission(t, c)
		fillProtectedAckRanges(t, &c.receivedPacketHandler)
		require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{'x'}, 3000)}))
		var writes [][]byte
		release := make(chan struct{})
		released := false
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, _ uint16, _ protocol.ECN) error {
			writes = append(writes, bytes.Clone(b))
			if len(b) > protocol.MaxPacketBufferSize {
				<-release
				return testutils.SendMsgSizeErr
			}
			return nil
		}).AnyTimes()
		done := make(chan error, 1)
		go func() { done <- c.run() }()
		defer func() {
			if !released {
				close(release)
			}
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			c.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-done)
		}()
		c.scheduleSending()
		synctest.Wait()
		require.Len(t, writes, 1)
		require.Greater(t, len(writes[0]), protocol.MaxPacketBufferSize)
		allow, _ := c.receivedPacketHandler.AckRangeAdmission(130)
		require.False(t, allow, "socket still holds the protected report")
		close(release)
		released = true
		synctest.Wait()
		allow, _ = c.receivedPacketHandler.AckRangeAdmission(130)
		require.True(t, allow)

		parser := wire.NewFrameParser(true, false, true)
		reports := 0
		for _, data := range writes {
			hdr, _, _, _, err := wire.ParseShortHeader(data, c.connIDManager.Get().Len())
			require.NoError(t, err)
			frames := data[hdr : len(data)-7] // transparent test sealer's tag
			typ, n, err := parser.ParseType(frames, protocol.Encryption1RTT)
			require.NoError(t, err)
			if !typ.IsAckFrameType() {
				continue
			}
			ack, k, err := parser.ParseAckFrame(typ, frames[n:], protocol.Encryption1RTT, protocol.Version1)
			require.NoError(t, err)
			require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
			for i := range protocol.MaxNumAckRanges {
				require.True(t, ack.AcksPacket(protocol.PacketNumber(2*i)))
			}
			if reports == 0 {
				typ, _, err := parser.ParseType(frames[n+k:], protocol.Encryption1RTT)
				require.NoError(t, err)
				require.True(t, typ.IsDatagramFrameType())
			} else {
				require.LessOrEqual(t, len(data), int(c.maxPacketSize()))
			}
			reports++
		}
		require.Equal(t, 2, reports)
		require.LessOrEqual(t, int(c.maxPacketSize()), protocol.MaxPacketBufferSize)
	})
}

func TestSendQueueAckGSOFallback(t *testing.T) {
	if !platformSupportsGSO {
		t.Skip("scalar GSO fallback requires Linux")
	}
	for _, tc := range []struct {
		name string
		end  int
		want bool
	}{
		{"carrier accepted before refusal", 3, true},
		{"carrier refused after accepted prefix", 6, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw := NewMockRawConn(gomock.NewController(t))
				raw.EXPECT().LocalAddr()
				peer := &net.UDPAddr{}
				q := newSendQueue(newSendConn(raw, peer, packetInfo{}, utils.DefaultLogger), nil)
				buf := getPacketWithContents([]byte("abcdef"))
				check := expectQueuedAck(t, buf, tc.end)
				gomock.InOrder(
					raw.EXPECT().WritePacket(buf.Data, peer, gomock.Any(), uint16(3), protocol.ECNNon).Return(0, errGSO),
					raw.EXPECT().WritePacket([]byte("abc"), peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(3, nil),
					raw.EXPECT().WritePacket([]byte("def"), peer, gomock.Any(), uint16(0), protocol.ECNNon).Return(0, testutils.SendMsgSizeErr),
				)
				q.Send(buf, 3, protocol.ECNNon, sendMetadata{})
				startAndFinishQueue(t, q, nil)
				check(tc.want)
			})
		})
	}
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
