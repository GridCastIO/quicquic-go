//go:build linux || darwin || windows

package quic

import (
	"bytes"
	"net"
	"testing"
	"testing/synctest"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/testutils"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestOrdinaryAckRetriesRefusedJumboDatagram(t *testing.T) {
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
