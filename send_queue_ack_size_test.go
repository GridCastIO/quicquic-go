//go:build linux || darwin || windows

package quic

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/monotime"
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

func TestOrdinaryAckRepeatedSmallWriteRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := &Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true}
		require.NoError(t, config.ConfigureAckFrequencyV1(true, 0))
		tc := newConfiguredEmissionTestConnection(t, false, config)
		c := tc.conn
		h := &c.receivedPacketHandler
		start := monotime.Now()
		for i := range protocol.MaxNumAckRanges {
			require.NoError(t, h.ReceivedPacket(protocol.PacketNumber(4+2*i), protocol.ECNNon, protocol.Encryption1RTT, start, false))
		}
		// The one-shot request must report packet 0 even though ordinary history is full.
		h.QueueImmediateAck()
		require.NoError(t, h.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, start, true))
		// Join the two lowest retained ranges so the one-shot and all ordinary
		// ranges fit in the same ACK. Packet 0 still requires the one-shot.
		require.NoError(t, h.ReceivedPacket(5, protocol.ECNNon, protocol.Encryption1RTT, start, false))
		pto := c.rttStats.PTO(true)
		var writes [][]byte
		var elapsed []time.Duration
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b []byte, _ uint16, _ protocol.ECN) error {
			writes = append(writes, bytes.Clone(b))
			elapsed = append(elapsed, monotime.Now().Sub(start))
			switch len(writes) {
			case 1, 2, 3:
				return testutils.SendMsgSizeErr
			case 4:
				return nil
			default:
				return errors.New("unexpected write after ACK acceptance")
			}
		}).AnyTimes()
		done := make(chan error, 1)
		go func() { done <- c.run() }()
		defer func() {
			tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
			c.destroy(nil)
			synctest.Wait()
			require.NoError(t, <-done)
		}()
		c.scheduleSending()
		synctest.Wait()
		t.Logf("socket attempts after start: %v", elapsed)
		require.Equal(t, []time.Duration{0, 0, 0, 0}, elapsed)
		require.Zero(t, h.GetAlarmTimeout())
		time.Sleep(pto)
		synctest.Wait()
		parser := wire.NewFrameParser(false, false, true)
		require.Len(t, writes, 4)
		for _, b := range writes {
			hdr, _, _, _, err := wire.ParseShortHeader(b, c.connIDManager.Get().Len())
			require.NoError(t, err)
			payload := b[hdr : len(b)-7] // transparent test sealer's tag
			typ, n, err := parser.ParseType(payload, protocol.Encryption1RTT)
			require.NoError(t, err)
			require.True(t, typ.IsAckFrameType())
			require.LessOrEqual(t, len(b), 1200)
			ack, _, err := parser.ParseAckFrame(typ, payload[n:], protocol.Encryption1RTT, protocol.Version1)
			require.NoError(t, err)
			require.Len(t, ack.AckRanges, protocol.MaxNumAckRanges)
			require.True(t, ack.AcksPacket(0))
			require.True(t, ack.AcksPacket(5))
			for j := 0; j < protocol.MaxNumAckRanges; j++ {
				require.True(t, ack.AcksPacket(protocol.PacketNumber(4+2*j)))
			}
		}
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
