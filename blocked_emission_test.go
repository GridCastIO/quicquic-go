package quic

import (
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

func TestEmissionBlockedCreditChanges(t *testing.T) {
	for _, stage := range []string{"queued", "beforeLoss", "afterLoss", "unchanged", "uniOnly", "lateLoss"} {
		t.Run(stage, func(t *testing.T) {
			c := newEmissionTestConnection(t, false).conn
			c.peerParams = &wire.TransportParameters{InitialMaxStreamDataUni: 998}
			c.connFlowController.UpdateSendWindow(998)
			setStreams := func(typ protocol.StreamType, n protocol.StreamNum) {
				c.streamsMap.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: typ, MaxStreamNum: n})
			}
			setStreams(protocol.StreamTypeUni, 1)
			s, err := c.OpenUniStream()
			require.NoError(t, err)
			_, err = s.Write(make([]byte, 1000))
			require.NoError(t, err)
			compose := func(size protocol.ByteCount) payload { return composeBlockedPayload(c, size) }
			// The first payload fits 998 bytes and its STREAM header exactly.
			p := compose(1000)
			require.Len(t, p.streamFrames, 1)
			require.EqualValues(t, 998, p.streamFrames[0].Frame.DataLen())
			require.Empty(t, p.frames)
			var limit *StreamLimitReachedError
			_, err = c.OpenUniStream()
			require.ErrorAs(t, err, &limit)
			_, err = c.OpenStream()
			require.ErrorAs(t, err, &limit)
			advance := func() {
				c.connFlowController.UpdateSendWindow(2000)
				require.NoError(t, c.streamsMap.HandleMaxStreamDataFrame(&wire.MaxStreamDataFrame{StreamID: s.StreamID(), MaximumStreamData: 2000}))
				setStreams(protocol.StreamTypeUni, 2)
				setStreams(protocol.StreamTypeBidi, 1)
			}
			want := []wire.Frame{
				&wire.DataBlockedFrame{MaximumData: 998},
				&wire.StreamDataBlockedFrame{StreamID: s.StreamID(), MaximumStreamData: 998},
				&wire.StreamsBlockedFrame{Type: protocol.StreamTypeBidi, StreamLimit: 0},
				&wire.StreamsBlockedFrame{Type: protocol.StreamTypeUni, StreamLimit: 1},
			}
			if stage != "queued" {
				p = compose(1200)
				checkBlockedReports(t, p, want)
				if stage == "lateLoss" {
					c.connFlowController.UpdateSendWindow(999)
					s.updateSendWindow(999)
					setStreams(protocol.StreamTypeUni, 2)
					_, err = c.OpenUniStream()
					require.NoError(t, err)
					_, err = c.OpenUniStream()
					require.ErrorAs(t, err, &limit)
					newer := compose(1200)
					want[0] = &wire.DataBlockedFrame{MaximumData: 999}
					want[1] = &wire.StreamDataBlockedFrame{StreamID: s.StreamID(), MaximumStreamData: 999}
					want[3] = &wire.StreamsBlockedFrame{Type: protocol.StreamTypeUni, StreamLimit: 2}
					checkBlockedReports(t, newer, []wire.Frame{want[0], want[1], want[3]})
					for _, f := range newer.frames {
						f.Handler.OnLost(f.Frame)
					}
				}
				if stage == "uniOnly" {
					setStreams(protocol.StreamTypeUni, 2)
					want = want[:3]
				}
				if stage == "beforeLoss" {
					advance()
				}
				for _, f := range p.frames {
					f.Handler.OnLost(f.Frame)
				}
			}
			if stage == "queued" || stage == "afterLoss" {
				advance()
			}
			p = compose(1200)
			switch stage {
			case "unchanged", "uniOnly", "lateLoss":
				checkBlockedReports(t, p, want)
			default:
				require.Empty(t, p.frames)
				require.Len(t, p.streamFrames, 1)
				require.EqualValues(t, 2, p.streamFrames[0].Frame.DataLen())
			}
			require.False(t, c.framer.HasData())

		})
	}
}

func requireBlockedFrames(t *testing.T, want, got []ackhandler.Frame) {
	t.Helper()
	require.Len(t, got, len(want))
	for i, f := range want {
		require.NotNil(t, got[i].Handler)
		require.Equal(t, f.Frame, got[i].Frame)
	}
}

func composeBlockedPayload(c *Conn, size protocol.ByteCount) payload {
	var p payload
	c.emission.packer.composeNextPacketInto(nil, ackhandler.AckCarriage{}, size, false, false, false, false, monotime.Now(), protocol.Version1, nil, &p)
	return p
}

func checkBlockedReports(t *testing.T, p payload, want []wire.Frame) {
	t.Helper()
	got := make([]wire.Frame, 0, len(p.frames))
	for _, f := range p.frames {
		require.NotNil(t, f.Handler)
		got = append(got, f.Frame)
	}
	require.ElementsMatch(t, want, got)
}

func TestEmissionBlockedReplacement(t *testing.T) {
	c := newEmissionTestConnection(t, false).conn
	c.peerParams = &wire.TransportParameters{}
	open := func() *SendStream {
		t.Helper()
		c.streamsMap.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 1})
		s, err := c.OpenUniStream()
		require.NoError(t, err)
		_, err = s.Write([]byte("pending"))
		require.NoError(t, err)
		_, err = c.OpenUniStream()
		require.ErrorIs(t, err, &StreamLimitReachedError{})
		return s
	}
	old := open()
	want := []wire.Frame{&wire.DataBlockedFrame{}, &wire.StreamDataBlockedFrame{StreamID: old.StreamID()}, &wire.StreamsBlockedFrame{Type: protocol.StreamTypeUni, StreamLimit: 1}}
	early := composeBlockedPayload(c, 1200)
	checkBlockedReports(t, early, want)
	c.dropEncryptionLevel(protocol.Encryption0RTT, monotime.Now())
	c.streamsMap.UseResetMaps()
	fresh := open()
	require.Equal(t, old.StreamID(), fresh.StreamID())
	next := composeBlockedPayload(c, 1200)
	checkBlockedReports(t, next, want)
	for _, f := range early.frames {
		f.Handler.OnLost(f.Frame)
	}
	require.Empty(t, composeBlockedPayload(c, 1200).frames)
	for _, f := range next.frames {
		f.Handler.OnLost(f.Frame)
	}
	fresh.CancelWrite(7)
	p := composeBlockedPayload(c, 1200)
	require.Len(t, p.frames, 3)
	var got []wire.Frame
	for _, f := range p.frames {
		if _, ok := f.Frame.(*wire.ResetStreamFrame); !ok {
			got = append(got, f.Frame)
		}
	}
	require.ElementsMatch(t, []wire.Frame{want[0], want[2]}, got)
}
