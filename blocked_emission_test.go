package quic

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

func TestEmissionBlockedCreditChanges(t *testing.T) {
	for _, stage := range []string{"queued", "beforeLoss", "afterLoss", "unchanged", "uniOnly", "lateLoss", "oldLossOnly"} {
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
				t.Helper()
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
				if stage == "lateLoss" || stage == "oldLossOnly" {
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
					if stage == "oldLossOnly" {
						// Only the unchanged bidi limit can retry while the new reports are in flight.
						want = want[2:3]
					} else {
						loseBlockedReports(newer)
					}
				}
				if stage == "uniOnly" {
					setStreams(protocol.StreamTypeUni, 2)
					want = want[:3]
				}
				if stage == "beforeLoss" {
					advance()
				}
				loseBlockedReports(p)
			}
			if stage == "queued" || stage == "afterLoss" {
				advance()
			}
			p = compose(1200)
			switch stage {
			case "unchanged", "uniOnly", "lateLoss", "oldLossOnly":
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

func loseBlockedReports(p payload) {
	for _, f := range p.frames {
		f.Handler.OnLost(f.Frame)
	}
}

func requireBlockedFrames(t *testing.T, want, got []ackhandler.Frame) {
	t.Helper()
	expected := make([]wire.Frame, len(want))
	for i, f := range want {
		expected[i] = f.Frame
	}
	checkBlockedReports(t, payload{frames: got}, expected)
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
	loseBlockedReports(early)
	require.Empty(t, composeBlockedPayload(c, 1200).frames)
	loseBlockedReports(next)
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

func TestStreamsMapCancelledBlockedReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		f := newTestFramerWithSendCredit()
		var lost ackhandler.Frame
		m := newOutgoingStreamsMap(protocol.StreamTypeUni, func(id protocol.StreamID) *mockStream { return &mockStream{id: id} }, func(r *blockedReport) {
			r.framer = f
			f.queueBlocked(r)
			if r.frame.(*wire.StreamsBlockedFrame).StreamLimit == 1 && ctx.Err() == nil {
				// SetMaxStream still owns the map lock. Cancel both waiters before
				// either can consume the grant, with its report already in flight.
				frames, _ := f.AppendControlFrames(nil, 1200, monotime.Now(), protocol.Version1)
				require.Len(t, frames, 1)
				lost = frames[0]
				cancel()
			}
		}, protocol.PerspectiveClient)
		results := make(chan error, 2)
		for range 2 {
			go func() { _, err := m.OpenStreamSync(ctx); results <- err }()
		}
		synctest.Wait()
		m.SetMaxStream(protocol.FirstOutgoingUniStreamClient)
		for range 2 {
			require.ErrorIs(t, <-results, context.Canceled)
		}
		require.NotNil(t, lost.Handler)
		lost.Handler.OnLost(lost.Frame)
		frames, _ := f.AppendControlFrames(nil, 1200, monotime.Now(), protocol.Version1)
		require.Empty(t, frames)
		_, err := m.OpenStream()
		require.NoError(t, err)
		_, err = m.OpenStream()
		require.ErrorIs(t, err, &StreamLimitReachedError{})
		frames, _ = f.AppendControlFrames(nil, 1200, monotime.Now(), protocol.Version1)
		require.Len(t, frames, 1)
		require.Equal(t, lost.Frame, frames[0].Frame)
	})
}

func TestEmissionBlockedIndependentStreams(t *testing.T) {
	c := newEmissionTestConnection(t, false).conn
	c.peerParams = &wire.TransportParameters{}
	c.connFlowController.UpdateSendWindow(100)
	c.streamsMap.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 2})
	open := func() *SendStream {
		t.Helper()
		s, err := c.OpenUniStream()
		require.NoError(t, err)
		_, err = s.Write([]byte("pending"))
		require.NoError(t, err)
		return s
	}
	first, second := open(), open()
	want := []wire.Frame{&wire.StreamDataBlockedFrame{StreamID: first.StreamID()}, &wire.StreamDataBlockedFrame{StreamID: second.StreamID()}}
	initial := composeBlockedPayload(c, 1200)
	checkBlockedReports(t, initial, want)
	loseBlockedReports(initial)
	require.NoError(t, c.streamsMap.HandleMaxStreamDataFrame(&wire.MaxStreamDataFrame{StreamID: first.StreamID(), MaximumStreamData: 100}))
	next := composeBlockedPayload(c, 1200)
	checkBlockedReports(t, next, want[1:])
	require.Len(t, next.streamFrames, 1)
	require.Equal(t, first.StreamID(), next.streamFrames[0].Frame.StreamID)
	require.Equal(t, []byte("pending"), next.streamFrames[0].Frame.Data)
	require.False(t, c.framer.HasData())
}

func TestEmissionBlockedStandaloneFIN(t *testing.T) {
	for _, tc := range []struct {
		name    string
		budget  protocol.ByteCount
		written int
	}{
		{"overflow", 1000, 998}, {"loss", 1200, 998}, {"buffered", 1200, 999},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newEmissionTestConnection(t, false).conn
			c.peerParams = &wire.TransportParameters{InitialMaxStreamDataUni: 998}
			c.connFlowController.UpdateSendWindow(2000)
			c.streamsMap.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 1})
			s, err := c.OpenUniStream()
			require.NoError(t, err)
			_, err = s.Write(make([]byte, tc.written))
			require.NoError(t, err)
			first := composeBlockedPayload(c, tc.budget)
			require.Len(t, first.streamFrames, 1)
			require.EqualValues(t, 998, first.streamFrames[0].Frame.DataLen())
			require.False(t, first.streamFrames[0].Frame.Fin)
			require.NoError(t, s.Close())
			want := []wire.Frame{&wire.StreamDataBlockedFrame{StreamID: s.StreamID(), MaximumStreamData: 998}}
			if tc.budget == 1000 {
				require.Empty(t, first.frames)
			} else {
				checkBlockedReports(t, first, want)
				loseBlockedReports(first)
			}
			next := composeBlockedPayload(c, 1200)
			if tc.written > 998 {
				checkBlockedReports(t, next, want)
				require.Empty(t, next.streamFrames)
				return
			}
			require.Empty(t, next.frames)
			require.Len(t, next.streamFrames, 1)
			fin := next.streamFrames[0].Frame
			require.True(t, fin.Fin)
			require.Zero(t, fin.DataLen())
			require.EqualValues(t, 998, fin.Offset)
		})
	}
}

func TestEmissionBlockedSmallResetAfterDatagram(t *testing.T) {
	c := newEmissionTestConnection(t, false).conn
	c.peerParams = &wire.TransportParameters{}
	c.streamsMap.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: 1})
	s, err := c.OpenUniStream()
	require.NoError(t, err)
	s.CancelWrite(7)
	dg := &wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, 1167)}
	require.EqualValues(t, 1170, dg.Length(protocol.Version1))
	require.NoError(t, c.datagramQueue.Add(dg))
	p := composeBlockedPayload(c, 1200)
	require.Len(t, p.frames, 2)
	require.ElementsMatch(t, []wire.Frame{dg, &wire.ResetStreamFrame{StreamID: s.StreamID(), ErrorCode: 7}}, []wire.Frame{p.frames[0].Frame, p.frames[1].Frame})
}

func TestEmissionBlockedAfterDatagram(t *testing.T) {
	for _, tc := range []struct {
		name  string
		typ   protocol.StreamType
		space int
	}{
		{"uni", protocol.StreamTypeUni, 24},
		{"bidiExactFit", protocol.StreamTypeBidi, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newEmissionTestConnection(t, false).conn
			c.peerParams = &wire.TransportParameters{InitialMaxStreamDataUni: 998, InitialMaxStreamDataBidiRemote: 998}
			c.connFlowController.UpdateSendWindow(2000)
			c.streamsMap.HandleMaxStreamsFrame(&wire.MaxStreamsFrame{Type: tc.typ, MaxStreamNum: 1})
			var s *SendStream
			var bidi *Stream
			var err error
			if tc.typ == protocol.StreamTypeUni {
				s, err = c.OpenUniStream()
				require.NoError(t, err)
			} else {
				bidi, err = c.OpenStream()
				require.NoError(t, err)
				s = bidi.sendStr
			}
			_, err = s.Write(make([]byte, 1000))
			require.NoError(t, err)
			first := composeBlockedPayload(c, 1000)
			require.Len(t, first.streamFrames, 1)
			require.EqualValues(t, 998, first.streamFrames[0].Frame.DataLen())
			require.Empty(t, first.frames)

			// The low stream ID and two-byte limit make this a four-byte report.
			report := &wire.StreamDataBlockedFrame{StreamID: s.StreamID(), MaximumStreamData: 998}
			require.EqualValues(t, 4, report.Length(protocol.Version1))
			pack := func(space int, extra ...wire.Frame) {
				t.Helper()
				dg := &wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, 1200-space-3)}
				require.EqualValues(t, 1200-space, dg.Length(protocol.Version1))
				require.NoError(t, c.datagramQueue.Add(dg))
				p := composeBlockedPayload(c, 1200)
				var got []wire.Frame
				for _, f := range p.frames {
					got = append(got, f.Frame)
				}
				require.ElementsMatch(t, append([]wire.Frame{dg}, extra...), got)
			}
			if bidi != nil {
				// The receive half's STOP_SENDING still waits for ordinary control space.
				bidi.CancelRead(7)
				pack(3)
			}
			pack(tc.space, report)
			next := composeBlockedPayload(c, 1200)
			if bidi != nil {
				require.Len(t, next.frames, 1)
				require.Equal(t, &wire.StopSendingFrame{StreamID: s.StreamID(), ErrorCode: 7}, next.frames[0].Frame)
			} else {
				require.Empty(t, next.frames)
			}
		})
	}
}
