package quic

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// namedDatagram records its name when recovery returns its frame.
type namedDatagram struct {
	name     string
	returned *[]string
}

func (*namedDatagram) OnAcked(wire.Frame)  {}
func (d *namedDatagram) OnLost(wire.Frame) { *d.returned = append(*d.returned, d.name) }

// The peer can retire a connection ID before or while the queue submits datagrams
// built with it. Only datagrams that provably never entered the socket go back to
// recovery. An accepted or uncertain datagram keeps its outcome, and so does one
// refused for another reason.
func TestSendQueueConnIDRetirement(t *testing.T) {
	const nameLen = 2 // every datagram is its own two-byte name
	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}
	local := packetInfo{addr: netip.MustParseAddr("127.0.0.1")}
	errWrite := errors.New("write failed after unknown progress")

	type entry struct {
		sequence  uint64
		datagrams string // more than one name makes a segmented send
	}
	// result scripts one socket call. A call without a script accepts everything.
	type result struct {
		accepted int // datagrams
		err      error
		retire   bool // the peer's frame is processed during the call
		fence    bool // another candidate wins during the call
	}
	for _, test := range []struct {
		name     string
		retired  bool // before the queue runs
		batch    bool
		targeted bool
		linux    bool // the only platform with GSO fallback and a permission retry
		entries  []entry
		script   []result
		calls    []string
		returned []string
		err      error
	}{
		{
			name:     "write in progress completes",
			entries:  []entry{{1, "a0"}, {1, "b0"}, {2, "c0"}},
			script:   []result{{accepted: 1, retire: true}},
			calls:    []string{"a0", "c0"},
			returned: []string{"b0"},
		},
		{
			name:     "batch ends at a retired entry",
			batch:    true,
			retired:  true,
			entries:  []entry{{2, "a0"}, {2, "b0"}, {1, "c0"}, {1, "d0"}, {2, "e0"}, {2, "f0"}},
			calls:    []string{"a0b0", "e0f0"},
			returned: []string{"c0", "d0"},
		},
		{
			// One check of one permit then authorizes the whole call.
			name:    "batch carries one connection ID",
			batch:   true,
			entries: []entry{{1, "a0"}, {1, "b0"}, {2, "c0"}, {2, "d0"}},
			calls:   []string{"a0b0", "c0d0"},
		},
		{
			name:     "batch accepts a prefix",
			batch:    true,
			entries:  []entry{{1, "a0"}, {1, "b0"}, {1, "c0"}, {1, "d0"}},
			script:   []result{{accepted: 2, retire: true}},
			calls:    []string{"a0b0c0d0"},
			returned: []string{"c0", "d0"},
		},
		{
			name:    "batch progress is uncertain",
			batch:   true,
			entries: []entry{{1, "a0"}, {1, "b0"}, {1, "c0"}},
			script:  []result{{accepted: 1, err: errWrite, retire: true}},
			calls:   []string{"a0b0c0"},
			err:     errWrite,
		},
		{
			name:     "segmented send",
			retired:  true,
			entries:  []entry{{1, "a0a1a2"}, {2, "b0b1"}},
			calls:    []string{"b0b1"},
			returned: []string{"a0", "a1", "a2"},
		},
		{
			name:     "segmented send falls back",
			linux:    true,
			entries:  []entry{{1, "a0a1a2"}},
			script:   []result{{err: errGSO}, {accepted: 1, retire: true}},
			calls:    []string{"a0a1a2", "a0"},
			returned: []string{"a1", "a2"},
		},
		{
			name:    "segmented send falls back after uncertain progress",
			linux:   true,
			entries: []entry{{1, "a0a1a2"}},
			script:  []result{{accepted: 1, err: errGSO, retire: true}},
			calls:   []string{"a0a1a2"},
		},
		{
			name:     "permission retry",
			linux:    true,
			entries:  []entry{{1, "a0"}},
			script:   []result{{err: errNotPermitted, retire: true}},
			calls:    []string{"a0"},
			returned: []string{"a0"},
		},
		{
			name:    "permission retry of a fenced candidate",
			linux:   true,
			entries: []entry{{1, "a0"}},
			script:  []result{{err: errNotPermitted, fence: true}},
			calls:   []string{"a0"},
		},
		{
			name:     "targeted",
			retired:  true,
			targeted: true,
			entries:  []entry{{1, "a0"}, {2, "b0"}},
			calls:    []string{"b0"},
			returned: []string{"a0"},
		},
		{
			name:     "targeted permission retry",
			targeted: true,
			linux:    true,
			entries:  []entry{{1, "a0"}},
			script:   []result{{err: errNotPermitted, retire: true}},
			calls:    []string{"a0"},
			returned: []string{"a0"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.linux && runtime.GOOS != "linux" {
				t.Skip("only Linux retries this write")
			}
			synctest.Test(t, func(t *testing.T) {
				var cutoff atomic.Uint64
				if test.retired {
					cutoff.Store(2)
				}
				authority := &connAuthority{}
				var calls []string
				submit := func(data []byte) (int, error) {
					calls = append(calls, string(data))
					if len(calls) > len(test.script) {
						return len(data) / nameLen, nil
					}
					r := test.script[len(calls)-1]
					if r.retire {
						cutoff.Store(2)
					}
					if r.fence {
						authority.state.Store(authorityClosing)
					}
					return r.accepted, r.err
				}
				raw := &gsoRebindRawConn{onWrite: func(p []byte, _ net.Addr, _ []byte, _ uint16, _ protocol.ECN) (int, error) {
					n, err := submit(p)
					return n * nameLen, err
				}}
				conn := newSendConn(raw, peer, local, utils.DefaultLogger)
				if test.batch {
					conn, _, _ = newExternalBatchTestSendConn(raw, peer, local, func(_ int, bufs [][]byte, _ []byte, _ *net.UDPAddr) (int, error) {
						return submit(slices.Concat(bufs...))
					})
				}

				recovery := ackhandler.NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false,
					func(protocol.PathID, protocol.PacketNumber) {}, protocol.PerspectiveServer, nil, utils.DefaultLogger)
				wake := make(chan struct{}, 1)
				ackhandler.ObserveRevokedSubmissions(recovery, wake)
				var returned []string
				q := newSendQueue(conn, nil).(*sendQueue)
				q.authority = authority
				for _, e := range test.entries {
					buf := getLargePacketBuffer()
					for name := range slices.Chunk([]byte(e.datagrams), nameLen) {
						buf.Data = append(buf.Data, name...)
						pn := recovery.PopPacketNumber(protocol.Encryption1RTT)
						recovery.SentPacket(monotime.Now(), pn, protocol.InvalidPacketNumber, nil, []ackhandler.Frame{
							{Frame: &wire.PingFrame{}, Handler: &namedDatagram{name: string(name), returned: &returned}},
						}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
						ackhandler.TrackSubmission(recovery, 0, protocol.Encryption1RTT, pn, len(buf.Data), &buf.lossSubmission)
					}
					metadata := sendMetadata{connIDPermit: connIDPermit{retirePriorTo: &cutoff, sequence: e.sequence}}
					if test.targeted {
						metadata.target = newSendTarget(peer, local)
					}
					var gsoSize uint16
					if len(e.datagrams) > nameLen {
						gsoSize = nameLen
					}
					q.Send(buf, gsoSize, protocol.ECNNon, metadata)
				}
				startAndFinishQueue(t, q, test.err)

				require.Equal(t, test.calls, calls)
				require.Equal(t, len(test.returned) > 0, len(wake) == 1, "a revocation wakes the connection")
				ackhandler.SettleRevokedSubmissions(recovery, monotime.Now())
				require.Equal(t, test.returned, returned)
			})
		})
	}
}

// A revoked entry returns its local send credit and reports its protected ACK as
// never sent, so the connection can send both again.
func TestSendQueueConnIDRetirementReleasesEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw := newRecordingRawConn(&net.UDPAddr{IP: net.IPv4zero, Port: 443})
		q := newSendQueue(newSendConn(raw, &net.UDPAddr{}, packetInfo{}, utils.DefaultLogger), nil)
		var cutoff atomic.Uint64
		cutoff.Store(2)
		credit := newLocalSendCredit()
		buf := getPacketWithContents([]byte("revoked"))
		checkAck := expectQueuedAckOutcome(t, buf, len(buf.Data))
		q.Send(buf, 0, protocol.ECNNon, sendMetadata{
			credit:       credit.reserve(100, 1000, true, false),
			connIDPermit: connIDPermit{retirePriorTo: &cutoff, sequence: 1},
		})
		startAndFinishQueue(t, q, nil)

		require.Empty(t, raw.snapshot())
		checkAck(ackOutcomeDiscarded)
		credit.mu.Lock()
		defer credit.mu.Unlock()
		require.Zero(t, credit.pending)
	})
}
