//go:build darwin || linux || freebsd

package quic

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/handshake"
	"github.com/GridCastIO/quicquic-go/internal/mocks"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

var (
	retirementCIDA = protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4}) // sequence 1
	retirementCIDB = protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4}) // sequence 2
	retirementCIDC = protocol.ParseConnectionID([]byte{0xc1, 0xc2, 0xc3, 0xc4}) // sequence 3
)

// retirementPacket is one datagram that entered the socket.
type retirementPacket struct {
	cid       protocol.ConnectionID
	pn        protocol.PacketNumber
	streams   []*wire.StreamFrame
	datagrams []string
	responses [][8]byte
}

// retirementFixture runs the connection loop, packer, recovery and sender over a
// recording socket. Holding a write inside the socket lets a test register and
// queue packets behind it, then deliver a peer frame before any of them is submitted.
type retirementFixture struct {
	tc        *testConnection
	c         *Conn
	unpacker  *MockUnpacker
	peer      *net.UDPAddr
	active    packetInfo
	candidate packetInfo
	stream    *SendStream
	writes    func() [][]byte // every call so far, recorded on entry to the socket
	holdNext  func()          // the next call stays in the socket until release
	release   func()
	validate  func(t *testing.T, reserved protocol.ConnectionID)
	received  protocol.PacketNumber
}

func newNativeRetirementFixture(t *testing.T, spares ...protocol.ConnectionID) *retirementFixture {
	t.Helper()
	f := newRetirementFixture()
	tc, unpacker, socket, _ := newWildcardServerNativeConnection(t, gomock.NewController(t), f.peer, f.active)
	f.tc, f.c, f.unpacker, f.release = tc, tc.conn, unpacker, socket.release
	f.writes = func() [][]byte {
		var data [][]byte
		for _, w := range socket.snapshot() {
			data = append(data, w.data)
		}
		return data
	}
	f.holdNext = func() {
		held := false
		socket.hold = func(recordedNativeWrite) bool {
			first := !held
			held = true
			return first
		}
	}
	f.validate = func(t *testing.T, reserved protocol.ConnectionID) {
		t.Helper()
		validateNativeCandidate(t, tc, unpacker, socket, f.peer, f.candidate, reserved.Len(), reserved, 10, 11)
	}
	f.start(t, spares)
	return f
}

// newQueuedRetirementFixture runs the default sender: sendQueue over a sendConn.
func newQueuedRetirementFixture(t *testing.T, spares ...protocol.ConnectionID) *retirementFixture {
	t.Helper()
	f := newRetirementFixture()
	tc, unpacker, socket := newWildcardServerLegacyConnection(t, gomock.NewController(t), f.peer, f.active)
	f.tc, f.c, f.unpacker, f.release = tc, tc.conn, unpacker, socket.release
	var mu sync.Mutex
	var calls [][]byte
	holding := false
	socket.hold = func(w recordedPacketWrite) bool {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, w.data)
		first := holding
		holding = false
		return first
	}
	f.writes = func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(calls)
	}
	f.holdNext = func() {
		mu.Lock()
		defer mu.Unlock()
		holding = true
	}
	f.validate = func(t *testing.T, reserved protocol.ConnectionID) {
		t.Helper()
		validateLegacyCandidate(t, tc, unpacker, socket, f.peer, f.candidate, reserved.Len(), reserved, 10, 11)
	}
	f.start(t, spares)
	return f
}

func newRetirementFixture() *retirementFixture {
	return &retirementFixture{
		peer:      &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000},
		active:    packetInfo{addr: netip.MustParseAddr("127.0.0.1")},
		candidate: packetInfo{addr: netip.MustParseAddr("127.0.0.2")},
		received:  100,
	}
}

// retirementSenders are the two ways an ordinary connection submits packets.
var retirementSenders = []struct {
	name string
	new  func(*testing.T, ...protocol.ConnectionID) *retirementFixture
}{
	{"native", newNativeRetirementFixture},
	{"queue", newQueuedRetirementFixture},
}

func (f *retirementFixture) start(t *testing.T, spares []protocol.ConnectionID) {
	t.Helper()
	require.Nil(t, f.c.pathCredit, "the connection must stay ordinary")
	configureServerDestConnIDs(t, f.tc, retirementCIDA, spares...)
	f.stream = reliableStream(t, f.c)
	f.c.datagramQueue.setPeerFrameLimit(1200, protocol.Version1)
	f.tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
	done := make(chan error, 1)
	go func() { done <- f.c.run() }()
	t.Cleanup(func() {
		f.release()
		f.c.destroy(nil)
		synctest.Wait()
		require.NoError(t, <-done)
	})
	synctest.Wait()
}

func (f *retirementFixture) receive(t *testing.T, info packetInfo, frame wire.Frame) {
	t.Helper()
	f.received++
	f.unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
		f.received, protocol.PacketNumberLen2, protocol.KeyPhaseZero, makeShortHeaderPayload(t, frame), nil)
	enqueueServerShortPacket(f.c, f.peer, info, 100)
	synctest.Wait()
	require.NoError(t, f.c.Context().Err())
}

func (f *retirementFixture) announce(t *testing.T, sequence, retirePriorTo uint64, cid protocol.ConnectionID) {
	t.Helper()
	f.receive(t, f.active, &wire.NewConnectionIDFrame{
		SequenceNumber: sequence, RetirePriorTo: retirePriorTo, ConnectionID: cid,
		StatelessResetToken: protocol.StatelessResetToken{0xbb, byte(sequence)},
	})
}

// settle lets paced work finish. It advances virtual time by far less than the
// probe timeout of the fixture's one-second RTT, so nothing is retransmitted.
func (f *retirementFixture) settle() {
	time.Sleep(100 * time.Millisecond)
	synctest.Wait()
}

// built counts the packets built so far, whether or not they were submitted. Packet
// numbers can't be subtracted instead, because the sender skips some at random.
func (f *retirementFixture) built() int {
	return int(f.c.ConnectionStats().PacketsSent)
}

// nextPacketNumber separates packets that are already built from later ones.
func (f *retirementFixture) nextPacketNumber() protocol.PacketNumber {
	pn, _ := f.c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
	return pn
}

// packets decodes the calls that entered the socket after the first skip.
func (f *retirementFixture) packets(t *testing.T, skip int) []retirementPacket {
	t.Helper()
	var packets []retirementPacket
	for _, data := range f.writes()[skip:] {
		_, pn, _, _, err := wire.ParseShortHeader(data, retirementCIDA.Len())
		require.NoError(t, err)
		packet := retirementPacket{cid: shortHeaderDestConnID(t, data, retirementCIDA.Len()), pn: pn}
		frames, err := decodeSchedulingFrames(data, retirementCIDA.Len())
		require.NoError(t, err)
		for _, frame := range frames {
			switch frame := frame.(type) {
			case *wire.StreamFrame:
				packet.streams = append(packet.streams, frame)
			case *wire.DatagramFrame:
				packet.datagrams = append(packet.datagrams, string(frame.Data))
			case *wire.PathResponseFrame:
				packet.responses = append(packet.responses, frame.Data)
			}
		}
		packets = append(packets, packet)
	}
	return packets
}

func packetsUsing(packets []retirementPacket, cid protocol.ConnectionID) []protocol.PacketNumber {
	var numbers []protocol.PacketNumber
	for _, packet := range packets {
		if packet.cid == cid {
			numbers = append(numbers, packet.pn)
		}
	}
	return numbers
}

func sentDatagrams(packets []retirementPacket) (sent []string) {
	for _, packet := range packets {
		sent = append(sent, packet.datagrams...)
	}
	return sent
}

// requireStreamOnce asserts that the packets carried every stream byte below
// length exactly once.
func requireStreamOnce(t *testing.T, packets []retirementPacket, length int) {
	t.Helper()
	type span struct{ start, end int }
	var spans []span
	for _, packet := range packets {
		for _, frame := range packet.streams {
			spans = append(spans, span{int(frame.Offset), int(frame.Offset) + len(frame.Data)})
		}
	}
	slices.SortFunc(spans, func(a, b span) int { return a.start - b.start })
	next := 0
	for _, s := range spans {
		require.Equal(t, next, s.start, "stream bytes must be carried exactly once, got %v", spans)
		next = s.end
	}
	require.Equal(t, length, next, "stream bytes must all be carried, got %v", spans)
}

// A NEW_CONNECTION_ID frame that raises Retire Prior To revokes packets that are
// built but not yet submitted. What they carried returns to recovery.
func TestOrdinaryConnIDRetirementRevokesQueuedPackets(t *testing.T) {
	const (
		heldBytes   = 1200
		queuedBytes = 4800
		queued      = 5 // four stream packets and one DATAGRAM behind the held write
	)
	// hold leaves one packet inside the socket and queues the rest behind it, all using A.
	hold := func(t *testing.T, f *retirementFixture) (before int, planned protocol.PacketNumber) {
		t.Helper()
		before = len(f.writes())
		f.holdNext()
		writeAsync(t, f.stream, heldBytes)
		require.Equal(t, before+1, len(f.writes()))
		built := f.built()
		writeAsync(t, f.stream, queuedBytes)
		require.NoError(t, f.c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("unreliable")}))
		synctest.Wait()
		require.Equal(t, before+1, len(f.writes()), "everything else waits behind the held write")
		require.Equal(t, queued, f.built()-built)
		return before, f.nextPacketNumber()
	}

	for _, sender := range retirementSenders {
		t.Run(sender.name+"/replaced", func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := sender.new(t)
				before, planned := hold(t, f)
				f.announce(t, 2, 2, retirementCIDB)
				f.release()
				f.settle()

				sent := f.packets(t, before)
				require.Len(t, packetsUsing(sent, retirementCIDA), 1, "only the write already inside the socket")
				for _, pn := range packetsUsing(sent, retirementCIDB) {
					require.GreaterOrEqual(t, pn, planned, "a revoked packet number stays spent")
				}
				requireStreamOnce(t, sent, heldBytes+queuedBytes)
				require.Empty(t, sentDatagrams(sent), "a revoked DATAGRAM is never replayed")
				require.Zero(t, f.c.ConnectionStats().PacketsLost, "local revocation is not network loss")
			})
		})

		t.Run(sender.name+"/withdrawn without a replacement", func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := sender.new(t, retirementCIDB)
				f.validate(t, retirementCIDB) // the candidate path now reserves the only spare
				before, planned := hold(t, f)
				f.announce(t, 2, 2, retirementCIDB)
				deadline := f.c.activeCIDUnavailableTime()
				require.NotZero(t, deadline)
				f.release()
				f.settle()

				require.Equal(t, before+1, len(f.writes()), "the active route stays silent")
				require.Equal(t, deadline, f.c.activeCIDUnavailableTime(), "revocation must not move the withdrawal deadline")

				f.announce(t, 3, 2, retirementCIDC)
				f.settle()
				sent := f.packets(t, before)
				require.Len(t, packetsUsing(sent, retirementCIDA), 1)
				require.Empty(t, packetsUsing(sent, retirementCIDB), "the candidate keeps its own ID")
				for _, pn := range packetsUsing(sent, retirementCIDC) {
					require.GreaterOrEqual(t, pn, planned)
				}
				requireStreamOnce(t, sent, heldBytes+queuedBytes)
				require.Empty(t, sentDatagrams(sent))
				require.Zero(t, f.c.ConnectionStats().PacketsLost)
			})
		})

		t.Run(sender.name+"/replaced before closing", func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := sender.new(t)
				before, _ := hold(t, f)
				f.announce(t, 2, 2, retirementCIDB)
				closed := make(chan struct{})
				go func() {
					defer close(closed)
					f.c.destroy(nil)
				}()
				synctest.Wait()
				require.NotNil(t, f.c.closeErr.Load(), "the connection closes while the worker is inside the socket")
				built := f.built()
				f.release()
				<-closed
				f.settle()
				require.Len(t, packetsUsing(f.packets(t, before), retirementCIDA), 1, "draining submits none of the revoked packets")
				require.Equal(t, built, f.built(), "a closed connection builds nothing from what they carried")
			})
		})

		t.Run(sender.name+"/still valid", func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := sender.new(t)
				before, planned := hold(t, f)
				f.announce(t, 2, 0, retirementCIDB)
				f.release()
				f.settle()

				var original []protocol.PacketNumber
				for _, pn := range packetsUsing(f.packets(t, before), retirementCIDA) {
					if pn < planned {
						original = append(original, pn)
					}
				}
				require.Len(t, original, 1+queued, "announcing another ID must not disturb queued packets")
				requireStreamOnce(t, f.packets(t, before), heldBytes+queuedBytes)
				require.Equal(t, []string{"unreliable"}, sentDatagrams(f.packets(t, before)))
			})
		})
	}
}

// A path MTU probe refused for its connection ID says nothing about the size it tested.
func TestOrdinaryConnIDRetirementRevokesMTUProbe(t *testing.T) {
	for _, sender := range retirementSenders {
		t.Run(sender.name, func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := sender.new(t)
				before := len(f.writes())
				f.holdNext()
				writeAsync(t, f.stream, 1200)
				require.Equal(t, before+1, len(f.writes()))
				finder := newMTUDiscoverer(f.c.rttStats, 1200, protocol.MaxPacketBufferSize, nil)
				finder.Start(monotime.Now().Add(-time.Minute))
				f.c.mtuDiscoverer = finder
				f.c.scheduleSending()
				synctest.Wait()
				probed := finder.inFlight
				require.Greater(t, probed, protocol.ByteCount(1200), "a probe waits behind the held write")
				require.NotEqual(t, protocol.InvalidByteCount, probed)

				f.announce(t, 2, 2, retirementCIDB)
				f.release()
				f.settle()
				probes := func() (sent []protocol.ConnectionID) {
					for _, data := range f.writes()[before:] {
						if len(data) == int(probed) {
							sent = append(sent, shortHeaderDestConnID(t, data, retirementCIDA.Len()))
						}
					}
					return sent
				}
				require.Empty(t, probes())
				require.Equal(t, protocol.InvalidByteCount, finder.inFlight)
				time.Sleep(mtuProbeDelay * f.c.rttStats.SmoothedRTT())
				synctest.Wait()
				require.Equal(t, []protocol.ConnectionID{retirementCIDB}, probes(), "the search repeats the same size")
			})
		})
	}
}

// Path responses hold no congestion window, but their packet numbers would still
// separate an older packet from a newer acknowledged one.
func TestOrdinaryConnIDRetirementRevokesPathResponses(t *testing.T) {
	for _, sender := range retirementSenders {
		t.Run(sender.name, func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := sender.new(t, retirementCIDB)
				f.validate(t, retirementCIDB)
				before := len(f.writes())
				f.holdNext()
				writeAsync(t, f.stream, 1200)
				require.Equal(t, before+1, len(f.writes()))
				built := f.built()
				for i := range byte(3) { // the packet threshold
					f.receive(t, f.candidate, &wire.PathChallengeFrame{Data: [8]byte{i}})
				}
				require.GreaterOrEqual(t, f.built()-built, 3, "the responses wait behind the held write")

				f.announce(t, 3, 3, retirementCIDC)
				f.release()
				writeAsync(t, f.stream, 100)
				f.settle()
				sent := f.packets(t, before)
				require.Len(t, packetsUsing(sent, retirementCIDA), 1)
				require.Empty(t, packetsUsing(sent, retirementCIDB))
				require.GreaterOrEqual(t, len(sent), 2)
				next := sent[1].pn // directly after the held packet, except for the responses
				f.receive(t, f.active, &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: next, Largest: next}}})
				require.Zero(t, f.c.ConnectionStats().PacketsLost)
			})
		})
	}
}

// Rotation can change the active ID while one send turn is still packing. The
// packets built after it use an ID the peer keeps, so retiring the earlier ID must
// revoke only the earlier packets.
func TestOrdinaryConnIDRetirementKeepsRotatedPackets(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		const heldBytes, queuedBytes, beforeRotation = 1200, 7200, 3
		f := newNativeRetirementFixture(t, retirementCIDB, retirementCIDC)
		// Two spares permit a rotation, which the packet count then triggers.
		f.c.connIDManager.packetsSinceLastChange = 0
		f.c.connIDManager.packetsPerConnectionID = 1 + beforeRotation

		before := len(f.writes())
		f.holdNext()
		writeAsync(t, f.stream, heldBytes)
		require.Equal(t, before+1, len(f.writes()))
		built := f.built()
		// The held write keeps these packets queued, whichever ID they are built with.
		writeAsync(t, f.stream, queuedBytes)
		built, planned := f.built()-built, f.nextPacketNumber()
		require.Greater(t, built, beforeRotation+1, "packing continues after the rotation")
		require.Equal(t, retirementCIDB, f.c.connIDManager.activeConnectionID)

		f.announce(t, 2, 2, retirementCIDB)
		f.release()
		f.settle()

		sent := f.packets(t, before)
		require.Len(t, packetsUsing(sent, retirementCIDA), 1, "only the write already inside the socket")
		var survivors []protocol.PacketNumber
		for _, pn := range packetsUsing(sent, retirementCIDB) {
			if pn < planned {
				survivors = append(survivors, pn)
			}
		}
		require.Len(t, survivors, built-beforeRotation, "packets built after the rotation keep their submission")
		requireStreamOnce(t, sent, heldBytes+queuedBytes)
	})
}

// ownedRequests returns the requests the endpoint owns, including one that is
// inside the socket. The writer must be blocked.
func ownedRequests(endpoint *nativeEndpoint) (requests []endpointRequest) {
	endpoint.do(func(state *endpointState) {
		for i := range state.records {
			if state.records[i].used {
				requests = append(requests, state.records[i].request)
			}
		}
	})
	return requests
}

// segmentedBuffer is one buffer waiting for submission under a single permit.
type segmentedBuffer struct {
	data    []byte
	gsoSize uint16
	permit  connIDPermit
}

// The GSO and BBR constructors pack several datagrams into one buffer, which the
// sender revokes as a whole. A rotation must therefore start another buffer.
func TestSegmentedBuffersCarryOneConnID(t *testing.T) {
	t.Setenv(disableShortGSOSegmentsEnv, "false")
	// Each fixture returns the buffers its sender holds, which must not be submitted.
	native := func(t *testing.T, controller string) (*testConnection, func() []segmentedBuffer) {
		t.Helper()
		tc, sender, socket := nativeProbeRecoveryConnection(t, controller)
		conn := tc.conn.conn.(*nativeOrdinaryConn)
		conn.sendConn = gsoCapableConn{conn.sendConn}
		sender.nativeGSO = true
		socket.hold = nativeProbeHoldAll
		t.Cleanup(socket.release)
		return tc, func() (waiting []segmentedBuffer) {
			for _, request := range ownedRequests(sender.endpoint) {
				for _, member := range request.members {
					waiting = append(waiting, segmentedBuffer{member.buffer.Data, member.gsoSize, request.connIDPermit})
				}
			}
			return waiting
		}
	}
	queue := func(t *testing.T, controller string) (*testConnection, func() []segmentedBuffer) {
		t.Helper()
		conf := &Config{InitialPacketSize: 1200, EnableDatagrams: true}
		require.NoError(t, conf.SetCongestionControlV1(controller))
		tc := newConfiguredEmissionTestConnection(t, true, conf)
		tc.conn.rttStats.UpdateRTT(5*time.Millisecond, 0)
		return tc, func() (waiting []segmentedBuffer) {
			q := tc.conn.emission.queue.(*sendQueue)
			for len(q.queue) > 0 {
				entry := <-q.queue
				waiting = append(waiting, segmentedBuffer{slices.Clone(entry.buf.Data), entry.gsoSize, entry.metadata.connIDPermit})
				entry.buf.Release()
			}
			return waiting
		}
	}
	for _, sender := range []struct {
		name string
		new  func(*testing.T, string) (*testConnection, func() []segmentedBuffer)
	}{{"native", native}, {"queue", queue}} {
		for _, controller := range []string{"reno", "bbrv3"} {
			t.Run(sender.name+"/"+controller, func(t *testing.T) {
				nativeOrdinaryTest(t, func(t *testing.T) {
					tc, waiting := sender.new(t, controller)
					c := tc.conn
					now := monotime.Now()
					if controller == "bbrv3" {
						now = seedLargeBBRWindow(t, c, 65536)
					}
					configureServerDestConnIDs(t, tc, retirementCIDA, retirementCIDB, retirementCIDC)
					c.connIDManager.packetsSinceLastChange = 0
					c.connIDManager.packetsPerConnectionID = 2
					queueGSOTestDatagrams(t, c, slices.Repeat([][]byte{make([]byte, 1000)}, 6))
					for range 4 { // BBR hands off one buffer per opportunity
						require.NoError(t, c.emission.send(now, true).err)
					}
					synctest.Wait()

					segments := make(map[protocol.ConnectionID]int)
					shared := false
					ids := map[uint64]protocol.ConnectionID{1: retirementCIDA, 2: retirementCIDB}
					for _, buffer := range waiting() {
						size := int(buffer.gsoSize)
						if size == 0 {
							size = len(buffer.data)
						}
						shared = shared || len(buffer.data) > size
						for segment := range slices.Chunk(buffer.data, size) {
							cid := shortHeaderDestConnID(t, segment, retirementCIDA.Len())
							require.Equal(t, ids[buffer.permit.sequence], cid)
							segments[cid]++
						}
					}
					require.True(t, shared, "the constructor packs several datagrams into one buffer")
					require.Equal(t, 2, segments[retirementCIDA])
					require.Greater(t, segments[retirementCIDB], 1)
				})
			})
		}
	}
}

// A candidate tuple's packets use its reserved connection ID, not the active one.
// Retiring only the older active ID leaves them queued, and retiring the reserved ID
// too revokes them.
func TestOrdinaryConnIDRetirementOnCandidateTuple(t *testing.T) {
	challenge := &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}
	for _, test := range []struct {
		name     string
		new      func(*testing.T, ...protocol.ConnectionID) *retirementFixture
		response bool
	}{
		// The default sender writes validation probes directly, without queueing them.
		{name: "native validation probe", new: newNativeRetirementFixture},
		{name: "native path response", new: newNativeRetirementFixture, response: true},
		{name: "queue path response", new: newQueuedRetirementFixture, response: true},
	} {
		for _, retired := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reserved ID retired=%t", test.name, retired), func(t *testing.T) {
				nativeOrdinaryTest(t, func(t *testing.T) {
					f := test.new(t, retirementCIDB)
					if test.response {
						f.validate(t, retirementCIDB)
					}
					before := len(f.writes())
					f.holdNext()
					writeAsync(t, f.stream, 1200)
					require.Equal(t, before+1, len(f.writes()))
					if test.response {
						f.receive(t, f.candidate, challenge)
					} else {
						f.receive(t, f.candidate, &wire.PingFrame{}) // a new tuple starts validation
					}
					require.Equal(t, before+1, len(f.writes()))
					planned := f.nextPacketNumber()

					retirePriorTo := uint64(2)
					if retired {
						retirePriorTo = 3
					}
					f.announce(t, 3, retirePriorTo, retirementCIDC)
					f.release()
					f.settle()

					sent := f.packets(t, before)
					require.Len(t, packetsUsing(sent, retirementCIDA), 1, "only the write already inside the socket")
					if retired {
						require.Empty(t, packetsUsing(sent, retirementCIDB))
						return
					}
					candidate := packetsUsing(sent, retirementCIDB)
					require.Len(t, candidate, 1)
					require.Less(t, candidate[0], planned, "the candidate's packet was queued before the retirement")
					if test.response {
						var responses [][8]byte
						for _, packet := range sent {
							responses = append(responses, packet.responses...)
						}
						require.Equal(t, [][8]byte{challenge.Data}, responses)
					}
				})
			})
		}
	}
}

// Promoting the candidate leaves a response for the previous tuple using the
// displaced connection ID. It follows that ID, not the newly active one.
func TestOrdinaryConnIDRetirementOnDisplacedTuple(t *testing.T) {
	challenge := &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}
	for _, retired := range []bool{false, true} {
		t.Run(fmt.Sprintf("displaced ID retired=%t", retired), func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				f := newNativeRetirementFixture(t, retirementCIDB)
				f.validate(t, retirementCIDB)
				before := len(f.writes())
				f.holdNext()
				writeAsync(t, f.stream, 1200)
				require.Equal(t, before+1, len(f.writes()))

				// The candidate is promoted in the batch that challenges the active tuple.
				for _, frame := range []wire.Frame{challenge, &wire.PingFrame{}} {
					f.received++
					f.unpacker.EXPECT().UnpackShortHeader(protocol.PathID(0), gomock.Any(), gomock.Any()).Return(
						f.received, protocol.PacketNumberLen2, protocol.KeyPhaseZero, makeShortHeaderPayload(t, frame), nil)
				}
				enqueueServerShortPacketBatch(f.c,
					serverShortPacketSpec{remote: f.peer, info: f.active, size: 100},
					serverShortPacketSpec{remote: f.peer, info: f.candidate, size: 100},
				)
				synctest.Wait()
				require.Equal(t, retirementCIDB, f.c.connIDManager.activeConnectionID)
				require.Equal(t, before+1, len(f.writes()))
				waiting := 0
				for _, request := range ownedRequests(f.c.emission.local.(*nativeOrdinarySender).endpoint) {
					data := request.members[0].buffer.Data
					frames, err := decodeSchedulingFrames(data, retirementCIDA.Len())
					require.NoError(t, err)
					if slices.ContainsFunc(frames, func(f wire.Frame) bool { _, ok := f.(*wire.PathResponseFrame); return ok }) {
						require.Equal(t, retirementCIDA, shortHeaderDestConnID(t, data, retirementCIDA.Len()))
						waiting++
					}
				}
				require.Equal(t, 1, waiting, "the response is queued with the displaced ID before the retirement")

				retirePriorTo := uint64(0)
				if retired {
					retirePriorTo = 2
				}
				f.receive(t, f.candidate, &wire.NewConnectionIDFrame{SequenceNumber: 3, RetirePriorTo: retirePriorTo, ConnectionID: retirementCIDC})
				f.release()
				f.settle()

				var using []protocol.ConnectionID
				for _, packet := range f.packets(t, before) {
					if len(packet.responses) > 0 {
						require.Equal(t, [][8]byte{challenge.Data}, packet.responses)
						using = append(using, packet.cid)
					}
				}
				if retired {
					require.Empty(t, using)
					return
				}
				require.Equal(t, []protocol.ConnectionID{retirementCIDA}, using)
			})
		})
	}
}

// A peer that reissues one connection ID under a second sequence number leaves two
// holders of the same bytes. Each packet follows the holder that supplied its ID.
func TestOrdinaryConnIDRetirementWithReissuedID(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		const heldBytes, queuedBytes = 1200, 2400
		f := newNativeRetirementFixture(t, retirementCIDB)
		f.validate(t, retirementCIDB) // the candidate path reserves sequence 2
		f.announce(t, 3, 2, retirementCIDB)
		require.EqualValues(t, 3, f.c.connIDManager.activeSequenceNumber)
		require.Equal(t, retirementCIDB, f.c.connIDManager.activeConnectionID)

		before := len(f.writes())
		f.holdNext()
		writeAsync(t, f.stream, heldBytes)
		require.Equal(t, before+1, len(f.writes()))
		built := f.built()
		f.receive(t, f.candidate, &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}})
		require.Equal(t, 1, f.built()-built, "the candidate's path response is queued before the retirement")
		writeAsync(t, f.stream, queuedBytes)
		built, planned := f.built()-built, f.nextPacketNumber()
		require.Equal(t, before+1, len(f.writes()), "everything else waits behind the held write")

		f.announce(t, 4, 3, retirementCIDC)
		f.release()
		f.settle()

		var original []retirementPacket
		for _, packet := range f.packets(t, before) {
			require.Empty(t, packet.responses, "the response used the retired sequence number")
			if packet.pn < planned {
				original = append(original, packet)
			}
		}
		require.Len(t, original, built, "only the path response is revoked")
		requireStreamOnce(t, original, heldBytes+queuedBytes)
	})
}

// A client's first destination IDs, its own choice and the one from a Retry, have no
// sequence number, so the peer can't retire them. The ID in the server's first
// packet has sequence number 0, even when its bytes match.
func TestClientInitialConnIDRetirement(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(fmt.Sprintf("retry=%t", retry), func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				crypto := mocks.NewMockCryptoSetup(ctrl)
				crypto.EXPECT().ChangeConnectionID(gomock.Any()).AnyTimes()
				unpacker := NewMockUnpacker(ctrl)
				conf := &Config{InitialPacketSize: 1200, EnableDatagrams: true, DisablePathMTUDiscovery: true}
				tc := newClientTestConnection(t, ctrl, conf, true, connectionOptCryptoSetup(crypto), connectionOptUnpacker(unpacker))
				c := tc.conn
				tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
				sealing := NewMockSealingManager(ctrl)
				sealing.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped).AnyTimes()
				sealing.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
				sealing.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
				sealing.EXPECT().Get0RTTSealer().Return(newTestLongHeaderSealer(), nil).AnyTimes()
				c.emission.packer = newPacketPacker(tc.srcConnID, c.connIDManager, c.cryptoStreamManager, c.sentPacketHandler, c.retransmissionQueue, sealing, c.framer, &c.receivedPacketHandler, c.datagramQueue, c.perspective)
				c.datagramQueue.setPeerFrameLimit(1200, protocol.Version1)
				socket := newNativeProbeSocket()
				socket.hold = nativeProbeHoldAll
				require.NoError(t, c.useNativeOrdinary(startNativeProbeEndpoint(t, socket), nativeProbePeer, packetInfo{}))
				t.Cleanup(c.emission.local.(*nativeOrdinarySender).Close)

				serverConnID := retirementCIDA
				if retry {
					processed, err := c.handleOnePacket(getRetryPacket(t, serverConnID, tc.srcConnID, tc.destConnID, []byte("token")), 0)
					require.NoError(t, err)
					require.True(t, processed)
				}
				send := func(payload string) {
					t.Helper()
					built := c.ConnectionStats().PacketsSent
					require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte(payload)}))
					require.NoError(t, c.triggerSending(monotime.Now()).err)
					synctest.Wait()
					require.EqualValues(t, 1, c.ConnectionStats().PacketsSent-built)
					require.Len(t, socket.writes, 1, "everything after the first packet waits behind the held write")
				}
				send("held")
				send("client's choice")
				first := &wire.ExtendedHeader{
					Header:          wire.Header{Type: protocol.PacketTypeInitial, SrcConnectionID: serverConnID, DestConnectionID: tc.srcConnID, Length: 10, Version: protocol.Version1},
					PacketNumberLen: protocol.PacketNumberLen2,
				}
				unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(&unpackedPacket{hdr: first, encryptionLevel: protocol.EncryptionInitial, data: []byte{0}}, nil)
				processed, err := c.handleOnePacket(getLongHeaderPacket(t, tc.remoteAddr, first, make([]byte, 10)), 0)
				require.NoError(t, err)
				require.True(t, processed)
				require.Equal(t, serverConnID, c.connIDManager.activeConnectionID)
				send("server's choice")

				require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{SequenceNumber: 1, RetirePriorTo: 1, ConnectionID: retirementCIDB}))
				socket.release()
				synctest.Wait()
				require.Len(t, socket.writes, 2, "only the packet using sequence number 0 is revoked")
				require.Contains(t, string(socket.writes[0].data), "held")
				require.Contains(t, string(socket.writes[1].data), "client's choice")
			})
		})
	}
}

// A client probes another path through that path's own endpoint.
func TestClientProbeConnIDRetirement(t *testing.T) {
	for _, retired := range []bool{false, true} {
		t.Run(fmt.Sprintf("reserved ID retired=%t", retired), func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				tc, sender, _ := nativeProbeRecoveryConnection(t, "reno")
				c := tc.conn
				configureServerDestConnIDs(t, tc, retirementCIDA, retirementCIDB)
				socket := newNativeProbeSocket()
				socket.hold = nativeProbeHoldAll
				endpoint := startNativeProbeEndpoint(t, socket)
				_, path, _, frame := nativeProbeClient(t, &Transport{responses: newEndpointResponses(endpoint)})
				reserved, ok := c.connIDManager.GetConnIDForPath(path.id)
				require.True(t, ok)
				require.Equal(t, retirementCIDB, reserved)
				ready, err := sender.probeTargetReady(path.tr)
				require.NoError(t, err)
				require.True(t, ready)
				target := sender.targets[0]
				require.NoError(t, endpoint.offer(target, nativeProbeLane, endpointTestRequest(target.id, "occupy native")))
				synctest.Wait()
				require.NoError(t, c.emission.clientProbe(reserved, frame, path.tr, nativeProbeAddress, monotime.Now()))
				synctest.Wait()
				require.Len(t, socket.writes, 1)
				require.Equal(t, 2, nativeProbeRetained(endpoint, target), "the probe waits behind the held write")

				retirePriorTo := uint64(2)
				if retired {
					retirePriorTo = 3
				}
				require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
					SequenceNumber: 3, RetirePriorTo: retirePriorTo, ConnectionID: retirementCIDC,
				}))
				socket.hold = nil
				socket.release()
				synctest.Wait()
				if retired {
					require.Len(t, socket.writes, 1)
					return
				}
				require.Len(t, socket.writes, 2)
				require.Equal(t, retirementCIDB, shortHeaderDestConnID(t, socket.writes[1].data, retirementCIDB.Len()))
			})
		})
	}
}

// Retirement can arrive while the writer is inside a call. That call keeps its own
// outcome, and only datagrams that were never submitted are returned.
func TestNativeConnIDRetirementPreservesProgress(t *testing.T) {
	sendmsg := func(err error) error { return &os.SyscallError{Syscall: "sendmsg", Err: err} }
	for _, test := range []struct {
		name      string
		nativeGSO bool
		retireIn  int // the call during which the peer's frame is processed; 0 is after the claim, before any call
		returns   error
		// want holds accepted, uncertain and unsubmitted datagrams out of three.
		want  [3]int
		calls int
	}{
		{name: "claimed only", want: [3]int{0, 0, 3}},
		{name: "accepted prefix", retireIn: 2, want: [3]int{2, 0, 1}, calls: 2},
		{name: "uncertain call", retireIn: 2, returns: os.ErrDeadlineExceeded, want: [3]int{1, 1, 1}, calls: 2},
		{name: "permission retry", retireIn: 1, returns: sendmsg(syscall.EPERM), want: [3]int{0, 0, 3}, calls: 1},
		{name: "segmented send accepted", nativeGSO: true, retireIn: 1, want: [3]int{3, 0, 0}, calls: 1},
		{name: "segmented send fallback", nativeGSO: true, retireIn: 1, returns: sendmsg(syscall.EIO), want: [3]int{0, 0, 3}, calls: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var cutoff atomic.Uint64
			calls := 0
			socket := endpointTestNative{send: func(data []byte) (int, error) {
				calls++
				if calls == test.retireIn {
					cutoff.Store(2)
					if test.returns != nil {
						return 0, test.returns
					}
				}
				return len(data), nil
			}}
			token := &endpointToken{request: &endpointRequest{
				destination:  netip.MustParseAddrPort("127.0.0.1:1234"),
				deadline:     time.Now().Add(time.Hour),
				connIDPermit: connIDPermit{retirePriorTo: &cutoff, sequence: 1},
				members: []endpointMember{{
					buffer: endpointTestBuffer("aabbcc"), gsoSize: 2, nativeGSO: test.nativeGSO, writeState: &endpointWriteState{},
				}},
			}}
			if test.retireIn == 0 {
				cutoff.Store(2)
			}
			var scratch handshake.PacketProtectionScratch
			result := writeEndpointRequestWithScratch(socket, nil, token, &scratch, nil).members[0]
			require.Equal(t, test.want, [3]int{result.accepted, result.uncertain, result.unsubmitted})
			require.Equal(t, test.calls, calls)
		})
	}
}
