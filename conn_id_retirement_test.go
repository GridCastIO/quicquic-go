//go:build darwin || linux || freebsd

package quic

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/handshake"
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
	f := &retirementFixture{
		peer:      &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000},
		active:    packetInfo{addr: netip.MustParseAddr("127.0.0.1")},
		candidate: packetInfo{addr: netip.MustParseAddr("127.0.0.2")},
		received:  100,
	}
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

	t.Run("replaced", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newNativeRetirementFixture(t)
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

	t.Run("withdrawn without a replacement", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newNativeRetirementFixture(t, retirementCIDB)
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

	t.Run("still valid", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			f := newNativeRetirementFixture(t)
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

// The GSO and BBR constructors pack several datagrams into one buffer, which the
// endpoint revokes as a whole. A rotation must therefore start another buffer.
func TestSegmentedBuffersCarryOneConnID(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		t.Run(controller, func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				tc, sender, socket := nativeProbeRecoveryConnection(t, controller)
				c := tc.conn
				native := c.conn.(*nativeOrdinaryConn)
				native.sendConn = gsoCapableConn{native.sendConn}
				sender.nativeGSO = true
				socket.hold = nativeProbeHoldAll
				defer socket.release()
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
				for _, request := range ownedRequests(sender.endpoint) {
					for _, member := range request.members {
						data, size := member.buffer.Data, int(member.gsoSize)
						if size == 0 {
							size = len(data)
						}
						shared = shared || len(data) > size
						for segment := range slices.Chunk(data, size) {
							cid := shortHeaderDestConnID(t, segment, retirementCIDA.Len())
							require.Equal(t, ids[request.connIDPermit.sequence], cid)
							segments[cid]++
						}
					}
				}
				require.True(t, shared, "the constructor packs several datagrams into one buffer")
				require.Equal(t, 2, segments[retirementCIDA])
				require.Greater(t, segments[retirementCIDB], 1)
			})
		})
	}
}

// A candidate tuple's packets use its reserved connection ID, not the active one.
// Retiring only the older active ID leaves them queued, and retiring the reserved ID
// too revokes them.
func TestOrdinaryConnIDRetirementOnCandidateTuple(t *testing.T) {
	challenge := &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}
	for _, queued := range []string{"validation probe", "path response"} {
		for _, retired := range []bool{false, true} {
			name := queued + "/reserved ID kept"
			if retired {
				name = queued + "/reserved ID retired"
			}
			t.Run(name, func(t *testing.T) {
				nativeOrdinaryTest(t, func(t *testing.T) {
					f := newNativeRetirementFixture(t, retirementCIDB)
					if queued == "path response" {
						f.validate(t, retirementCIDB)
					}
					before := len(f.writes())
					f.holdNext()
					writeAsync(t, f.stream, 1200)
					require.Equal(t, before+1, len(f.writes()))
					if queued == "path response" {
						f.receive(t, f.candidate, challenge)
					} else {
						f.receive(t, f.candidate, &wire.PingFrame{}) // a new tuple starts validation
					}
					require.Equal(t, before+1, len(f.writes()))
					waiting := 0
					for _, request := range ownedRequests(f.c.emission.local.(*nativeOrdinarySender).endpoint) {
						if shortHeaderDestConnID(t, request.members[0].buffer.Data, retirementCIDB.Len()) == retirementCIDB {
							waiting++
						}
					}
					require.Equal(t, 1, waiting, "the candidate's packet is queued before the retirement")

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
					require.Len(t, packetsUsing(sent, retirementCIDB), 1)
					if queued == "path response" {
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
		retireIn  int // the call during which the peer's frame is processed
		returns   error
		// want holds accepted, uncertain and unsubmitted datagrams out of three.
		want  [3]int
		calls int
	}{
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
			var scratch handshake.PacketProtectionScratch
			result := writeEndpointRequestWithScratch(socket, nil, token, &scratch, nil).members[0]
			require.Equal(t, test.want, [3]int{result.accepted, result.uncertain, result.unsubmitted})
			require.Equal(t, test.calls, calls)
		})
	}
}
