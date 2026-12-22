//go:build linux || darwin || windows

package quic

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/congestion"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/testutils"
	"github.com/GridCastIO/quicquic-go/testutils/simnet"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// This fake preserves real packet construction and transport recovery. Its local
// write boundary can refuse a datagram after discovery has validated jumbo.
type jumboRefusingConn struct {
	*basicConn
	limit         atomic.Int64
	dropSize      atomic.Int64
	dropAtOrAbove atomic.Int64
	dropped       atomic.Int64
	refused       atomic.Int64
	gso           bool
	segmented     atomic.Int64
	batchRefused  atomic.Int64
	block         chan struct{}
	entered       chan struct{}
}

func (c *jumboRefusingConn) capabilities() connCapabilities {
	return connCapabilities{DF: true, GSO: c.gso}
}

func (c *jumboRefusingConn) WritePacket(b []byte, addr net.Addr, oob []byte, gso uint16, ecn protocol.ECN) (int, error) {
	size := len(b)
	if gso != 0 {
		size = int(gso)
	}
	if c.dropSize.CompareAndSwap(int64(size), 0) {
		c.dropped.Add(1)
		return len(b), nil
	}
	if limit := c.limit.Load(); limit != 0 && int64(size) > limit {
		if c.block != nil {
			select {
			case c.entered <- struct{}{}:
			default:
			}
			<-c.block
		}
		c.refused.Add(1)
		if gso != 0 {
			c.segmented.Add(1)
		}
		return 0, testutils.SendMsgSizeErr
	}
	if threshold := c.dropAtOrAbove.Load(); threshold != 0 && int64(size) >= threshold {
		c.dropped.Add(1)
		return len(b), nil
	}
	if gso != 0 {
		total := 0
		for len(b) > 0 {
			n := min(len(b), int(gso))
			if _, err := c.basicConn.WritePacket(b[:n], addr, oob, 0, ecn); err != nil {
				return total, err
			}
			total += n
			b = b[n:]
		}
		return total, nil
	}
	return c.basicConn.WritePacket(b, addr, oob, 0, ecn)
}

func newJumboRefusalPair(t *testing.T, controller, route string) (*Conn, *Conn, *jumboRefusingConn, *Transport) {
	t.Helper()
	network := &simnet.Simnet{Router: &simnet.PerfectRouter{}}
	settings := simnet.NodeBiDiLinkSettings{Uplink: simnet.LinkSettings{MTU: 9000}, Downlink: simnet.LinkSettings{MTU: 9000}, Latency: time.Millisecond}
	clientPC := network.NewEndpoint(&net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}, settings)
	serverPC := network.NewEndpoint(&net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}, settings)
	migrationPC := network.NewEndpoint(&net.UDPAddr{IP: net.ParseIP("1.0.0.3"), Port: 9003}, settings)
	migration := &Transport{Conn: &basicConn{PacketConn: migrationPC, supportsDF: true, packetCeiling: 8972}}
	require.NoError(t, migration.ConfigurePacketCeilingV1(8972))
	require.NoError(t, network.Start())
	deferCleanup := func() { network.Close(); clientPC.Close(); serverPC.Close(); migrationPC.Close() }
	t.Cleanup(deferCleanup)
	socket := &jumboRefusingConn{basicConn: &basicConn{PacketConn: clientPC, supportsDF: true, packetCeiling: 8972}}
	socket.gso = route == "segmented"
	client := &Transport{Conn: socket}
	if route == "external batch" {
		require.NoError(t, client.ConfigureExternalPacketIOV1(socket, false, func(bufs [][]byte, oob []byte, addr *net.UDPAddr) (int, error) {
			for i, b := range bufs {
				if _, err := socket.WritePacket(b, addr, oob, 0, protocol.ECNUnsupported); err != nil {
					if isSendMsgSizeErr(err) {
						socket.batchRefused.Add(1)
						return i, nil
					}
					return 0, err
				}
			}
			return len(bufs), nil
		}))
	}
	server := &Transport{Conn: &basicConn{PacketConn: serverPC, supportsDF: true, packetCeiling: 8972}}
	t.Cleanup(func() { client.Close(); server.Close(); migration.Close() })
	require.NoError(t, client.ConfigurePacketCeilingV1(8972))
	require.NoError(t, server.ConfigurePacketCeilingV1(8972))
	conf := &Config{InitialPacketSize: 1232, EnableDatagrams: true, KeepAlivePeriod: 15 * time.Second, MaxIdleTimeout: time.Minute}
	require.NoError(t, conf.SetCongestionControlV1(controller))
	serverTLS, clientTLS := silentDropTLSConfigs()
	listener, err := server.Listen(serverTLS, conf)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, err := client.Dial(ctx, listener.Addr(), clientTLS, conf)
	require.NoError(t, err)
	s, err := listener.Accept(ctx)
	require.NoError(t, err)
	select {
	case <-c.PathMTUSettledV1():
	case <-ctx.Done():
		t.Fatal("jumbo discovery did not settle")
	}
	ceiling, stageOne := c.PathMTUInfoV1()
	require.EqualValues(t, 8972, ceiling)
	require.EqualValues(t, 1438, stageOne)
	require.EqualValues(t, 8957, c.maxPacketSize())
	return c, s, socket, migration
}

func TestJumboRefusalStream(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		routes := []string{"ordinary", "segmented", "external batch"}
		if controller == "bbrv3" {
			routes = []string{"ordinary"}
		}
		for _, route := range routes {
			t.Run(controller+"/"+route, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, s, socket, migration := newJumboRefusalPair(t, controller, route)
					synctest.Wait()
					if route == "external batch" {
						socket.block, socket.entered = make(chan struct{}), make(chan struct{}, 1)
					}
					socket.limit.Store(1500)
					data := bytes.Repeat([]byte("intact after local refusal"), 32768)
					finished := make(chan error, 1)
					go func() {
						stream, err := c.OpenUniStream()
						if err == nil {
							_, err = stream.Write(data)
						}
						if err == nil {
							err = stream.Close()
						}
						finished <- err
					}()

					if route == "external batch" {
						<-socket.entered
						// Hold the first scalar refusal until pacing has filled
						// a bounded group. The callback witness must not depend
						// on whether the worker wins a scheduling race.
						time.Sleep(100 * time.Millisecond)
						synctest.Wait()
						require.GreaterOrEqual(t, len(c.emission.queue.(*sendQueue).queue), 2)
						close(socket.block)
					}

					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					stream, err := s.AcceptUniStream(ctx)
					require.NoError(t, err, "fallback must release the refused flight")
					require.NoError(t, stream.SetReadDeadline(time.Now().Add(5*time.Second)))
					received, err := io.ReadAll(stream)
					require.NoError(t, err)
					require.NoError(t, <-finished)
					require.Equal(t, data, received)
					require.Positive(t, socket.refused.Load())
					if route == "segmented" {
						require.Positive(t, socket.segmented.Load(), "a real GSO entry must be refused")
					}
					if route == "external batch" {
						require.Positive(t, socket.batchRefused.Load(), "external callback must decline jumbo before per-entry attribution")
					}
					synctest.Wait()
					require.EqualValues(t, 1438, c.maxPacketSize())
					require.True(t, c.mtuFallback.confirmed, "an ACK at the smaller size confirms fallback")
					select {
					case <-c.PathMTUFallbackV1():
					default:
						t.Fatal("fallback was not signaled")
					}
					// A later path reset stays standard during cooldown while retaining the
					// negotiated ceiling as a distinct read-only observation.
					if route == "ordinary" {
						path, err := c.AddPath(migration)
						require.NoError(t, err)
						require.NoError(t, path.Probe(ctx))
						require.NoError(t, path.Switch())
						time.Sleep(time.Second)
						synctest.Wait()
						require.Equal(t, migration.Conn.LocalAddr(), c.LocalAddr())
						require.LessOrEqual(t, c.maxPacketSize(), protocol.ByteCount(1452))
						ceiling, _ := c.PathMTUInfoV1()
						require.EqualValues(t, 8972, ceiling)
						require.EqualValues(t, 1452, c.mtuDiscoverer.ceiling)
						if c.emission.bbr != nil {
							require.EqualValues(t, 8972, c.emission.bbr.ceiling)
						}
					}
					require.NoError(t, c.CloseWithError(0, "done"))
				})
			})
		}
	}
}

func TestJumboRefusalDiscoveryProbe(t *testing.T) {
	tc := newJumboRefusalEmission(t)
	c := tc.conn
	// Restart from the tested standard stage, then validate the first jumbo
	// probe. The next refused probe must not undo that validated jumbo size.
	c.mtuDiscoverer.Reset(1438, 8972)
	ping, _ := c.mtuDiscoverer.GetPing(monotime.Now())
	ping.Handler.OnAcked(ping.Frame)
	require.EqualValues(t, 5205, c.maxPacketSize())
	result := c.emission.mtuProbe(c.mtuDiscoverer, monotime.Now())
	require.NoError(t, result.err)
	q := c.emission.queue.(*sendQueue)
	entry := <-q.queue
	require.True(t, entry.metadata.mtuProbe)
	require.EqualValues(t, 9, entry.metadata.pathGeneration)
	q.queue <- entry
	tc.sendConn.EXPECT().Write(gomock.Any(), uint16(0), gomock.Any()).Return(testutils.SendMsgSizeErr)
	close(q.closeCalled)
	require.NoError(t, q.Run())
	c.applyPacketSizeFallback(monotime.Now())
	require.EqualValues(t, 5205, c.maxPacketSize())
	require.Zero(t, c.mtuFallback.started)
}

func TestJumboRefusalPolicyAndQueuedDatagrams(t *testing.T) {
	for _, tc := range []struct {
		name          string
		current, peer protocol.ByteCount
		generation    uint64
		fallback      bool
	}{
		{"current jumbo", 8957, 8972, 9, true},
		{"stale path", 8957, 8972, 8, false},
		{"never above standard", 1438, 8972, 9, false},
		{"peer capped", 1438, 1452, 9, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newJumboRefusalEmission(t).conn
			c.peerParams.MaxUDPPayloadSize = tc.peer
			if tc.current <= 1452 {
				c.mtuDiscoverer.Reset(1232, 1452)
				for !c.mtuDiscoverer.done() {
					ping, _ := c.mtuDiscoverer.GetPing(monotime.Now())
					ping.Handler.OnAcked(ping.Frame)
				}
			}
			require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{'j'}, 7000)}))
			small := &wire.DatagramFrame{DataLenPresent: true, Data: []byte("surviving message")}
			require.NoError(t, c.datagramQueue.Add(small))
			now := monotime.Now()
			registerProbe := func() protocol.PacketNumber {
				t.Helper()
				packet, buffer, err := c.emission.packer.PackMTUProbePacket(ackhandler.Frame{Frame: &wire.PingFrame{}}, 1438, protocol.Version1)
				require.NoError(t, err)
				require.NoError(t, c.emission.registerPacket(packet, protocol.ECNUnsupported, now))
				buffer.Release()
				return packet.PacketNumber
			}
			oldNumber := protocol.InvalidPacketNumber
			if tc.fallback {
				oldNumber = registerProbe()
			}
			c.packetSizeFeedback.publish(tc.generation, 8957)
			c.applyPacketSizeFallback(now)
			if !tc.fallback {
				require.Equal(t, tc.current, c.maxPacketSize())
				require.Zero(t, c.mtuFallback.started)
				return
			}
			require.EqualValues(t, 1438, c.maxPacketSize())
			require.EqualValues(t, 1, c.datagramQueue.sendDrops.Load())
			require.Same(t, small, c.datagramQueue.Peek())
			require.EqualValues(t, estimateMaxPayloadSize(1438), c.maxPayloadSizeEstimate.Load())
			// Duplicate and late facts do not reset the controller or signal twice.
			started := c.mtuFallback.started
			c.packetSizeFeedback.publish(9, 8957)
			c.applyPacketSizeFallback(monotime.Now().Add(time.Second))
			require.Equal(t, started, c.mtuFallback.started)
			require.False(t, c.mtuFallback.confirmed)
			// Old-path or old-send ACK facts cannot confirm the new size.
			newNumber := registerProbe()
			c.confirmPacketSizeFallback(ackhandler.PacketContext{TupleGeneration: 8}, 1438, newNumber)
			c.confirmPacketSizeFallback(ackhandler.PacketContext{TupleGeneration: 9}, 1438, oldNumber)
			require.False(t, c.mtuFallback.confirmed, "earlier registration cannot confirm even with the same clock stamp")
			_, err := c.sentPacketHandler.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: newNumber, Largest: newNumber}}}, protocol.Encryption1RTT, now.Add(time.Millisecond))
			require.NoError(t, err)
			require.True(t, c.mtuFallback.confirmed)
		})
	}
}

func TestJumboFallbackPublishesBeforeSignal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newJumboRefusalEmission(t).conn
		c.peerParams.MaxDatagramFrameSize = wire.MaxDatagramSize
		c.setPeerDatagramLimit(wire.MaxDatagramSize)
		// Start mid-stage-two so PathMTUSettledV1 is still open after a stage-two jumbo probe succeeds.
		c.pathMTUSettled = newPathMTUSettled()
		c.mtuDiscoverer = c.newPathMTUFinder(1232, 8972)
		now := monotime.Now()
		for c.mtuDiscoverer.StageOneSize() == 0 {
			ping, _ := c.mtuDiscoverer.GetPing(now)
			ping.Handler.OnAcked(ping.Frame)
		}
		// Acknowledge the first stage-two jumbo probe without finishing discovery.
		ping, _ := c.mtuDiscoverer.GetPing(now)
		ping.Handler.OnAcked(ping.Frame)
		require.False(t, c.mtuDiscoverer.done())
		require.EqualValues(t, 1438, c.mtuDiscoverer.StageOneSize())
		require.EqualValues(t, 5205, c.maxPacketSize())
		c.publishCurrentPathZeroDatagramLimit(c.maxPacketSize())
		select {
		case <-c.PathMTUSettledV1():
			t.Fatal("PathMTUSettledV1 should remain open mid-stage-two")
		default:
		}
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'j'}, 4000)))
		require.NoError(t, c.SendDatagram([]byte("surviving message")))

		observed := make(chan struct{})
		var settled bool
		var sendErr error
		var sendDrops uint64
		go func() {
			defer close(observed)
			<-c.PathMTUFallbackV1()
			select {
			case <-c.PathMTUSettledV1():
				settled = true
			default:
			}
			sendErr = c.SendDatagram(bytes.Repeat([]byte{'j'}, 4000))
			sendDrops = c.datagramQueue.sendDrops.Load()
		}()
		synctest.Wait()

		c.packetSizeFeedback.publish(c.pathGeneration, c.maxPacketSize())
		c.applyPacketSizeFallback(now)
		<-observed

		require.True(t, settled, "PathMTUSettledV1 must be closed before PathMTUFallbackV1")
		var tooLarge *DatagramTooLargeError
		require.ErrorAs(t, sendErr, &tooLarge)
		require.EqualValues(t, estimateMaxPayloadSize(1438), tooLarge.MaxDatagramPayloadSize)
		require.EqualValues(t, 1, sendDrops, "oversized queued datagram must be pruned before PathMTUFallbackV1 closes")
	})
}

func TestJumboRefusalFeedbackLifetimeAndSegmentSize(t *testing.T) {
	for _, tc := range []struct {
		name            string
		size            int
		segment         uint16
		probe, eligible bool
	}{
		{"ordinary", 7000, 0, false, true},
		{"segmented jumbo", 14000, 7000, false, true},
		{"large batch standard segments", 7000, 1400, false, false},
		{"discovery probe", 7000, 0, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn := NewMockSendConn(gomock.NewController(t))
				feedback := &packetSizeFeedback{wakeup: make(chan struct{}, 1)}
				q := newSendQueue(conn, nil).(*sendQueue)
				q.refusals = feedback
				buf := getLargePacketBuffer()
				buf.Data = buf.Data[:tc.size]
				conn.EXPECT().Write(gomock.Any(), tc.segment, protocol.ECNNon).Return(testutils.SendMsgSizeErr)
				q.Send(buf, tc.segment, protocol.ECNNon, sendMetadata{pathGeneration: 9, mtuProbe: tc.probe})
				startAndFinishQueue(t, q, nil)
				generation, size, pending := feedback.take()
				require.Equal(t, tc.eligible, pending)
				if pending {
					require.EqualValues(t, 9, generation)
					if tc.segment != 0 {
						require.EqualValues(t, tc.segment, size)
					} else {
						require.EqualValues(t, tc.size, size)
					}
				}
				// A stopped queue has no worker that could publish another fact.
				_, _, pending = feedback.take()
				require.False(t, pending)
			})
		})
	}
	feedback := &packetSizeFeedback{wakeup: make(chan struct{}, 1)}
	feedback.publish(9, 7000)
	feedback.publish(8, 8000)
	generation, size, pending := feedback.take()
	require.True(t, pending)
	require.EqualValues(t, 9, generation)
	require.EqualValues(t, 7000, size)
}

// The connection stops making policy decisions before draining its worker. A
// local refusal that resolves during that drain cannot change size after close.
func TestJumboRefusalDuringShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, socket, _ := newJumboRefusalPair(t, "reno", "ordinary")
		synctest.Wait()
		socket.block, socket.entered = make(chan struct{}), make(chan struct{}, 1)
		socket.limit.Store(1500)
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'x'}, 7000)))
		<-socket.entered
		done := make(chan error, 1)
		go func() { done <- c.CloseWithError(0, "done") }()
		synctest.Wait() // run loop has exited; Close is joining the blocked worker
		require.NotNil(t, c.closeErr.Load())
		close(socket.block)
		require.NoError(t, <-done)
		synctest.Wait()
		require.EqualValues(t, 8957, c.maxPacketSize())
		select {
		case <-c.PathMTUFallbackV1():
			t.Fatal("shutdown feedback changed packet size")
		default:
		}
	})
}

// With only one unreliable application message, the transport must supply both
// confirmation and the later small ACK that distinguishes a lost probe from an outage.
func TestJumboFallbackDatagramOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, socket, _ := newJumboRefusalPair(t, "reno", "ordinary")
		synctest.Wait()
		socket.limit.Store(1500)
		socket.dropSize.Store(1438)
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'d'}, 7000)))
		<-c.PathMTUFallbackV1()
		time.Sleep(time.Second)
		synctest.Wait()
		require.EqualValues(t, 1, socket.dropped.Load())
		require.Equal(t, 1, c.mtuFallback.lost, "the first probe needs a deadline and the follow-up PING ACK for its verdict")
		require.True(t, c.mtuFallback.confirmed, "DATAGRAM-only fallback stalled without transport confirmation")
		require.EqualValues(t, 1438, c.maxPacketSize())
		require.NoError(t, c.CloseWithError(0, "done"))
	})
}

func TestJumboFallbackReachesInitialSize(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, socket, _ := newJumboRefusalPair(t, "reno", "ordinary")
		synctest.Wait()
		socket.limit.Store(1300)
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'d'}, 7000)))
		<-c.PathMTUFallbackV1()
		time.Sleep(time.Second)
		synctest.Wait()
		require.True(t, c.mtuFallback.confirmed)
		require.EqualValues(t, 1232, c.mtuFallback.size, "three lost standard probes reach the initial size")
		require.EqualValues(t, 1232, c.maxPacketSize())
		require.EqualValues(t, 1452, c.mtuDiscoverer.ceiling, "stage two stays disabled")
		require.EqualValues(t, 1342, c.mtuDiscoverer.inFlight, "confirmation restarts stage one's first probe")
		require.Zero(t, c.mtuDiscoverer.StageOneSize(), "the new search is still running")
		require.NoError(t, c.CloseWithError(0, "done"))
	})
}

func TestJumboFallbackAllProbesLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, socket, _ := newJumboRefusalPair(t, "reno", "ordinary")
		synctest.Wait()
		socket.limit.Store(1500)
		socket.dropAtOrAbove.Store(1232)
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'d'}, 7000)))
		<-c.PathMTUFallbackV1()
		time.Sleep(time.Second)
		synctest.Wait()
		require.EqualValues(t, 6, socket.dropped.Load(), "only three probes at each size")
		require.False(t, c.mtuFallback.active)
		require.False(t, c.mtuFallback.confirmed)
		require.Equal(t, 3, c.mtuFallback.lost)
		require.EqualValues(t, 1232, c.maxPacketSize())
		require.Zero(t, c.packetSizeRecoveryTime())
		require.NoError(t, c.Context().Err(), "probe exhaustion doesn't close the connection")
		// Ordinary keepalives continue after recovery has stopped.
		time.Sleep(61 * time.Second)
		synctest.Wait()
		require.EqualValues(t, 6, socket.dropped.Load(), "recovery stays stopped across ordinary keepalives")
		require.NoError(t, c.Context().Err())
		require.NoError(t, c.CloseWithError(0, "done"))
	})
}

func TestJumboFallbackPathChangeCancelsRecovery(t *testing.T) {
	for _, tc := range []struct {
		name string
		lost int
	}{
		{name: "before first loss", lost: 0},
		{name: "after one old-path loss", lost: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, _, socket, migration := newJumboRefusalPair(t, "reno", "ordinary")
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				path, err := c.AddPath(migration)
				require.NoError(t, err)
				// Finish validation before starting the recovery probe's clock.
				require.NoError(t, path.Probe(ctx))
				synctest.Wait()

				socket.limit.Store(1500)
				socket.dropAtOrAbove.Store(1232)
				require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'d'}, 7000)))
				<-c.PathMTUFallbackV1()
				synctest.Wait()

				// The socket observes one dropped probe per attempt. Wait for the
				// outstanding attempt without repeatedly reading run-loop state.
				wantDropped := int64(tc.lost + 1)
				for until := time.Now().Add(time.Second); socket.dropped.Load() < wantDropped && time.Now().Before(until); {
					time.Sleep(time.Millisecond)
					synctest.Wait()
				}
				require.Equal(t, wantDropped, socket.dropped.Load())
				require.Equal(t, tc.lost, c.mtuFallback.lost)
				require.True(t, c.mtuFallback.active)
				require.NotNil(t, c.mtuFallback.probe)
				deadline := c.mtuFallback.probe.deadline
				require.NotZero(t, deadline, "the old-path probe must have been sent")
				require.True(t, monotime.Now().Before(deadline), "an old-path probe must still be outstanding")

				oldGeneration := c.pathGeneration
				require.NoError(t, path.Switch())
				// The run loop applies the switch on its next send attempt.
				c.scheduleSending()
				synctest.Wait()
				require.Greater(t, c.pathGeneration, oldGeneration)
				require.True(t, monotime.Now().Before(deadline), "the switch must apply before the outstanding probe expires")
				require.False(t, c.mtuFallback.active)
				require.Nil(t, c.mtuFallback.probe)
				require.Equal(t, tc.lost, c.mtuFallback.lost, "the switch must preserve the old-path loss count")

				// Cross the old deadline and give the new path time to probe packet sizes.
				time.Sleep(max(time.Second, deadline.Sub(monotime.Now())+time.Millisecond))
				synctest.Wait()
				require.False(t, c.mtuFallback.active)
				require.Nil(t, c.mtuFallback.probe)
				require.Equal(t, tc.lost, c.mtuFallback.lost, "the old-path deadline must not count after the switch")
				require.EqualValues(t, 1438, c.mtuFallback.size, "migration doesn't trigger the initial-size fallback")
				require.LessOrEqual(t, c.maxPacketSize(), protocol.ByteCount(1452))
				require.NoError(t, c.CloseWithError(0, "done"))
			})
		})
	}
}

func TestJumboFallbackProbeDeadlineAndLaterAck(t *testing.T) {
	tc := newJumboRefusalEmission(t)
	c := tc.conn
	now := monotime.Now()
	c.packetSizeFeedback.publish(c.pathGeneration, 8957)
	c.applyPacketSizeFallback(now)
	require.NoError(t, c.triggerSending(now).err)
	probe := c.mtuFallback.probe
	require.NotNil(t, probe)
	require.Zero(t, c.sentPacketHandler.GetLossDetectionTimeout(), "a recovery probe doesn't arm the ordinary loss alarm")
	c.advancePacketSizeRecovery(probe.deadline)
	require.Zero(t, c.mtuFallback.lost, "a deadline alone is an outage, not loss")
	laterNumber, _ := c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
	require.NoError(t, c.triggerSending(probe.deadline).err)
	require.NotZero(t, c.sentPacketHandler.GetLossDetectionTimeout(), "the follow-up PING keeps ordinary loss rules")
	c.confirmPacketSizeFallback(ackhandler.PacketContext{TupleGeneration: c.pathGeneration}, 64, probe.number)
	require.False(t, probe.laterSmallAck, "the small packet must have been sent later")
	c.confirmPacketSizeFallback(ackhandler.PacketContext{TupleGeneration: c.pathGeneration}, 64, laterNumber)
	c.advancePacketSizeRecovery(probe.deadline.Add(-time.Nanosecond))
	require.Zero(t, c.mtuFallback.lost, "a later ACK alone isn't a loss verdict")
	c.advancePacketSizeRecovery(probe.deadline)
	require.Equal(t, 1, c.mtuFallback.lost)
	q := c.emission.queue.(*sendQueue)
	tc.sendConn.EXPECT().Write(gomock.Any(), uint16(0), gomock.Any()).Return(nil).Times(2)
	close(q.closeCalled)
	require.NoError(t, q.Run())
}

// A recovery probe refused for its connection ID can't show that its size fails, and
// nothing but its replacement would produce that evidence on an idle connection.
func TestJumboFallbackProbeUnderRetiredConnID(t *testing.T) {
	for _, followup := range []bool{false, true} {
		t.Run(map[bool]string{false: "size probe", true: "follow-up"}[followup], func(t *testing.T) {
			tc := newJumboRefusalEmission(t)
			c := tc.conn
			q := c.emission.queue.(*sendQueue)
			configureServerDestConnIDs(t, tc, protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4}))
			now := monotime.Now()
			c.packetSizeFeedback.publish(c.pathGeneration, 8957)
			c.applyPacketSizeFallback(now)
			require.NoError(t, c.triggerSending(now).err)
			attempt := *c.mtuFallback.probe
			if followup {
				entry := <-q.queue
				entry.buf.finishLossSubmission(int(entry.buf.Len()))
				entry.buf.Release()
				now = attempt.deadline
				require.NoError(t, c.triggerSending(now).err)
				require.True(t, c.mtuFallback.probe.followupSent)
			}
			require.Len(t, q.queue, 1)

			require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, RetirePriorTo: 2, ConnectionID: protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})}))
			close(q.closeCalled)
			require.NoError(t, q.Run()) // without a socket call
			ackhandler.SettleRevokedSubmissions(c.sentPacketHandler, now)
			require.Zero(t, c.mtuFallback.lost)
			intent := c.preparePacketSizeRecovery(now)
			require.NotNil(t, intent.probe, "the revoked probe is due again")
			require.Equal(t, followup, intent.followup)
			require.Equal(t, attempt.size, intent.probe.size)
			if followup {
				require.Equal(t, attempt.number, intent.probe.number, "the submitted size probe keeps its verdict")
			} else {
				require.Zero(t, intent.probe.deadline)
			}
		})
	}
}

// The worker can refuse a probe and its follow-up separately, and the connection can
// replace both in between. The old follow-up's refusal says nothing about the new one.
func TestJumboFallbackLateFollowupRefusal(t *testing.T) {
	tc := newJumboRefusalEmission(t)
	c := tc.conn
	q := c.emission.queue.(*sendQueue)
	configureServerDestConnIDs(t, tc, protocol.ParseConnectionID([]byte{0xa1, 0xa2, 0xa3, 0xa4}))
	now := monotime.Now()
	c.packetSizeFeedback.publish(c.pathGeneration, 8957)
	c.applyPacketSizeFallback(now)
	sendPair := func() (probe, followup queueEntry) {
		require.NoError(t, c.triggerSending(now).err)
		now = c.mtuFallback.probe.deadline
		require.NoError(t, c.triggerSending(now).err)
		require.Len(t, q.queue, 2)
		return <-q.queue, <-q.queue
	}
	refuse := func(e queueEntry) {
		e.buf.finishDeniedSubmission(0, e.metadata.connIDPermit)
		e.release()
		ackhandler.SettleRevokedSubmissions(c.sentPacketHandler, now)
	}
	probe, followup := sendPair()
	require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{SequenceNumber: 2, RetirePriorTo: 2, ConnectionID: protocol.ParseConnectionID([]byte{0xb1, 0xb2, 0xb3, 0xb4})}))
	refuse(probe)
	newProbe, newFollowup := sendPair()
	defer newProbe.release()
	defer newFollowup.release()
	refuse(followup)
	require.Nil(t, c.preparePacketSizeRecovery(now).probe, "the replacements are still on their way")
}

func TestJumboFallbackProbeCongestionLimited(t *testing.T) {
	tc := newJumboRefusalEmission(t)
	c := tc.conn
	now := monotime.Now()
	c.packetSizeFeedback.publish(c.pathGeneration, 8957)
	c.applyPacketSizeFallback(now)
	// Fill the actual congestion window using real packet registration. Drain
	// only local buffers; no ACK frees the flight before the recovery opportunity.
	q := c.emission.queue.(*sendQueue)
	for range 64 {
		now = now.Add(time.Second)
		if c.sentPacketHandler.SendMode(now) == ackhandler.SendAck {
			break
		}
		require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{'d'}, 1000)}))
		result := c.emission.advance(now, false)
		require.NoError(t, result.err)
		require.True(t, result.progress)
		for len(q.queue) > 0 {
			(<-q.queue).buf.Release()
		}
	}
	require.Equal(t, ackhandler.SendAck, c.sentPacketHandler.SendMode(now))
	require.NoError(t, c.triggerSending(now).err)
	require.NotNil(t, c.mtuFallback.probe)
	require.NotZero(t, c.mtuFallback.probe.deadline)
	require.Len(t, q.queue, 1)
	tc.sendConn.EXPECT().Write(gomock.Any(), uint16(0), gomock.Any()).DoAndReturn(func(b []byte, _ uint16, _ protocol.ECN) error {
		require.Len(t, b, 1438)
		return nil
	})
	close(q.closeCalled)
	require.NoError(t, q.Run())
}

func TestJumboFallbackProbeAckAfterOrdinaryLossThreshold(t *testing.T) {
	for _, expired := range []bool{false, true} {
		name := "before owned deadline"
		if expired {
			name = "after owned loss verdict"
		}
		t.Run(name, func(t *testing.T) {
			tc := newJumboRefusalEmission(t)
			c := tc.conn
			now := monotime.Now()
			c.packetSizeFeedback.publish(c.pathGeneration, 8957)
			c.applyPacketSizeFallback(now)
			probeNumber, _ := c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
			require.NoError(t, c.triggerSending(now).err)
			probe := c.mtuFallback.probe
			q := c.emission.queue.(*sendQueue)
			t.Cleanup(func() {
				for len(q.queue) > 0 {
					(<-q.queue).buf.Release()
				}
			})
			var later protocol.PacketNumber
			for i := range 3 {
				later, _ = c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
				c.framer.QueueControlFrame(&wire.PingFrame{})
				result := c.emission.advance(now.Add(time.Duration(i+1)*time.Millisecond), false)
				require.NoError(t, result.err)
				require.True(t, result.progress)
			}
			ack := func(pn protocol.PacketNumber, at monotime.Time) {
				_, err := c.sentPacketHandler.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}, protocol.Encryption1RTT, at)
				require.NoError(t, err)
			}
			ack(later, now.Add(4*time.Millisecond))
			require.False(t, c.mtuFallback.confirmed)
			at := now.Add(5 * time.Millisecond)
			require.True(t, at.Before(probe.deadline))
			if expired {
				c.advancePacketSizeRecovery(probe.deadline)
				require.Equal(t, 1, c.mtuFallback.lost)
				require.NoError(t, c.triggerSending(probe.deadline).err)
				require.NotSame(t, probe, c.mtuFallback.probe)
				at = probe.deadline.Add(time.Millisecond)
			}
			ack(probeNumber, at)
			require.True(t, c.mtuFallback.confirmed, "a valid probe ACK must survive ordinary loss-threshold processing")
			require.False(t, c.mtuFallback.active)
			require.Nil(t, c.mtuFallback.probe)
			require.Zero(t, c.sentPacketHandler.GetLossDetectionTimeout(), "terminal confirmation retires the remaining recovery flight")
		})
	}
}

func TestJumboFallbackBBRDepletedPacingCredit(t *testing.T) {
	for _, followup := range []bool{false, true} {
		name := "padded probe"
		if followup {
			name = "follow-up PING"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tc := newJumboRefusalEmission(t, "bbrv3")
				c := tc.conn
				q := c.emission.queue.(*sendQueue)
				tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
				done := make(chan error, 1)
				go func() { done <- q.Run() }()
				defer func() { q.Close(); require.NoError(t, <-done) }()
				now := monotime.Now()
				c.packetSizeFeedback.publish(c.pathGeneration, 8957)
				c.applyPacketSizeFallback(now)
				require.NoError(t, c.triggerSending(now).err)
				synctest.Wait()
				probe := c.mtuFallback.probe
				// A paced ordinary opportunity updates/refills the real quantum. A real
				// small PING ACK can then qualify a padded probe's owned loss verdict.
				pn, _ := c.sentPacketHandler.PeekPacketNumber(protocol.Encryption1RTT)
				smallAt := probe.deadline.Add(-probe.timeout / 2)
				c.framer.QueueControlFrame(&wire.PingFrame{})
				small := c.triggerSending(smallAt)
				require.NoError(t, small.err)
				require.True(t, small.progress)
				synctest.Wait()
				if !followup {
					_, err := c.sentPacketHandler.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}, protocol.Encryption1RTT, smallAt.Add(time.Millisecond))
					require.NoError(t, err)
				}
				room, ok := c.emission.packer.datagramRoom(nil, c.maxPacketSize())
				require.True(t, ok)
				at := probe.deadline.Add(-time.Nanosecond)
				for range 2 {
					require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{'d'}, int(room)-3)}))
					result := c.triggerSending(at)
					require.NoError(t, result.err)
					require.True(t, result.progress)
					synctest.Wait()
				}
				require.Less(t, c.emission.bbr.budget(probe.deadline), protocol.ByteCount(64), "ordinary traffic consumes the real pacing credit")
				require.NotPanics(t, func() { require.NoError(t, c.triggerSending(probe.deadline).err) })
				synctest.Wait()
				if followup {
					require.True(t, probe.followupSent)
				} else {
					require.NotSame(t, probe, c.mtuFallback.probe)
				}
			})
		})
	}
}

func TestJumboFallbackBBRRetirement(t *testing.T) {
	for _, exhausted := range []bool{false, true} {
		name := "confirmed"
		if exhausted {
			name = "exhausted"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, _, socket, _ := newJumboRefusalPair(t, "bbrv3", "ordinary")
				synctest.Wait()
				socket.limit.Store(1500)
				if exhausted {
					socket.dropAtOrAbove.Store(1232)
				} else {
					socket.dropSize.Store(1438)
				}
				require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'d'}, 7000)))
				<-c.PathMTUFallbackV1()
				time.Sleep(time.Second)
				synctest.Wait()
				require.Equal(t, !exhausted, c.mtuFallback.confirmed)
				stats := c.sentPacketHandler.(interface {
					DeliveryStats() congestion.DeliveryStats
				}).DeliveryStats()
				require.Zero(t, stats.Live)
				require.Zero(t, stats.Outstanding)
				require.True(t, stats.Idle)
				require.NoError(t, c.CloseWithError(0, "done"))
			})
		})
	}
}

func TestJumboFallbackIgnoresPathProbeCategoryCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newJumboRefusalEmission(t)
		c := tc.conn
		now := monotime.Now()
		c.packetSizeFeedback.publish(c.pathGeneration, 8957)
		c.applyPacketSizeFallback(now)
		// These are real recovery registrations in the independent path-validation
		// category. The recovery packet under test still uses the concrete packer.
		for range 32 {
			pn := c.sentPacketHandler.PopPacketNumber(protocol.Encryption1RTT)
			c.sentPacketHandler.SentPacketWithContext(ackhandler.PacketContext{TupleGeneration: c.pathGeneration}, now, pn, protocol.InvalidPacketNumber, nil,
				[]ackhandler.Frame{{Frame: &wire.PingFrame{}, Handler: &packetSizeRecoveryHandler{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, true)
		}
		require.False(t, c.sentPacketHandler.CanSendPathProbe(), "the independent category is full")
		require.NoError(t, c.receivedPacketHandler.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
		c.lastPacketReceivedTime = now
		c.idleTimeout = time.Minute
		q := c.emission.queue.(*sendQueue)
		t.Cleanup(func() {
			for len(q.queue) > 0 {
				(<-q.queue).buf.Release()
			}
		})
		result := c.triggerSending(now)
		require.NoError(t, result.err)
		require.True(t, result.progress, "path validation capacity cannot block MTU recovery")
		ackTime := c.receivedPacketHandler.GetAlarmTimeout()
		require.NotZero(t, ackTime)
		result = c.triggerSending(ackTime)
		require.NoError(t, result.err)
		require.True(t, result.progress, "ordinary ACK emission still has its turn")
		require.NotEqual(t, blockModeHardBlocked, c.blocked)
		c.advancePacketSizeRecovery(c.mtuFallback.probe.deadline)
		c.pacingDeadline = 0
		loss := c.sentPacketHandler.GetLossDetectionTimeout()
		require.NotZero(t, loss)
		c.timer = time.NewTimer(time.Hour)
		defer c.timer.Stop()
		c.maybeResetTimer()
		select {
		case <-c.timer.C:
			require.Equal(t, loss, monotime.Now(), "the normal loss alarm remains eligible")
		case <-time.After(loss.Sub(now) + time.Millisecond):
			t.Fatal("ordinary loss alarm was suppressed by unrelated path-probe capacity")
		}
	})
}

// Ordinary PTO packing opportunities are separate from transport-owned recovery
// emission, including a follow-up PING that still has ordinary loss semantics.
func TestJumboFallbackPreservesPendingPTOCredits(t *testing.T) {
	emitted := make(map[string][]int)
	for _, kind := range []string{"control", "padded", "follow-up"} {
		t.Run(kind, func(t *testing.T) {
			tc := newJumboRefusalEmission(t)
			c := tc.conn
			now := monotime.Now()
			c.packetSizeFeedback.publish(c.pathGeneration, 8957)
			c.applyPacketSizeFallback(now)
			q := c.emission.queue.(*sendQueue)
			drain := func() []int {
				var sizes []int
				for len(q.queue) > 0 {
					entry := <-q.queue
					sizes = append(sizes, len(entry.buf.Data))
					entry.buf.Release()
				}
				return sizes
			}
			t.Cleanup(func() { drain() })
			switch kind {
			case "control":
				c.mtuFallback.active, c.mtuFallback.confirmed = false, true
			case "follow-up":
				require.NoError(t, c.triggerSending(now).err)
				require.Equal(t, []int{1438}, drain())
			}
			// This real outstanding DATAGRAM arms the ordinary app-data loss clock.
			require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: bytes.Repeat([]byte{'d'}, 500)}))
			result := c.emission.advance(now.Add(time.Millisecond), false)
			require.NoError(t, result.err)
			require.True(t, result.progress)
			require.Len(t, drain(), 1)
			deadline := c.sentPacketHandler.GetLossDetectionTimeout()
			require.NotZero(t, deadline)
			timeout, err := c.sentPacketHandler.OnLossDetectionTimeout(deadline)
			require.NoError(t, err)
			require.True(t, timeout.PTO)
			require.Equal(t, ackhandler.SendPTOAppData, c.sentPacketHandler.SendMode(deadline))
			// Reno may dispatch both ordinary PTOs in one opportunity. Recovery can
			// use its separate opportunity before or after them without consuming one.
			for range 2 {
				require.NoError(t, c.triggerSending(deadline).err)
			}
			emitted[kind] = drain()
			switch kind {
			case "padded":
				require.NotNil(t, c.mtuFallback.probe)
				require.True(t, c.mtuFallback.probe.deadline.After(deadline))
			case "follow-up":
				require.True(t, c.mtuFallback.probe.followupSent)
				require.NotZero(t, c.sentPacketHandler.GetLossDetectionTimeout(), "the follow-up PING retains ordinary loss-alarm eligibility")
			}
		})
	}
	control := emitted["control"]
	require.Len(t, control, 2, "the control retains both ordinary PTO dispatches")
	require.ElementsMatch(t, []int{control[0], control[1], 1438}, emitted["padded"])
	require.ElementsMatch(t, []int{control[0], control[1], 64}, emitted["follow-up"])
}

func TestJumboRetryRepeatedFallback(t *testing.T) {
	for _, controller := range []string{"reno", "bbrv3"} {
		for _, remote := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/remote=%v", controller, remote), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, s, socket, _ := newJumboRefusalPair(t, controller, "ordinary")
					signal := c.PathMTUFallbackV1()
					for episode := range 2 {
						if remote {
							socket.dropAtOrAbove.Store(1501)
						} else {
							socket.limit.Store(1500)
						}
						ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
						data := bytes.Repeat([]byte("repeatable recovery"), 32768)
						done := make(chan error, 1)
						go func() {
							stream, err := c.OpenUniStreamSync(ctx)
							if err == nil {
								_, err = stream.Write(data)
								if err == nil {
									err = stream.Close()
								}
							}
							done <- err
						}()
						stream, err := s.AcceptUniStream(ctx)
						require.NoError(t, err)
						got, err := io.ReadAll(stream)
						require.NoError(t, err)
						require.Equal(t, data, got)
						require.NoError(t, <-done)
						cancel()
						synctest.Wait()
						require.True(t, c.mtuFallback.confirmed)
						require.Equal(t, signal, c.PathMTUFallbackV1())
						select {
						case <-signal:
						default:
							t.Fatal("fallback signal open")
						}
						require.LessOrEqual(t, c.maxPacketSize(), protocol.ByteCount(1452))
						deadline := c.mtuRetry.deadline
						require.NotZero(t, deadline)
						socket.limit.Store(0)
						socket.dropAtOrAbove.Store(0)
						time.Sleep(deadline.Sub(monotime.Now()) - time.Nanosecond)
						synctest.Wait()
						require.LessOrEqual(t, c.maxPayloadSizeEstimate.Load(), uint32(1452))
						time.Sleep(time.Second)
						synctest.Wait()
						require.Greater(t, c.maxPacketSize(), protocol.ByteCount(8800), "episode %d", episode)
						ctx, cancel = context.WithTimeout(t.Context(), time.Second)
						payload := bytes.Repeat([]byte{'d'}, 1000)
						require.NoError(t, c.SendDatagram(payload))
						got, err = s.ReceiveDatagram(ctx)
						require.NoError(t, err)
						require.Equal(t, payload, got)
						cancel()
					}
					require.NoError(t, c.CloseWithError(0, "done"))
				})
			})
		}
	}
}

func TestJumboRetryMigrationDestinationCeiling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, socket, migration := newJumboRefusalPair(t, "reno", "ordinary")
		synctest.Wait()
		// Migration has not initialized this Transport. Its sealed default is 1452.
		migration.packetCeiling = 0
		socket.limit.Store(1500)
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'x'}, 8000)))
		time.Sleep(time.Second)
		synctest.Wait()
		require.True(t, c.mtuFallback.confirmed)
		deadline := c.mtuRetry.deadline
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		path, err := c.AddPath(migration)
		require.NoError(t, err)
		require.NoError(t, path.Probe(ctx))
		require.NoError(t, path.Switch())
		c.scheduleSending()
		synctest.Wait()
		time.Sleep(61 * time.Second)
		synctest.Wait()
		require.EqualValues(t, 1452, c.currentPathPacketCeiling())
		require.LessOrEqual(t, c.maxPacketSize(), protocol.ByteCount(1452))
		ceiling, _ := c.PathMTUInfoV1()
		require.EqualValues(t, 8972, ceiling)
		require.Equal(t, deadline, c.mtuRetry.deadline)
		require.NoError(t, c.CloseWithError(0, "done"))
	})
}

func TestJumboRetryOrdinaryIdleRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s, socket, _ := newJumboRefusalPair(t, "reno", "ordinary")
		synctest.Wait()
		c.config.KeepAlivePeriod, s.config.KeepAlivePeriod = 0, 0
		c.idleTimeout, s.idleTimeout = 3*time.Minute, 3*time.Minute
		socket.limit.Store(1500)
		require.NoError(t, c.SendDatagram(bytes.Repeat([]byte{'x'}, 8000)))
		time.Sleep(time.Second)
		synctest.Wait()
		require.True(t, c.mtuFallback.confirmed)

		socket.limit.Store(0)
		time.Sleep(61 * time.Second)
		synctest.Wait()
		require.Greater(t, c.maxPacketSize(), protocol.ByteCount(8800))
		select {
		case <-c.Context().Done():
			t.Fatal("connection expired during ordinary probe/ACK activity")
		default:
		}
		require.Zero(t, c.mtuRetry.deadline)
		// Cross the pre-retry idle expiry while remaining inside the refreshed one.
		time.Sleep(130 * time.Second)
		synctest.Wait()
		select {
		case <-c.Context().Done():
			t.Fatal("probe ACK did not refresh ordinary idle expiry")
		default:
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		select {
		case <-c.Context().Done():
		default:
			t.Fatal("idle connection did not expire after probe traffic stopped")
		}
	})
}

func TestJumboRetryMigrationBeforeFirstFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, migration := newJumboRefusalPair(t, "reno", "ordinary")
		synctest.Wait()
		socket := &jumboRefusingConn{basicConn: migration.Conn.(*basicConn)}
		migration.Conn, migration.packetCeiling = socket, 0
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		path, err := c.AddPath(migration)
		require.NoError(t, err)
		require.NoError(t, path.Probe(ctx))
		require.NoError(t, path.Switch())
		c.scheduleSending()
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		require.EqualValues(t, 1452, c.mtuRetry.pathCeiling)
		require.Zero(t, c.mtuFallback.started)
		ceiling, _ := c.PathMTUInfoV1()
		require.EqualValues(t, 8972, ceiling)
		require.NoError(t, c.CloseWithError(0, "done"))
	})
}
