//go:build darwin || linux || freebsd

package quic

import (
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestNativeConstructionReadinessIsLocal(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		tc := newEmissionTestConnection(t, false)
		e := startNativeEndpoint(endpointTestNative{}, 100*time.Millisecond, nil)
		require.NoError(t, tc.conn.useNativeOrdinary(e, netip.MustParseAddrPort("1.2.3.4:4321"), packetInfo{}))
		sender := tc.conn.emission.local.(*nativeOrdinarySender)
		defer func() { sender.Close(); <-e.stop() }()
		require.Nil(t, tc.conn.emission.capacity())
		var count int
		var demand bool
		e.do(func(s *endpointState) { count, demand = s.count, sender.participant.wait[0].pending })
		require.Zero(t, count, "construction readiness must reserve only connection-local capacity")
		require.False(t, demand, "a readiness query cannot advertise guessed demand")
	})
}

func TestNativeStagedRefusalAndExactTransfer(t *testing.T) {
	for _, finish := range []string{"admit", "lease expiry", "expire", "Retry", "drain", "revoke", "retire"} {
		t.Run(finish, func(t *testing.T) {
			nativeOrdinaryTest(t, func(t *testing.T) {
				tc, sender, socket := nativeProbeRecoveryConnection(t, "reno")
				c, e := tc.conn, sender.endpoint
				socket.hold = nativeProbeHoldAll
				for range 4 {
					require.NoError(t, e.offer(sender.participant, nativeProbeLane, endpointTestRequest(sender.participant.id, "occupy native")))
				}
				synctest.Wait()
				require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("frozen local datagram")}))
				result := c.emission.send(monotime.Now(), true)
				require.NoError(t, result.err)
				require.True(t, result.progress, "local capacity permits construction before endpoint admission")
				require.Nil(t, c.datagramQueue.Peek(), "route is frozen before destructive extraction")
				var staged *ordinaryLocalRecord
				for i := range sender.records {
					if sender.records[i].state == ordinaryStaged {
						staged = &sender.records[i]
						break
					}
				}
				require.NotNil(t, staged)
				buffer, deadline := staged.request.members[0].buffer, staged.deadline
				require.Equal(t, 1, buffer.refCount)
				var retained, demandBytes int
				e.do(func(_ *endpointState) {
					retained = sender.participant.retained
					demandBytes = sender.participant.wait[0].bytes
				})
				require.Equal(t, 4, retained, "refusal transfers no extra record")
				require.EqualValues(t, buffer.Cap(), demandBytes, "only exact backing capacity is advertised")
				require.Equal(t, deadline, sender.localDeadline())
				switch finish {
				case "admit", "lease expiry":
					socket.hold = nil
					socket.release()
					synctest.Wait()
					if finish == "lease expiry" {
						_, err := e.exchange(sender.participant, nil, nil)
						require.NoError(t, err)
						time.Sleep(endpointLease + 2*endpointRetry)
					}
					require.NoError(t, sender.consume())
					synctest.Wait()
					require.NoError(t, sender.consume())
					synctest.Wait()
					require.NoError(t, sender.consume())
					require.Zero(t, buffer.refCount)
					require.Len(t, socket.writes, 5)
					require.Contains(t, string(socket.writes[4].data), "frozen local datagram")
					require.Zero(t, sender.droppedDatagrams)
				case "expire":
					c.timer = time.NewTimer(time.Hour)
					defer c.timer.Stop()
					c.handshakeComplete = true
					c.lastPacketReceivedTime = monotime.Now()
					c.idleTimeout = time.Second
					c.blocked = blockModeHardBlocked
					c.maybeResetTimer()
					<-c.timer.C
					require.Equal(t, deadline, monotime.Now(), "the local deadline precedes hard-blocked protocol alarms")
					require.NoError(t, sender.consume())
					require.Zero(t, buffer.refCount)
					require.EqualValues(t, 1, sender.droppedDatagrams)
					require.Zero(t, sender.localDeadline())
				case "Retry":
					sender.reset()
					require.Zero(t, buffer.refCount)
				case "drain":
					sender.drain()
					require.Zero(t, buffer.refCount)
				case "revoke":
					epoch := &responseEpoch{}
					staged.request.epoch = epoch
					epoch.revoked.Store(true)
					require.NoError(t, sender.consume())
					require.Zero(t, buffer.refCount)
				case "retire":
					var cutoff atomic.Uint64
					staged.request.connIDPermit = connIDPermit{retirePriorTo: &cutoff}
					cutoff.Store(1)
					require.NoError(t, sender.consume())
					require.Zero(t, buffer.refCount)
					require.EqualValues(t, 1, sender.droppedDatagrams)
				}
				if finish != "admit" && finish != "lease expiry" {
					socket.hold = nil
					socket.release()
					synctest.Wait()
					for _, write := range socket.writes {
						require.NotContains(t, string(write.data), "frozen local datagram", "canceled local payload never reaches the native writer")
					}
				}
			})
		})
	}
}

func TestNativeEmptyCompletionDrainStaysQuiet(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		_, sender, _ := nativeProbeRecoveryConnection(t, "reno")
		sender.participant.completed <- struct{}{}
		require.NoError(t, sender.consume())
		require.NoError(t, sender.consume())
		select {
		case <-sender.participant.completed:
			t.Fatal("empty drain manufactured another completion wake")
		default:
		}
		select {
		case <-sender.connection.sendingScheduled:
			t.Fatal("empty drain scheduled another send")
		default:
		}
	})
}

func TestNativeQuietConsumeDoesNotPollEndpoint(t *testing.T) {
	_, sender, _ := nativeProbeRecoveryConnection(t, "reno")
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() { sender.endpoint.do(func(*endpointState) { close(entered); <-release }) }()
	<-entered
	go func() { _ = sender.consume(); close(finished) }()
	// Mutex waiters cannot become durably blocked in synctest. A real timeout
	// preserves the quiet-drain assertion while endpoint control is unavailable.
	quiet := false
	select {
	case <-finished:
		quiet = true
	case <-time.After(time.Second):
	}
	close(release)
	<-finished
	require.True(t, quiet, "a quiet local drain must not wait for endpoint control")
}

func TestNativeStagedFIFOHeadExpiryWithdrawsExactDemand(t *testing.T) {
	nativeOrdinaryTest(t, func(t *testing.T) {
		tc, sender, socket := nativeProbeRecoveryConnection(t, "reno")
		c, e := tc.conn, sender.endpoint
		socket.hold = nativeProbeHoldAll
		for range 4 {
			require.NoError(t, e.offer(sender.participant, nativeProbeLane, endpointTestRequest(sender.participant.id, "occupy native")))
		}
		synctest.Wait()
		var first, second *ordinaryLocalRecord
		for i, payload := range []string{"old frozen head", "new frozen successor"} {
			require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte(payload)}))
			require.NoError(t, c.emission.send(monotime.Now(), true).err)
			for j := range sender.records {
				r := &sender.records[j]
				if r.state == ordinaryStaged && (first == nil || r.identity.registration > first.identity.registration) {
					if i == 0 {
						first = r
					} else {
						second = r
					}
				}
			}
			if i == 0 {
				time.Sleep(time.Millisecond)
			}
		}
		require.NotNil(t, first)
		require.NotNil(t, second)
		oldBuffer, newBuffer := first.request.members[0].buffer, second.request.members[0].buffer
		var sequence uint64
		e.do(func(*endpointState) { sequence = sender.participant.wait[0].sequence })
		require.Equal(t, first.identity.registration, sequence, "only the oldest frozen head advertises demand")
		time.Sleep(monotime.Until(first.deadline))
		require.NoError(t, sender.consume())
		require.Zero(t, oldBuffer.refCount)
		require.Equal(t, 1, newBuffer.refCount)
		e.do(func(*endpointState) { sequence = sender.participant.wait[0].sequence })
		require.Equal(t, second.identity.registration, sequence, "expiry withdraws the old head before replacement")
		time.Sleep(monotime.Until(second.deadline))
		synctest.Wait()
		require.NoError(t, sender.consume())
		require.Zero(t, newBuffer.refCount)
		var pending bool
		e.do(func(*endpointState) { pending = sender.participant.wait[0].pending })
		require.False(t, pending, "a departed head leaves no stale demand")
		require.EqualValues(t, 2, sender.droppedDatagrams)
	})
}

func TestNativeStagedKeepAliveExpiryRearmsAndPreservesNewer(t *testing.T) {
	t.Run("rearms after unsubmitted expiry and sends replacement PING before idle timeout", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			tc, sender, socket := nativeProbeRecoveryConnection(t, "reno")
			c := tc.conn
			c.mtuDiscoverer = nil
			c.config.KeepAlivePeriod = 200 * time.Millisecond
			c.keepAliveInterval = 200 * time.Millisecond
			c.idleTimeout = 10 * time.Second
			c.handshakeComplete = true
			c.lastPacketReceivedTime = monotime.Now()
			c.timer = time.NewTimer(time.Hour)
			defer c.timer.Stop()

			time.Sleep(200 * time.Millisecond)
			socket.hold = nativeProbeHoldAll
			for range 4 {
				require.NoError(t, sender.endpoint.offer(sender.participant, nativeProbeLane, endpointTestRequest(sender.participant.id, "occupy native")))
			}
			synctest.Wait()
			require.True(t, c.maybeQueueKeepAlive(monotime.Now()))
			res := c.emission.send(monotime.Now(), true)
			require.NoError(t, res.err)
			require.True(t, res.progress)
			deadline := sender.localDeadline()
			require.NotZero(t, deadline, "keep-alive PING should be staged while endpoint is occupied")
			require.Zero(t, c.nextKeepAliveTime())
			for _, w := range socket.writes {
				require.Equal(t, "occupy native", string(w.data))
			}

			// Advance to the local staging deadline and expire the staged packet as LocalPacketUnsubmitted.
			c.maybeResetTimer()
			<-c.timer.C
			require.Equal(t, deadline, monotime.Now())
			require.NoError(t, sender.consume())
			require.Zero(t, sender.localDeadline())
			require.False(t, c.retransmissionQueue.HasData(protocol.Encryption1RTT))
			require.Zero(t, c.sentPacketHandler.GetLossDetectionTimeout())

			// Keep-alive must be re-armed without any incoming peer traffic.
			nextKA := c.nextKeepAliveTime()
			require.NotZero(t, nextKA, "unsubmitted keep-alive must re-arm nextKeepAliveTime")
			require.False(t, monotime.Now().Before(nextKA))

			// Restore capacity without incoming peer traffic and verify a replacement PING reaches the socket.
			socket.hold = nil
			socket.release()
			synctest.Wait()
			require.NoError(t, sender.consume())
			require.True(t, monotime.Now().Before(c.nextIdleTimeoutTime()))
			writesBefore := len(socket.writes)
			for _, w := range socket.writes {
				require.Equal(t, "occupy native", string(w.data))
			}

			require.True(t, c.maybeQueueKeepAlive(monotime.Now()))
			res = c.emission.send(monotime.Now(), true)
			require.NoError(t, res.err)
			require.True(t, res.progress)
			synctest.Wait()
			require.NoError(t, sender.consume())

			require.Len(t, socket.writes, writesBefore+1)
			frames, err := decodeSchedulingFrames(socket.writes[writesBefore].data, c.connIDManager.Get().Len())
			require.NoError(t, err)
			require.Contains(t, frames, &wire.PingFrame{})
			require.NotZero(t, c.sentPacketHandler.GetLossDetectionTimeout(), "recovery must track the submitted replacement keep-alive")
		})
	})

	t.Run("delayed unsubmitted completion does not disturb receive activity or newer keep-alive", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			tc, sender, socket := nativeProbeRecoveryConnection(t, "reno")
			c := tc.conn
			c.mtuDiscoverer = nil
			c.rttStats.SetMaxAckDelay(0)
			c.rttStats.ResetForPathMigration()
			c.rttStats.UpdateRTT(time.Millisecond, 0)
			c.config.KeepAlivePeriod = 5 * time.Millisecond
			c.keepAliveInterval = 5 * time.Millisecond
			c.idleTimeout = 10 * time.Second
			c.handshakeComplete = true
			c.lastPacketReceivedTime = monotime.Now()

			time.Sleep(monotime.Until(c.nextKeepAliveTime()))
			socket.hold = nativeProbeHoldAll
			for range 4 {
				require.NoError(t, sender.endpoint.offer(sender.participant, nativeProbeLane, endpointTestRequest(sender.participant.id, "occupy native")))
			}
			synctest.Wait()

			// Stage keep-alive generation 1.
			require.True(t, c.maybeQueueKeepAlive(monotime.Now()))
			require.NoError(t, c.emission.send(monotime.Now(), true).err)
			firstDeadline := sender.localDeadline()
			require.NotZero(t, firstDeadline)
			require.EqualValues(t, 1, c.keepAliveGeneration)

			// Intervening receive activity clears keepAlivePingSent, then a newer keep-alive
			// generation 2 is staged before generation 1 expires. Both deadlines stay within
			// the endpoint's 100ms budget + 20ms tolerance so the endpoint remains healthy.
			time.Sleep(2 * time.Millisecond)
			c.recordReceiveActivity(monotime.Now())
			require.False(t, c.keepAlivePingSent)

			time.Sleep(monotime.Until(c.nextKeepAliveTime()))
			secondDeadline := monotime.Now().Add(sender.endpoint.budget)
			require.True(t, c.maybeQueueKeepAlive(monotime.Now()))
			require.NoError(t, c.emission.send(monotime.Now(), true).err)
			require.EqualValues(t, 2, c.keepAliveGeneration)
			require.True(t, c.keepAlivePingSent)

			// Expiring generation 1 must not disturb generation 2.
			time.Sleep(monotime.Until(firstDeadline))
			require.NoError(t, sender.consume())
			require.True(t, c.keepAlivePingSent, "stale generation-1 completion must not clear newer keep-alive")
			require.EqualValues(t, 2, c.keepAliveGeneration)
			require.Zero(t, c.nextKeepAliveTime())

			// Expiring generation 2 (now queued in the endpoint while the first occupy
			// write is still held) re-arms keep-alive cleanly.
			time.Sleep(monotime.Until(secondDeadline))
			synctest.Wait()
			require.NoError(t, sender.consume())
			require.False(t, c.keepAlivePingSent)
			require.NotZero(t, c.nextKeepAliveTime())

			// Release the occupied probes within tolerance before advancing to idle timeout.
			socket.hold = nil
			socket.release()
			synctest.Wait()
			require.NoError(t, sender.consume())

			// Once idle timeout is reached, maybeQueueKeepAlive yields to idle timeout.
			time.Sleep(monotime.Until(c.nextIdleTimeoutTime()))
			require.False(t, c.maybeQueueKeepAlive(monotime.Now()))
		})
	})

	t.Run("network loss of submitted keep-alive PING does not enqueue PING retransmission", func(t *testing.T) {
		nativeOrdinaryTest(t, func(t *testing.T) {
			tc, sender, socket := nativeProbeRecoveryConnection(t, "reno")
			c := tc.conn
			c.mtuDiscoverer = nil
			c.config.KeepAlivePeriod = 200 * time.Millisecond
			c.keepAliveInterval = 200 * time.Millisecond
			c.idleTimeout = 10 * time.Second
			c.handshakeComplete = true
			c.lastPacketReceivedTime = monotime.Now()

			time.Sleep(200 * time.Millisecond)
			require.True(t, c.maybeQueueKeepAlive(monotime.Now()))
			res := c.emission.send(monotime.Now(), true)
			require.NoError(t, res.err)
			require.True(t, res.progress)
			synctest.Wait()
			require.NoError(t, sender.consume())
			require.Len(t, socket.writes, 1)

			// Trigger packet-threshold loss of the submitted keep-alive packet via 3 trailing packets.
			now := monotime.Now()
			localRecovery := c.sentPacketHandler.(ackhandler.LocalSentPacketHandler)
			tailPNs := make([]protocol.PacketNumber, 0, 3)
			for range 3 {
				pn := c.sentPacketHandler.PopPacketNumber(protocol.Encryption1RTT)
				tok, err := localRecovery.RegisterLocalPacket(ackhandler.PacketContext{}, now, pn, protocol.InvalidPacketNumber, nil, []ackhandler.Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 100)
				require.NoError(t, err)
				require.NoError(t, localRecovery.CompleteLocalPacket(tok, ackhandler.LocalPacketAccepted, now))
				tailPNs = append(tailPNs, pn)
			}
			var ranges []wire.AckRange
			for _, pn := range slices.Backward(tailPNs) {
				if len(ranges) != 0 && ranges[len(ranges)-1].Smallest == pn+1 {
					ranges[len(ranges)-1].Smallest = pn
				} else {
					ranges = append(ranges, wire.AckRange{Smallest: pn, Largest: pn})
				}
			}
			_, err := c.sentPacketHandler.ReceivedAck(&wire.AckFrame{AckRanges: ranges}, protocol.Encryption1RTT, now.Add(time.Millisecond))
			require.NoError(t, err)
			require.False(t, c.retransmissionQueue.HasData(protocol.Encryption1RTT), "ordinary network loss must not enqueue PING retransmission")
			require.False(t, c.framer.HasData())
			require.True(t, c.keepAlivePingSent)
		})
	})
}
