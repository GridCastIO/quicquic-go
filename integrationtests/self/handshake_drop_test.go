package self_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/testutils/events"
	"github.com/GridCastIO/quicquic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

func dropTestProtocolClientSpeaksFirst(t *testing.T, ln *quic.Listener, clientConn net.PacketConn, clientConf *tls.Config, timeout time.Duration, data []byte, diagnostics *handshakeDiagnostics) *quic.Conn {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	diagnostics.phase(true, "dial")
	conn, err := quic.Dial(
		ctx,
		clientConn,
		ln.Addr(),
		clientConf,
		getQuicConfig(&quic.Config{
			Tracer:                  diagnostics.tracer,
			MaxIdleTimeout:          timeout,
			HandshakeIdleTimeout:    timeout,
			DisablePathMTUDiscovery: true,
		}),
	)
	diagnostics.phase(true, fmt.Sprintf("dial returned: %v", err))
	require.NoError(t, err)
	defer diagnostics.closeConnection(true, conn)

	diagnostics.phase(true, "open stream")
	str, err := conn.OpenUniStream()
	diagnostics.phase(true, fmt.Sprintf("open stream returned: %v", err))
	require.NoError(t, err)
	errChan := make(chan error, 1)
	go func() {
		defer func() {
			diagnostics.phase(true, "close stream")
			err := str.Close()
			diagnostics.phase(true, fmt.Sprintf("close stream returned: %v", err))
		}()
		diagnostics.phase(true, "write stream")
		n, err := str.Write(data)
		diagnostics.phase(true, fmt.Sprintf("write stream returned: bytes=%d err=%v", n, err))
		errChan <- err
	}()

	diagnostics.phase(false, "accept connection")
	serverConn, err := ln.Accept(ctx)
	diagnostics.phase(false, fmt.Sprintf("accept connection returned: %v", err))
	require.NoError(t, err)
	diagnostics.phase(false, "accept stream")
	serverStr, err := serverConn.AcceptUniStream(ctx)
	diagnostics.phase(false, fmt.Sprintf("accept stream returned: %v", err))
	require.NoError(t, err)
	diagnostics.phase(false, "read stream")
	b, err := io.ReadAll(&readerWithTimeout{Reader: serverStr, Timeout: timeout})
	diagnostics.phase(false, fmt.Sprintf("read stream returned: bytes=%d err=%v", len(b), err))
	require.NoError(t, err)
	require.Equal(t, b, data)
	diagnostics.closeConnection(false, serverConn)

	return conn
}

func dropTestProtocolServerSpeaksFirst(t *testing.T, ln *quic.Listener, clientConn net.PacketConn, clientConf *tls.Config, timeout time.Duration, data []byte, diagnostics *handshakeDiagnostics) *quic.Conn {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	diagnostics.phase(true, "dial")
	conn, err := quic.Dial(
		ctx,
		clientConn,
		ln.Addr(),
		clientConf,
		getQuicConfig(&quic.Config{
			Tracer:                  diagnostics.tracer,
			MaxIdleTimeout:          timeout,
			HandshakeIdleTimeout:    timeout,
			DisablePathMTUDiscovery: true,
		}),
	)
	diagnostics.phase(true, fmt.Sprintf("dial returned: %v", err))
	require.NoError(t, err)

	errChan := make(chan error, 1)
	go func() {
		defer close(errChan)
		defer diagnostics.closeConnection(true, conn)
		diagnostics.phase(true, "accept stream")
		str, err := conn.AcceptUniStream(ctx)
		diagnostics.phase(true, fmt.Sprintf("accept stream returned: %v", err))
		if err != nil {
			errChan <- err
			return
		}
		diagnostics.phase(true, "read stream")
		b, err := io.ReadAll(&readerWithTimeout{Reader: str, Timeout: timeout})
		diagnostics.phase(true, fmt.Sprintf("read stream returned: bytes=%d err=%v", len(b), err))
		if err != nil {
			errChan <- err
			return
		}
		if !bytes.Equal(b, data) {
			errChan <- fmt.Errorf("data mismatch: %x != %x", b, data)
			return
		}
	}()

	diagnostics.phase(false, "accept connection")
	serverConn, err := ln.Accept(ctx)
	diagnostics.phase(false, fmt.Sprintf("accept connection returned: %v", err))
	require.NoError(t, err)
	diagnostics.phase(false, "open stream")
	serverStr, err := serverConn.OpenUniStream()
	diagnostics.phase(false, fmt.Sprintf("open stream returned: %v", err))
	require.NoError(t, err)
	diagnostics.phase(false, "write stream")
	n, err := serverStr.Write(data)
	diagnostics.phase(false, fmt.Sprintf("write stream returned: bytes=%d err=%v", n, err))
	require.NoError(t, err)
	diagnostics.phase(false, "close stream")
	err = serverStr.Close()
	diagnostics.phase(false, fmt.Sprintf("close stream returned: %v", err))
	require.NoError(t, err)

	select {
	case err := <-errChan:
		require.NoError(t, err)
	case <-time.After(timeout):
		t.Fatal("client worker not finished")
	}

	select {
	case <-conn.Context().Done():
	case <-time.After(timeout):
		t.Fatal("client connection not closed")
	}

	return conn
}

func dropTestProtocolNobodySpeaks(t *testing.T, ln *quic.Listener, clientConn net.PacketConn, clientConf *tls.Config, timeout time.Duration, _ []byte, diagnostics *handshakeDiagnostics) *quic.Conn {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	diagnostics.phase(true, "dial")
	conn, err := quic.Dial(
		ctx,
		clientConn,
		ln.Addr(),
		clientConf,
		getQuicConfig(&quic.Config{
			Tracer:                  diagnostics.tracer,
			MaxIdleTimeout:          timeout,
			HandshakeIdleTimeout:    timeout,
			DisablePathMTUDiscovery: true,
		}),
	)
	diagnostics.phase(true, fmt.Sprintf("dial returned: %v", err))
	require.NoError(t, err)
	defer diagnostics.closeConnection(true, conn)

	diagnostics.phase(false, "accept connection")
	serverConn, err := ln.Accept(ctx)
	diagnostics.phase(false, fmt.Sprintf("accept connection returned: %v", err))
	require.NoError(t, err)
	diagnostics.closeConnection(false, serverConn)

	return conn
}

func dropCallbackDropNthPacket(dir direction, ns ...int) func(direction, simnet.Packet) bool {
	var toClient, toServer atomic.Int32
	return func(d direction, p simnet.Packet) bool {
		switch d {
		case directionToClient:
			c := toClient.Add(1)
			if d == dir || dir == directionBoth {
				return slices.Contains(ns, int(c))
			}
		case directionToServer:
			c := toServer.Add(1)
			if dir == d || dir == directionBoth {
				return slices.Contains(ns, int(c))
			}
		}
		return false
	}
}

func dropCallbackDropOneThird(dir direction) func(direction, simnet.Packet) bool {
	return dropCallbackDropOneThirdWithDecision(dir, func() bool { return mrand.IntN(3) == 0 })
}

func dropCallbackDropOneThirdWithDecision(dir direction, shouldDrop func() bool) func(direction, simnet.Packet) bool {
	const maxSequentiallyDropped = 10
	var mx sync.Mutex
	var toClient, toServer int
	return func(d direction, p simnet.Packet) bool {
		if dir != directionBoth && d != dir {
			return false
		}
		mx.Lock()
		defer mx.Unlock()
		drop := shouldDrop()
		// never drop more than 10 consecutive packets
		if d == directionToClient || d == directionBoth {
			if drop {
				toClient++
				if toClient > maxSequentiallyDropped {
					drop = false
				}
			}
			if !drop {
				toClient = 0
			}
		}
		if d == directionToServer || d == directionBoth {
			if drop {
				toServer++
				if toServer > maxSequentiallyDropped {
					drop = false
				}
			}
			if !drop {
				toServer = 0
			}
		}
		return drop
	}
}

func TestHandshakeWithPacketLoss(t *testing.T) {
	data := GeneratePRData(5000)
	const timeout = 2 * time.Minute
	const rtt = 20 * time.Millisecond

	type dropPattern string

	const (
		dropPatternDrop1stPacket         dropPattern = "drop 1st packet"
		dropPatternDropFirst3Packets     dropPattern = "drop first 3 packets"
		dropPatternDropOneThirdOfPackets dropPattern = "drop 1/3 of packets"
		dropPatternPeriodicPhase1        dropPattern = "drop every 3rd of first 30 packets, phase 1"
		dropPatternPeriodicPhase2        dropPattern = "drop every 3rd of first 30 packets, phase 2"
		dropPatternPeriodicPhase3        dropPattern = "drop every 3rd of first 30 packets, phase 3"
	)

	type testConfig struct {
		postQuantum   bool
		longCertChain bool
		doRetry       bool
	}

	for _, dir := range []direction{directionToClient, directionToServer, directionBoth} {
		for _, pattern := range []dropPattern{
			dropPatternDrop1stPacket,
			dropPatternDropFirst3Packets,
			dropPatternPeriodicPhase1,
			dropPatternPeriodicPhase2,
			dropPatternPeriodicPhase3,
			dropPatternDropOneThirdOfPackets,
		} {
			t.Run(fmt.Sprintf("%s in direction %s", pattern, dir), func(t *testing.T) {
				if pattern == dropPatternDropOneThirdOfPackets && os.Getenv("QUIC_GO_TEST_RANDOM_LOSS") != "1" {
					t.Skip("random loss is opt-in stress; set QUIC_GO_TEST_RANDOM_LOSS=1")
				}
				for _, conf := range []testConfig{
					{postQuantum: false, longCertChain: false, doRetry: true},
					{postQuantum: false, longCertChain: false, doRetry: false},
					{postQuantum: false, longCertChain: true, doRetry: false},
					{postQuantum: true, longCertChain: false, doRetry: false},
					{postQuantum: true, longCertChain: true, doRetry: false},
				} {
					for _, test := range []struct {
						name string
						fn   func(t *testing.T, ln *quic.Listener, clientConn net.PacketConn, clientConf *tls.Config, timeout time.Duration, data []byte, diagnostics *handshakeDiagnostics) *quic.Conn
					}{
						{"client speaks first", dropTestProtocolClientSpeaksFirst},
						{"server speaks first", dropTestProtocolServerSpeaksFirst},
						{"nobody speaks", dropTestProtocolNobodySpeaks},
					} {
						t.Run(fmt.Sprintf("retry: %t/post quantum: %t/long cert chain: %t/%s", conf.doRetry, conf.postQuantum, conf.longCertChain, test.name), func(t *testing.T) {
							synctest.Test(t, func(t *testing.T) {
								diagnostics := newHandshakeDiagnostics(t, fmt.Sprintf("test=%s requested_direction=%s loss=%s retry=%t speaking=%s post_quantum=%t long_chain=%t version=%s", t.Name(), dir, pattern, conf.doRetry, test.name, conf.postQuantum, conf.longCertChain, version))
								clientAddr := &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}
								serverAddr := &net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}
								var fn func(direction, simnet.Packet) bool
								switch pattern {
								case dropPatternDrop1stPacket:
									fn = dropCallbackDropNthPacket(dir, 1)
								case dropPatternDropFirst3Packets:
									fn = dropCallbackDropNthPacket(dir, 1, 2, 3)
								case dropPatternDropOneThirdOfPackets:
									fn = dropCallbackDropOneThird(dir)
								case dropPatternPeriodicPhase1:
									fn = dropCallbackDropNthPacket(dir, 1, 4, 7, 10, 13, 16, 19, 22, 25, 28)
								case dropPatternPeriodicPhase2:
									fn = dropCallbackDropNthPacket(dir, 2, 5, 8, 11, 14, 17, 20, 23, 26, 29)
								case dropPatternPeriodicPhase3:
									fn = dropCallbackDropNthPacket(dir, 3, 6, 9, 12, 15, 18, 21, 24, 27, 30)
								}
								var numDropped atomic.Int32
								n := &simnet.Simnet{
									Router: &directionAwareDroppingRouter{
										ClientAddr: clientAddr,
										ServerAddr: serverAddr,
										Drop: diagnostics.observeDrop(func(d direction, p simnet.Packet) bool {
											drop := fn(d, p)
											if drop {
												numDropped.Add(1)
											}
											return drop
										}),
									},
								}
								settings := simnet.NodeBiDiLinkSettings{Latency: rtt / 2}
								clientConn := n.NewEndpoint(clientAddr, settings)
								defer clientConn.Close()
								serverConn := n.NewEndpoint(serverAddr, settings)
								defer serverConn.Close()
								require.NoError(t, n.Start())
								defer n.Close()

								var tlsConf *tls.Config
								if conf.longCertChain {
									tlsConf = getTLSConfigWithLongCertChain()
								} else {
									tlsConf = getTLSConfig()
								}
								clientConf := getTLSClientConfig()
								if !conf.postQuantum {
									clientConf.CurvePreferences = []tls.CurveID{tls.CurveP384}
								}

								tr := &quic.Transport{
									Conn:                serverConn,
									Tracer:              &handshakeDiagnosticRecorder{diagnostics: diagnostics, source: "server listener"},
									VerifySourceAddress: func(net.Addr) bool { return conf.doRetry },
								}
								defer tr.Close()

								ln, err := tr.Listen(
									tlsConf,
									getQuicConfig(&quic.Config{
										Tracer:                  diagnostics.tracer,
										MaxIdleTimeout:          timeout,
										HandshakeIdleTimeout:    timeout,
										DisablePathMTUDiscovery: true,
									}),
								)
								require.NoError(t, err)
								defer ln.Close()

								conn := test.fn(t, ln, clientConn, clientConf, timeout, data, diagnostics)
								curveID := getCurveID(conn.ConnectionState().TLS)
								if conf.postQuantum {
									require.Equal(t, tls.X25519MLKEM768, curveID)
								} else {
									require.Equal(t, tls.CurveP384, curveID)
								}

								if pattern == dropPatternDrop1stPacket || pattern == dropPatternDropFirst3Packets {
									require.NotZero(t, numDropped.Load())
								}
								t.Logf("dropped %d packets", numDropped.Load())
							})
						})
					}
				}
			})
		}
	}
}

// A server with setup admission sends another Retry to an attempt whose earlier
// ones were lost, even if the application no longer asks for one: the attempt
// still completes, and takes one reservation.
func TestHandshakeSetupAdmissionLostRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The hybrid ClientHello spans two datagrams, each answered with a
		// Retry. Losing both makes the client repeat its Initials.
		const lostRetries = 2

		var retries atomic.Int32
		clientConn, serverConn, closeFn := newSimnetLinkWithRouter(t, 20*time.Millisecond, &droppingRouter{
			Drop: func(p simnet.Packet) bool {
				return containsPacketType(p.Data, protocol.PacketTypeRetry) && retries.Add(1) <= lostRetries
			},
		})
		defer closeFn(t)

		var verifications, reservations atomic.Int32
		tr := &quic.Transport{
			Conn:                serverConn,
			VerifySourceAddress: func(net.Addr) bool { return verifications.Add(1) == 1 },
		}
		defer tr.Close()
		require.NoError(t, tr.ConfigureSetupAdmissionV1(
			func(netip.AddrPort) (time.Time, func() bool, func(), func(bool), bool) {
				reservations.Add(1)
				return time.Now().Add(time.Minute), func() bool { return true }, func() {}, func(bool) {}, true
			},
		))
		ln, err := tr.Listen(getTLSConfig(), getQuicConfig(nil))
		require.NoError(t, err)
		defer ln.Close()

		clientTLS := getTLSClientConfig()
		clientTLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		// The attempt is remembered for 5 seconds. A shorter deadline ensures that
		// it completes because of another Retry, and not because it was forgotten.
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		conn, err := quic.Dial(ctx, clientConn, ln.Addr(), clientTLS, getQuicConfig(nil))
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")
		serverSide, err := ln.Accept(ctx)
		require.NoError(t, err)
		defer serverSide.CloseWithError(0, "")

		require.Greater(t, retries.Load(), int32(lostRetries), "the client must have received a repeated Retry")
		require.EqualValues(t, 1, reservations.Load())
	})
}

func TestHandshakePacketBuffering(t *testing.T) {
	for _, tc := range []struct {
		name             string
		curve            tls.CurveID
		delayClientHello bool
	}{
		{name: "hybrid", curve: tls.X25519MLKEM768},
		{name: "classical", curve: tls.CurveP384},
		{name: "fragmented ClientHello", curve: tls.X25519MLKEM768, delayClientHello: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testHandshakePacketBuffering(t, tc.curve, tc.delayClientHello)
		})
	}
}

func testHandshakePacketBuffering(t *testing.T, curve tls.CurveID, delayClientHello bool) {
	t.Helper()

	synctest.Test(t, func(t *testing.T) {
		const rtt = 20 * time.Millisecond

		clientAddr := &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}
		serverAddr := &net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}
		var serverEventRecorder events.Recorder
		var corruptedFirst atomic.Bool
		n := &simnet.Simnet{
			Router: &callbackRouter{
				Router: &simnet.PerfectRouter{},
				OnSendPacket: func(p simnet.Packet) {
					if corruptedFirst.Load() || p.To.String() != clientAddr.String() {
						return
					}
					checksum := qlog.CalculateDatagramPayloadChecksum(p.Data)
					for _, ev := range serverEventRecorder.Events(qlog.PacketSent{}) {
						packet := ev.(qlog.PacketSent)
						if packet.Header.PacketType != qlog.PacketTypeInitial || packet.DatagramPayloadChecksum != checksum {
							continue
						}
						// An ACK-only Initial must not consume the fault. Withhold
						// the start of ServerHello, preserving coalesced Handshakes.
						if !slices.ContainsFunc(packet.Frames, func(frame qlog.Frame) bool {
							crypto, ok := frame.Frame.(*qlog.CryptoFrame)
							return ok && crypto.Offset == 0 && crypto.Length > 0
						}) {
							continue
						}
						offset, ok := handshakeCorruptionOffset(p.Data, protocol.PacketTypeInitial)
						if ok && corruptedFirst.CompareAndSwap(false, true) {
							p.Data[offset] ^= 1
						}
						return
					}
				},
			},
		}
		settings := simnet.NodeBiDiLinkSettings{Latency: rtt / 2}
		clientConn := n.NewEndpoint(clientAddr, settings)
		defer clientConn.Close()
		serverSettings := settings
		if delayClientHello {
			var clientInitials atomic.Int32
			serverSettings.LatencyFunc = func(p simnet.Packet) time.Duration {
				if containsPacketType(p.Data, protocol.PacketTypeInitial) && clientInitials.Add(1) == 2 {
					return 3 * rtt
				}
				return rtt / 2
			}
		}
		serverConn := n.NewEndpoint(serverAddr, serverSettings)
		defer serverConn.Close()
		require.NoError(t, n.Start())
		defer n.Close()

		ln, err := quic.Listen(
			serverConn,
			getTLSConfig(),
			getQuicConfig(&quic.Config{Tracer: newTracer(&serverEventRecorder)}),
		)
		require.NoError(t, err)
		defer ln.Close()

		var clientEventRecorder events.Recorder
		clientTLS := getTLSClientConfig()
		clientTLS.CurvePreferences = []tls.CurveID{curve}
		conn, err := quic.Dial(
			context.Background(),
			clientConn,
			ln.Addr(),
			clientTLS,
			getQuicConfig(&quic.Config{Tracer: newTracer(&clientEventRecorder)}),
		)
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")
		require.True(t, corruptedFirst.Load(), "must invalidate a server Initial")
		str, err := conn.OpenUniStream()
		require.NoError(t, err)
		data := []byte("foobar")
		_, err = str.Write(data)
		require.NoError(t, err)
		require.NoError(t, str.Close())

		if delayClientHello {
			var initialACKOnly bool
			for _, ev := range serverEventRecorder.Events(qlog.PacketSent{}) {
				packet := ev.(qlog.PacketSent)
				if packet.Header.PacketType == qlog.PacketTypeInitial {
					initialACKOnly = !slices.ContainsFunc(packet.Frames, func(frame qlog.Frame) bool {
						_, ok := frame.Frame.(*qlog.CryptoFrame)
						return ok
					})
					break
				}
			}
			require.True(t, initialACKOnly, "must exercise an ACK-only Initial before ServerHello")
		}
		require.Empty(t, serverEventRecorder.Events(qlog.PacketBuffered{}))
		buffered := clientEventRecorder.Events(qlog.PacketBuffered{})
		t.Logf("buffered packets: %d", len(buffered))
		require.NotEmpty(t, buffered)
		receivedPackets := make(map[qlog.DatagramPayloadChecksum][]qlog.PacketType)
		for _, ev := range clientEventRecorder.Events(qlog.PacketReceived{}) {
			checksum := ev.(qlog.PacketReceived).DatagramPayloadChecksum
			receivedPackets[checksum] = append(receivedPackets[checksum], ev.(qlog.PacketReceived).Header.PacketType)
		}
		for _, ev := range buffered {
			checksum := ev.(qlog.PacketBuffered).DatagramPayloadChecksum
			require.Contains(t, receivedPackets, checksum)
			require.Contains(t, receivedPackets[checksum], qlog.PacketTypeHandshake)
		}

		sconn, err := ln.Accept(context.Background())
		require.NoError(t, err)
		defer sconn.CloseWithError(0, "")
		sstr, err := sconn.AcceptUniStream(context.Background())
		require.NoError(t, err)
		b, err := io.ReadAll(sstr)
		require.NoError(t, err)
		require.Equal(t, data, b)
		require.Equal(t, rtt, sconn.ConnectionStats().SmoothedRTT)
	})
}
