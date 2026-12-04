//go:build go1.27

package self_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

type mldsaChain struct {
	cert      tls.Certificate
	roots     *x509.CertPool
	wireBytes int
}

func buildMLDSAChain(t *testing.T, params mldsa.Parameters, wireCerts int, commonName string) mldsaChain {
	t.Helper()
	require.GreaterOrEqual(t, wireCerts, 1)

	notBefore := time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

	gen := func() (crypto.PublicKey, crypto.Signer) {
		k, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		return k.Public(), k
	}

	rootPub, rootKey := gen()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName + "-root"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootPub, rootKey)
	require.NoError(t, err)
	rootCert, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	parent, parentKey := rootCert, rootKey
	var intermediates [][]byte
	for i := range wireCerts - 1 {
		pub, key := gen()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(10 + i)),
			Subject:               pkix.Name{CommonName: fmt.Sprintf("%s-inter-%d", commonName, i)},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
		require.NoError(t, err)
		intermediates = append([][]byte{der}, intermediates...)
		parent, err = x509.ParseCertificate(der)
		require.NoError(t, err)
		parentKey = key
	}

	leafPub, leafKey := gen()
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     []string{"localhost"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, parent, leafPub, parentKey)
	require.NoError(t, err)

	certs := append([][]byte{leafDER}, intermediates...)
	wireBytes := 0
	for _, c := range certs {
		wireBytes += len(c)
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	return mldsaChain{
		cert: tls.Certificate{
			Certificate: certs,
			PrivateKey:  leafKey,
		},
		roots:     roots,
		wireBytes: wireBytes,
	}
}

// datagramPacketInfo classifies all QUIC packets coalesced inside one UDP datagram.
// wire.ParsePacket decodes both QUIC v1 and QUIC v2 long-header packet types.
type datagramPacketInfo struct {
	hasInitial   bool
	hasHandshake bool
	hasShort     bool
}

func inspectDatagram(b []byte) datagramPacketInfo {
	var info datagramPacketInfo
	for len(b) > 0 {
		if !wire.IsLongHeaderPacket(b[0]) {
			info.hasShort = true
			break
		}
		hdr, _, rest, err := wire.ParsePacket(b)
		if err != nil {
			break
		}
		switch hdr.Type {
		case protocol.PacketTypeInitial:
			info.hasInitial = true
		case protocol.PacketTypeHandshake:
			info.hasHandshake = true
		}
		b = rest
	}
	return info
}

type faultKind string

const (
	faultClean   faultKind = "clean"
	faultDrop    faultKind = "drop"
	faultReorder faultKind = "reorder"
)

type flightKind string

const (
	flightNone            flightKind = ""
	flightInitial         flightKind = "initial"
	flightServerHandshake flightKind = "server-handshake"
	flightClientHandshake flightKind = "client-handshake"
	flightOneRTTTicket    flightKind = "1rtt-ticket"
)

func matchFlight(flight flightKind, b []byte) (datagramPacketInfo, bool) {
	info := inspectDatagram(b)
	switch flight {
	case flightInitial:
		return info, info.hasInitial
	case flightServerHandshake:
		// Coalesced [Initial, Handshake] packets can appear in the server's first flight;
		// matching any datagram carrying Handshake exercises Handshake CRYPTO stalls.
		return info, info.hasHandshake
	case flightClientHandshake:
		// Skip coalesced Initial+Handshake ACK datagrams (padded to >=1200B) and tiny
		// standalone Handshake ACKs; target the client's Handshake Certificate flight.
		return info, info.hasHandshake && !info.hasInitial && len(b) >= 1000
	case flightOneRTTTicket:
		// Target large post-handshake 1-RTT ticket datagrams, distinguishing them from
		// coalesced Handshake datagrams.
		return info, info.hasShort && !info.hasHandshake && !info.hasInitial && len(b) > 1000
	default:
		return info, false
	}
}

type faultSpec struct {
	kind   faultKind
	dir    direction
	flight flightKind
}

type faultRecord struct {
	mu                     sync.Mutex
	active                 bool
	spec                   faultSpec
	triggered              int
	affectedDir            direction
	affectedInfo           datagramPacketInfo
	affectedLen            int
	delayedPacket          []byte
	laterBeforeDelayed     int
	delayedArrived         bool
	arrivedAheadOfDelayed  int
	clientInitialDatagrams int
	clientInitialUDPBytes  int
}

func (r *faultRecord) arm(spec faultSpec) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active = spec.kind != faultClean
	r.spec = spec
	r.triggered = 0
	r.affectedDir = directionUnknown
	r.affectedInfo = datagramPacketInfo{}
	r.affectedLen = 0
	r.delayedPacket = nil
	r.laterBeforeDelayed = 0
	r.delayedArrived = false
	r.arrivedAheadOfDelayed = 0
	r.clientInitialDatagrams = 0
	r.clientInitialUDPBytes = 0
}

func (r *faultRecord) shouldDrop(dir direction, b []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active || r.spec.kind != faultDrop || r.triggered > 0 || dir != r.spec.dir {
		return false
	}
	info, ok := matchFlight(r.spec.flight, b)
	if !ok {
		return false
	}
	r.triggered++
	r.affectedDir = dir
	r.affectedInfo = info
	r.affectedLen = len(b)
	return true
}

func (r *faultRecord) extraDelay(dir direction, b []byte, reorderDelay time.Duration) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active || r.spec.kind != faultReorder || r.triggered > 0 || dir != r.spec.dir {
		return 0
	}
	info, ok := matchFlight(r.spec.flight, b)
	if !ok {
		return 0
	}
	r.triggered++
	r.affectedDir = dir
	r.affectedInfo = info
	r.affectedLen = len(b)
	r.delayedPacket = bytes.Clone(b)
	return reorderDelay
}

func (r *faultRecord) observeArrival(dir direction, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if dir == directionToServer {
		if info := inspectDatagram(b); info.hasInitial {
			r.clientInitialDatagrams++
			r.clientInitialUDPBytes += len(b)
		}
	}
	if !r.active || r.spec.kind != faultReorder || r.delayedPacket == nil || dir != r.spec.dir {
		return
	}
	if !r.delayedArrived && bytes.Equal(b, r.delayedPacket) {
		r.delayedArrived = true
		r.arrivedAheadOfDelayed = r.laterBeforeDelayed
		return
	}
	if !r.delayedArrived {
		if _, ok := matchFlight(r.spec.flight, b); ok {
			r.laterBeforeDelayed++
		}
	}
}

func (r *faultRecord) clientInitialUDPStats() (datagrams, udpBytes int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.clientInitialDatagrams, r.clientInitialUDPBytes
}

func (r *faultRecord) assertVerified(t *testing.T, spec faultSpec) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if spec.kind == faultClean {
		require.Zero(t, r.triggered)
		return
	}
	require.Equal(t, 1, r.triggered, "expected fault %s on flight %s to trigger once", spec.kind, spec.flight)
	require.Equal(t, spec.dir, r.affectedDir, "fault affected wrong direction")
	switch spec.flight {
	case flightInitial:
		require.True(t, r.affectedInfo.hasInitial, "expected Initial packet in affected datagram")
	case flightServerHandshake:
		require.True(t, r.affectedInfo.hasHandshake, "expected Handshake packet in affected datagram")
	case flightClientHandshake:
		require.True(t, r.affectedInfo.hasHandshake, "expected Handshake packet in affected datagram")
		require.False(t, r.affectedInfo.hasInitial, "expected client Handshake Certificate flight without coalesced Initial")
	case flightOneRTTTicket:
		require.True(t, r.affectedInfo.hasShort, "expected 1-RTT short-header packet in affected datagram")
		require.False(t, r.affectedInfo.hasHandshake, "expected standalone 1-RTT ticket datagram without Handshake")
		require.False(t, r.affectedInfo.hasInitial, "expected standalone 1-RTT ticket datagram without Initial")
	}
	if spec.kind == faultReorder {
		require.True(t, r.delayedArrived, "expected delayed %s datagram to arrive at receiver", spec.flight)
		require.Greater(t, r.arrivedAheadOfDelayed, 0, "expected a later %s datagram to arrive before the delayed datagram", spec.flight)
	}
}

// observingPacketConn wraps a simnet.SimConn so tests observe actual datagram arrival
// order at the receiver's PacketConn.ReadFrom boundary.
type observingPacketConn struct {
	net.PacketConn
	dir    direction
	record *faultRecord
}

func (c *observingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && n > 0 {
		c.record.observeArrival(c.dir, p[:n])
	}
	return n, addr, err
}

const (
	pqcLinkMTU      = 1500
	pqcOneWayDelay  = 20 * time.Millisecond
	pqcReorderDelay = 20 * time.Millisecond
)

func pqcQuicConfig() *quic.Config {
	return getQuicConfig(&quic.Config{
		DisablePathMTUDiscovery: true,
		HandshakeIdleTimeout:    15 * time.Second,
		MaxIdleTimeout:          30 * time.Second,
	})
}

func newPQCSimnet(t *testing.T, record *faultRecord, clientAddrs ...*net.UDPAddr) (clients []net.PacketConn, server net.PacketConn, serverAddr *net.UDPAddr, closeFn func()) {
	t.Helper()

	serverAddr = &net.UDPAddr{IP: net.ParseIP("1.0.0.100"), Port: 9002}
	router := &droppingRouter{}
	router.Drop = func(p simnet.Packet) bool {
		dir := direction(directionToClient)
		if p.To.String() == serverAddr.String() {
			dir = directionToServer
		}
		return record.shouldDrop(dir, p.Data)
	}

	n := &simnet.Simnet{Router: router}
	linkSettings := func(dir direction) simnet.NodeBiDiLinkSettings {
		return simnet.NodeBiDiLinkSettings{
			Downlink: simnet.LinkSettings{MTU: pqcLinkMTU},
			Uplink:   simnet.LinkSettings{MTU: pqcLinkMTU},
			LatencyFunc: func(p simnet.Packet) time.Duration {
				return pqcOneWayDelay + record.extraDelay(dir, p.Data, pqcReorderDelay)
			},
		}
	}

	rawServer := n.NewEndpoint(serverAddr, linkSettings(directionToServer))
	rawClients := make([]*simnet.SimConn, len(clientAddrs))
	clients = make([]net.PacketConn, len(clientAddrs))
	for i, addr := range clientAddrs {
		rawClients[i] = n.NewEndpoint(addr, linkSettings(directionToClient))
		clients[i] = &observingPacketConn{PacketConn: rawClients[i], dir: directionToClient, record: record}
	}
	server = &observingPacketConn{PacketConn: rawServer, dir: directionToServer, record: record}

	require.NoError(t, n.Start())
	closeFn = func() {
		for _, c := range rawClients {
			_ = c.Close()
		}
		_ = rawServer.Close()
		_ = n.Close()
	}
	return clients, server, serverAddr, closeFn
}

func exchangeBidirectionalStream(t *testing.T, clientConn, serverConn *quic.Conn) {
	t.Helper()

	clientPayload := []byte("pqc-client-to-server")
	serverPayload := []byte("pqc-server-to-client")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverDone := make(chan error, 1)
	go func() {
		stream, err := serverConn.AcceptStream(ctx)
		if err != nil {
			serverDone <- err
			return
		}
		got, err := io.ReadAll(stream)
		if err != nil {
			serverDone <- err
			return
		}
		if !bytes.Equal(got, clientPayload) {
			serverDone <- fmt.Errorf("unexpected payload %q", got)
			return
		}
		if _, err := stream.Write(serverPayload); err != nil {
			serverDone <- err
			return
		}
		serverDone <- stream.Close()
	}()

	stream, err := clientConn.OpenStreamSync(ctx)
	require.NoError(t, err)
	_, err = stream.Write(clientPayload)
	require.NoError(t, err)
	require.NoError(t, stream.Close())

	reply, err := io.ReadAll(stream)
	require.NoError(t, err)
	require.Equal(t, serverPayload, reply)

	select {
	case err := <-serverDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for server stream handler")
	}
	require.NoError(t, clientConn.Context().Err())
	require.NoError(t, serverConn.Context().Err())
}

func TestMLDSAServerAuthHandshake(t *testing.T) {
	chains := []struct {
		name      string
		params    mldsa.Parameters
		wireCerts int
		over16KiB bool
	}{
		{name: "mldsa44-3cert", params: mldsa.MLDSA44(), wireCerts: 3, over16KiB: false},
		{name: "mldsa65-3cert", params: mldsa.MLDSA65(), wireCerts: 3, over16KiB: true},
		{name: "mldsa87-2cert", params: mldsa.MLDSA87(), wireCerts: 2, over16KiB: true},
		{name: "mldsa87-3cert", params: mldsa.MLDSA87(), wireCerts: 3, over16KiB: true},
	}

	for _, ch := range chains {
		t.Run(ch.name, func(t *testing.T) {
			srvChain := buildMLDSAChain(t, ch.params, ch.wireCerts, ch.name+"-server")
			flightEstimate := srvChain.wireBytes + ch.params.SignatureSize()
			if ch.over16KiB {
				require.Greater(t, flightEstimate, 16*1024)
			}

			for _, retry := range []bool{false, true} {
				for _, kind := range []faultKind{faultClean, faultDrop, faultReorder} {
					name := fmt.Sprintf("retry=%t/%s", retry, kind)
					t.Run(name, func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							spec := faultSpec{
								kind:   kind,
								dir:    directionToClient,
								flight: flightServerHandshake,
							}
							var record faultRecord
							record.arm(spec)

							clients, serverConn, serverAddr, closeNet := newPQCSimnet(t, &record, &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001})
							defer closeNet()

							srvTLS := &tls.Config{
								Certificates: []tls.Certificate{srvChain.cert},
								NextProtos:   []string{alpn},
							}
							cliTLS := &tls.Config{
								RootCAs:    srvChain.roots,
								ServerName: "localhost",
								NextProtos: []string{alpn},
							}

							srvTransport := &quic.Transport{
								Conn:                serverConn,
								VerifySourceAddress: func(net.Addr) bool { return retry },
							}
							defer srvTransport.Close()

							ln, err := srvTransport.Listen(srvTLS, pqcQuicConfig())
							require.NoError(t, err)
							defer ln.Close()

							type acceptResult struct {
								conn *quic.Conn
								err  error
							}
							accepted := make(chan acceptResult, 1)
							go func() {
								c, err := ln.Accept(context.Background())
								accepted <- acceptResult{conn: c, err: err}
							}()

							cliTransport := &quic.Transport{Conn: clients[0]}
							defer cliTransport.Close()

							ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
							defer cancel()
							conn, err := cliTransport.Dial(ctx, serverAddr, cliTLS, pqcQuicConfig())
							require.NoError(t, err)
							defer conn.CloseWithError(0, "")

							var srvConn *quic.Conn
							select {
							case res := <-accepted:
								require.NoError(t, res.err)
								srvConn = res.conn
							case <-conn.Context().Done():
								t.Fatalf("client connection closed before server accept: %v", context.Cause(conn.Context()))
							case <-time.After(5 * time.Second):
								t.Fatal("timeout waiting for server accept")
							}
							defer srvConn.CloseWithError(0, "")

							require.NotEmpty(t, conn.ConnectionState().TLS.VerifiedChains)
							exchangeBidirectionalStream(t, conn, srvConn)
							record.assertVerified(t, spec)
						})
					})
				}
			}
		})
	}
}

func TestMLDSAFullMTLSHandshake(t *testing.T) {
	chains := []struct {
		name      string
		params    mldsa.Parameters
		wireCerts int
	}{
		{name: "mldsa65-3cert", params: mldsa.MLDSA65(), wireCerts: 3},
		{name: "mldsa87-3cert", params: mldsa.MLDSA87(), wireCerts: 3},
	}

	scenarios := []struct {
		name string
		spec faultSpec
	}{
		{name: "clean", spec: faultSpec{kind: faultClean}},
		{name: "server-handshake-drop", spec: faultSpec{kind: faultDrop, dir: directionToClient, flight: flightServerHandshake}},
		{name: "server-handshake-reorder", spec: faultSpec{kind: faultReorder, dir: directionToClient, flight: flightServerHandshake}},
		{name: "client-handshake-drop", spec: faultSpec{kind: faultDrop, dir: directionToServer, flight: flightClientHandshake}},
		{name: "client-handshake-reorder", spec: faultSpec{kind: faultReorder, dir: directionToServer, flight: flightClientHandshake}},
	}

	for _, ch := range chains {
		t.Run(ch.name, func(t *testing.T) {
			srvChain := buildMLDSAChain(t, ch.params, ch.wireCerts, ch.name+"-server")
			cliChain := buildMLDSAChain(t, ch.params, ch.wireCerts, ch.name+"-client")
			require.Greater(t, srvChain.wireBytes+ch.params.SignatureSize(), 16*1024)
			require.Greater(t, cliChain.wireBytes+ch.params.SignatureSize(), 16*1024)

			for _, sc := range scenarios {
				t.Run(sc.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						var record faultRecord
						record.arm(sc.spec)

						clients, serverConn, serverAddr, closeNet := newPQCSimnet(t, &record, &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001})
						defer closeNet()

						srvTLS := &tls.Config{
							Certificates: []tls.Certificate{srvChain.cert},
							ClientAuth:   tls.RequireAndVerifyClientCert,
							ClientCAs:    cliChain.roots,
							NextProtos:   []string{alpn},
						}
						cliTLS := &tls.Config{
							Certificates: []tls.Certificate{cliChain.cert},
							RootCAs:      srvChain.roots,
							ServerName:   "localhost",
							NextProtos:   []string{alpn},
						}

						srvTransport := &quic.Transport{
							Conn:                serverConn,
							VerifySourceAddress: func(net.Addr) bool { return sc.spec.flight == flightServerHandshake },
						}
						defer srvTransport.Close()

						ln, err := srvTransport.Listen(srvTLS, pqcQuicConfig())
						require.NoError(t, err)
						defer ln.Close()

						type acceptResult struct {
							conn *quic.Conn
							err  error
						}
						accepted := make(chan acceptResult, 1)
						go func() {
							c, err := ln.Accept(context.Background())
							accepted <- acceptResult{conn: c, err: err}
						}()

						cliTransport := &quic.Transport{Conn: clients[0]}
						defer cliTransport.Close()

						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()
						conn, err := cliTransport.Dial(ctx, serverAddr, cliTLS, pqcQuicConfig())
						require.NoError(t, err)
						defer conn.CloseWithError(0, "")

						var srvConn *quic.Conn
						select {
						case res := <-accepted:
							require.NoError(t, res.err)
							srvConn = res.conn
						case <-conn.Context().Done():
							t.Fatalf("client connection closed before server accept: %v", context.Cause(conn.Context()))
						case <-time.After(5 * time.Second):
							t.Fatal("timeout waiting for server accept")
						}
						defer srvConn.CloseWithError(0, "")

						require.NotEmpty(t, conn.ConnectionState().TLS.VerifiedChains)
						require.NotEmpty(t, srvConn.ConnectionState().TLS.PeerCertificates)
						require.NotEmpty(t, srvConn.ConnectionState().TLS.VerifiedChains)
						exchangeBidirectionalStream(t, conn, srvConn)
						record.assertVerified(t, sc.spec)
					})
				})
			}
		})
	}
}

// TestMLDSALargeMTLSTicketDeliveryUnderLossAndReorder complements the clean-path
// TestLargeMLDSAMTLSSessionTicketDelivery regression in resumption_go127_test.go
// by verifying >16 KiB post-handshake 1-RTT ticket delivery under packet loss
// and reordering.
func TestMLDSALargeMTLSTicketDeliveryUnderLossAndReorder(t *testing.T) {
	srvChain := buildMLDSAChain(t, mldsa.MLDSA87(), 3, "ticket-server")
	cliChain := buildMLDSAChain(t, mldsa.MLDSA87(), 3, "ticket-client")

	for _, kind := range []faultKind{faultDrop, faultReorder} {
		t.Run(string(kind), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				spec := faultSpec{
					kind:   kind,
					dir:    directionToClient,
					flight: flightOneRTTTicket,
				}
				var record faultRecord
				record.arm(spec)

				clients, serverConn, serverAddr, closeNet := newPQCSimnet(t, &record, &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001})
				defer closeNet()

				cache := newTicketRecordingCache()
				srvTLS := &tls.Config{
					Certificates: []tls.Certificate{srvChain.cert},
					ClientAuth:   tls.RequireAndVerifyClientCert,
					ClientCAs:    cliChain.roots,
					NextProtos:   []string{alpn},
				}
				cliTLS := &tls.Config{
					Certificates:       []tls.Certificate{cliChain.cert},
					RootCAs:            srvChain.roots,
					ServerName:         "localhost",
					NextProtos:         []string{alpn},
					ClientSessionCache: cache,
				}

				srvTransport := &quic.Transport{Conn: serverConn}
				defer srvTransport.Close()
				ln, err := srvTransport.Listen(srvTLS, pqcQuicConfig())
				require.NoError(t, err)
				defer ln.Close()

				type acceptResult struct {
					conn *quic.Conn
					err  error
				}
				accepted := make(chan acceptResult, 1)
				go func() {
					c, err := ln.Accept(context.Background())
					accepted <- acceptResult{conn: c, err: err}
				}()

				cliTransport := &quic.Transport{Conn: clients[0]}
				defer cliTransport.Close()

				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				clientConn, err := cliTransport.Dial(ctx, serverAddr, cliTLS, pqcQuicConfig())
				require.NoError(t, err)
				defer clientConn.CloseWithError(0, "")

				var srvConn *quic.Conn
				select {
				case res := <-accepted:
					require.NoError(t, res.err)
					srvConn = res.conn
				case <-time.After(5 * time.Second):
					t.Fatal("timeout waiting for server accept")
				}
				defer srvConn.CloseWithError(0, "")

				var delivered deliveredTicket
				select {
				case delivered = <-cache.puts:
				case <-clientConn.Context().Done():
					t.Fatalf("client connection closed before ticket delivery: %v", context.Cause(clientConn.Context()))
				case <-time.After(5 * time.Second):
					t.Fatal("timeout waiting for session ticket delivery")
				}
				require.NoError(t, delivered.err)
				require.Greater(t, len(delivered.ticket), 16*1024, "expected mTLS session ticket > 16 KiB")

				exchangeBidirectionalStream(t, clientConn, srvConn)
				record.assertVerified(t, spec)
			})
		})
	}
}

func TestMLDSAMTLSResumption(t *testing.T) {
	// Server presents a >16 KiB ML-DSA-87 3-cert chain; client presents a 1-cert ML-DSA-44
	// chain whose session ticket and complete resumed ClientHello fit with comfortable
	// headroom within the 16 KiB Initial CRYPTO receive window.
	srvChain := buildMLDSAChain(t, mldsa.MLDSA87(), 3, "resumption-server")
	cliChain := buildMLDSAChain(t, mldsa.MLDSA44(), 1, "resumption-client")
	require.Greater(t, srvChain.wireBytes+mldsa.MLDSA87().SignatureSize(), 16*1024)

	scenarios := []struct {
		name  string
		conn1 faultSpec
		conn2 faultSpec
	}{
		{
			name:  "clean",
			conn1: faultSpec{kind: faultClean},
			conn2: faultSpec{kind: faultClean},
		},
		{
			name:  "ticket-drop",
			conn1: faultSpec{kind: faultDrop, dir: directionToClient, flight: flightOneRTTTicket},
			conn2: faultSpec{kind: faultClean},
		},
		{
			name:  "ticket-reorder",
			conn1: faultSpec{kind: faultReorder, dir: directionToClient, flight: flightOneRTTTicket},
			conn2: faultSpec{kind: faultClean},
		},
		{
			name:  "resumed-initial-drop",
			conn1: faultSpec{kind: faultClean},
			conn2: faultSpec{kind: faultDrop, dir: directionToServer, flight: flightInitial},
		},
		{
			name:  "resumed-initial-reorder",
			conn1: faultSpec{kind: faultClean},
			conn2: faultSpec{kind: faultReorder, dir: directionToServer, flight: flightInitial},
		},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var record faultRecord
				record.arm(sc.conn1)

				clients, serverConn, serverAddr, closeNet := newPQCSimnet(
					t,
					&record,
					&net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001},
					&net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9001},
				)
				defer closeNet()

				// Fresh client session cache per scenario.
				cache := newTicketRecordingCache()
				srvTLS := &tls.Config{
					Certificates: []tls.Certificate{srvChain.cert},
					ClientAuth:   tls.RequireAndVerifyClientCert,
					ClientCAs:    cliChain.roots,
					NextProtos:   []string{alpn},
				}
				cliTLS := &tls.Config{
					Certificates:       []tls.Certificate{cliChain.cert},
					RootCAs:            srvChain.roots,
					ServerName:         "localhost",
					NextProtos:         []string{alpn},
					ClientSessionCache: cache,
				}

				srvTransport := &quic.Transport{Conn: serverConn}
				defer srvTransport.Close()
				ln, err := srvTransport.Listen(srvTLS, pqcQuicConfig())
				require.NoError(t, err)
				defer ln.Close()

				type acceptResult struct {
					conn *quic.Conn
					err  error
				}
				accepted := make(chan acceptResult, 2)
				go func() {
					for range 2 {
						c, err := ln.Accept(context.Background())
						accepted <- acceptResult{conn: c, err: err}
						if err != nil {
							return
						}
					}
				}()

				// Connection 1: full mTLS handshake, delivers session ticket.
				cliTransport1 := &quic.Transport{Conn: clients[0]}
				defer cliTransport1.Close()

				ctx1, cancel1 := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel1()
				conn1, err := cliTransport1.Dial(ctx1, serverAddr, cliTLS, pqcQuicConfig())
				require.NoError(t, err)
				defer conn1.CloseWithError(0, "")

				var srvConn1 *quic.Conn
				select {
				case res := <-accepted:
					require.NoError(t, res.err)
					srvConn1 = res.conn
				case <-time.After(5 * time.Second):
					t.Fatal("timeout waiting for server accept on conn1")
				}
				defer srvConn1.CloseWithError(0, "")

				require.False(t, conn1.ConnectionState().TLS.DidResume, "expected fresh handshake on client conn1")
				require.False(t, srvConn1.ConnectionState().TLS.DidResume, "expected fresh handshake on server conn1")

				var delivered deliveredTicket
				select {
				case delivered = <-cache.puts:
				case <-conn1.Context().Done():
					t.Fatalf("conn1 closed before ticket delivery: %v", context.Cause(conn1.Context()))
				case <-time.After(5 * time.Second):
					t.Fatal("timeout waiting for conn1 session ticket")
				}
				require.NoError(t, delivered.err)
				require.NotEmpty(t, delivered.ticket)
				// Ensure the supported mTLS ticket leaves comfortable headroom inside the 16 KiB Initial window.
				require.Less(t, len(delivered.ticket), 12*1024, "expected supported mTLS ticket to leave headroom under 16 KiB Initial window")
				record.assertVerified(t, sc.conn1)

				conn1.CloseWithError(0, "")
				srvConn1.CloseWithError(0, "")

				// Connection 2: resumed mTLS handshake using the cached ticket.
				record.arm(sc.conn2)
				cliTransport2 := &quic.Transport{Conn: clients[1]}
				defer cliTransport2.Close()

				ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel2()
				conn2, err := cliTransport2.Dial(ctx2, serverAddr, cliTLS, pqcQuicConfig())
				require.NoError(t, err)
				defer conn2.CloseWithError(0, "")

				var srvConn2 *quic.Conn
				select {
				case res := <-accepted:
					require.NoError(t, res.err)
					srvConn2 = res.conn
				case <-time.After(5 * time.Second):
					t.Fatal("timeout waiting for server accept on conn2")
				}
				defer srvConn2.CloseWithError(0, "")

				require.True(t, conn2.ConnectionState().TLS.DidResume, "expected TLS.DidResume on client conn2")
				require.True(t, srvConn2.ConnectionState().TLS.DidResume, "expected TLS.DidResume on server conn2")
				require.NotEmpty(t, srvConn2.ConnectionState().TLS.PeerCertificates)
				resumedInitialDatagrams, resumedInitialUDPBytes := record.clientInitialUDPStats()
				require.Greater(t, resumedInitialDatagrams, 0)
				if sc.conn2.kind == faultClean {
					// Initial-bearing UDP datagram bytes include headers/padding and conservatively
					// upper-bound the complete resumed ClientHello CRYPTO payload.
					require.Less(t, resumedInitialUDPBytes, 14*1024, "expected clean resumed Initial-bearing UDP bytes (ClientHello upper bound) to stay under 14 KiB")
				}
				t.Logf("resumption %s: ticket=%dB resumed_client_initial_udp=%dB (%d datagrams)", sc.name, len(delivered.ticket), resumedInitialUDPBytes, resumedInitialDatagrams)
				exchangeBidirectionalStream(t, conn2, srvConn2)
				record.assertVerified(t, sc.conn2)
			})
		})
	}
}
