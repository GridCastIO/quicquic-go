package self_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

type clientSessionCache struct {
	cache tls.ClientSessionCache
	gets  chan<- string
	puts  chan<- string
}

func newClientSessionCache(cache tls.ClientSessionCache, gets, puts chan<- string) *clientSessionCache {
	return &clientSessionCache{
		cache: cache,
		gets:  gets,
		puts:  puts,
	}
}

var _ tls.ClientSessionCache = &clientSessionCache{}

func (c *clientSessionCache) Get(sessionKey string) (*tls.ClientSessionState, bool) {
	session, ok := c.cache.Get(sessionKey)
	if c.gets != nil {
		c.gets <- sessionKey
	}
	return session, ok
}

func (c *clientSessionCache) Put(sessionKey string, cs *tls.ClientSessionState) {
	c.cache.Put(sessionKey, cs)
	if c.puts != nil {
		c.puts <- sessionKey
	}
}

func TestTLSSessionResumption(t *testing.T) {
	t.Run("uses session resumption", func(t *testing.T) {
		handshakeWithSessionResumption(t, getTLSConfig(), true)
	})

	t.Run("disabled in tls.Config", func(t *testing.T) {
		sConf := getTLSConfig()
		sConf.SessionTicketsDisabled = true
		handshakeWithSessionResumption(t, sConf, false)
	})

	t.Run("disabled in tls.Config.GetConfigForClient", func(t *testing.T) {
		sConf := &tls.Config{
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				conf := getTLSConfig()
				conf.SessionTicketsDisabled = true
				return conf, nil
			},
		}
		handshakeWithSessionResumption(t, sConf, false)
	})
}

func handshakeWithSessionResumption(t *testing.T, serverTLSConf *tls.Config, expectSessionTicket bool) {
	synctest.Test(t, func(t *testing.T) {
		const rtt = 10 * time.Millisecond

		n := &simnet.Simnet{Router: &simnet.PerfectRouter{}}
		defer n.Close()
		settings := simnet.NodeBiDiLinkSettings{Latency: rtt / 2}
		clientPacketConn1 := n.NewEndpoint(&net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}, settings)
		defer clientPacketConn1.Close()
		clientPacketConn2 := n.NewEndpoint(&net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9001}, settings)
		defer clientPacketConn2.Close()
		serverPacketConn := n.NewEndpoint(&net.UDPAddr{IP: net.ParseIP("1.0.0.3"), Port: 9002}, settings)
		defer serverPacketConn.Close()

		require.NoError(t, n.Start())

		server, err := quic.Listen(serverPacketConn, serverTLSConf, getQuicConfig(nil))
		require.NoError(t, err)
		defer server.Close()

		gets := make(chan string, 100)
		puts := make(chan string, 100)
		cache := newClientSessionCache(tls.NewLRUClientSessionCache(10), gets, puts)
		tlsConf := getTLSClientConfig()
		tlsConf.ClientSessionCache = cache

		// first connection - doesn't use resumption
		conn1, err := quic.Dial(context.Background(), clientPacketConn1, server.Addr(), tlsConf, getQuicConfig(nil))
		require.NoError(t, err)
		defer conn1.CloseWithError(0, "")
		require.False(t, conn1.ConnectionState().TLS.DidResume)

		var sessionKey string
		select {
		case sessionKey = <-puts:
			if !expectSessionTicket {
				t.Fatal("unexpected session ticket")
			}
		case <-time.After(time.Hour):
			if expectSessionTicket {
				t.Fatal("timeout waiting for session ticket")
			}
		}

		serverConn1, err := server.Accept(context.Background())
		require.NoError(t, err)
		require.False(t, serverConn1.ConnectionState().TLS.DidResume)
		defer serverConn1.CloseWithError(0, "")

		// second connection - will use resumption, if enabled
		conn2, err := quic.Dial(context.Background(), clientPacketConn2, server.Addr(), tlsConf, getQuicConfig(nil))
		require.NoError(t, err)
		defer conn2.CloseWithError(0, "")

		select {
		case k := <-gets:
			if expectSessionTicket {
				// we can only perform this check if we got a session ticket before
				require.Equal(t, sessionKey, k)
			}
		case <-time.After(time.Hour):
			if expectSessionTicket {
				t.Fatal("timeout waiting for retrieval of session ticket")
			}
		}

		serverConn2, err := server.Accept(context.Background())
		require.NoError(t, err)
		defer serverConn2.CloseWithError(0, "")

		if expectSessionTicket {
			require.True(t, conn2.ConnectionState().TLS.DidResume)
			require.True(t, serverConn2.ConnectionState().TLS.DidResume)
		} else {
			require.False(t, conn2.ConnectionState().TLS.DidResume)
			require.False(t, serverConn2.ConnectionState().TLS.DidResume)
		}
	})
}

type deliveredTicket struct {
	ticket []byte
	err    error
}

type ticketRecordingCache struct {
	mu      sync.Mutex
	entries map[string]*tls.ClientSessionState
	puts    chan deliveredTicket
}

func newTicketRecordingCache() *ticketRecordingCache {
	return &ticketRecordingCache{
		entries: make(map[string]*tls.ClientSessionState),
		puts:    make(chan deliveredTicket, 4),
	}
}

func (c *ticketRecordingCache) Get(sessionKey string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cs, ok := c.entries[sessionKey]
	return cs, ok
}

func (c *ticketRecordingCache) Put(sessionKey string, cs *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cs == nil {
		delete(c.entries, sessionKey)
		return
	}
	c.entries[sessionKey] = cs
	ticket, _, err := cs.ResumptionState()
	select {
	case c.puts <- deliveredTicket{ticket: bytes.Clone(ticket), err: err}:
	default:
	}
}

// testLargeMTLSSessionTicketDelivery verifies clean-path delivery of a >16 KiB
// mTLS session ticket before exchanging bidirectional application data on the
// same established connection. The 16 KiB threshold is fixed so future receive
// window changes (#1691) do not weaken this regression.
func testLargeMTLSSessionTicketDelivery(t *testing.T, serverTLSConf, clientTLSConf *tls.Config) {
	t.Helper()

	const minTicketBytes = 16 * 1024

	synctest.Test(t, func(t *testing.T) {
		const rtt = 10 * time.Millisecond

		n := &simnet.Simnet{Router: &simnet.PerfectRouter{}}
		defer n.Close()
		settings := simnet.NodeBiDiLinkSettings{Latency: rtt / 2}
		clientPacketConn := n.NewEndpoint(&net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}, settings)
		defer clientPacketConn.Close()
		serverPacketConn := n.NewEndpoint(&net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}, settings)
		defer serverPacketConn.Close()

		require.NoError(t, n.Start())

		server, err := quic.Listen(serverPacketConn, serverTLSConf, getQuicConfig(nil))
		require.NoError(t, err)
		defer server.Close()

		cache := newTicketRecordingCache()
		clientConf := clientTLSConf.Clone()
		clientConf.ClientSessionCache = cache

		serverConnCh := make(chan *quic.Conn, 1)
		serverErrCh := make(chan error, 1)
		go func() {
			sc, err := server.Accept(context.Background())
			if err != nil {
				serverErrCh <- err
				return
			}
			serverConnCh <- sc
		}()

		dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer dialCancel()
		clientConn, err := quic.Dial(dialCtx, clientPacketConn, server.Addr(), clientConf, getQuicConfig(nil))
		require.NoError(t, err)
		defer clientConn.CloseWithError(0, "")

		var serverConn *quic.Conn
		select {
		case serverConn = <-serverConnCh:
		case err := <-serverErrCh:
			t.Fatalf("server accept failed: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for server accept")
		}
		defer serverConn.CloseWithError(0, "")

		// Prove large ticket delivery first, before exchanging application traffic.
		var delivered deliveredTicket
		select {
		case delivered = <-cache.puts:
		case <-clientConn.Context().Done():
			t.Fatalf("client connection closed before ticket delivery: %v", context.Cause(clientConn.Context()))
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for session ticket delivery")
		}
		require.NoError(t, delivered.err)
		require.Greater(t, len(delivered.ticket), minTicketBytes, "expected mTLS session ticket > 16 KiB")

		// Verify the same established connection remains usable in both directions.
		clientPayload := []byte("client-to-server-after-large-ticket")
		serverPayload := []byte("server-to-client-after-large-ticket")

		serverDone := make(chan error, 1)
		go func() {
			stream, err := serverConn.AcceptStream(context.Background())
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
				serverDone <- io.ErrUnexpectedEOF
				return
			}
			if _, err := stream.Write(serverPayload); err != nil {
				serverDone <- err
				return
			}
			serverDone <- stream.Close()
		}()

		stream, err := clientConn.OpenStreamSync(context.Background())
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
	})
}

func TestLargeMTLSSessionTicketDelivery(t *testing.T) {
	notBefore := time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-client-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	// Pad the client certificate with a non-critical extension so the server's
	// TLS 1.3 NewSessionTicket exceeds 16 KiB on both Go 1.26 and Go 1.27.
	extVal, err := asn1.Marshal(bytes.Repeat([]byte{'t'}, 20*1024))
	require.NoError(t, err)

	leafPub, leafPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "large-mtls-client"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{2, 999, 1},
			Critical: false,
			Value:    extVal,
		}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafPub, caPriv)
	require.NoError(t, err)

	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(caCert)

	serverTLSConf := getTLSConfig()
	serverTLSConf.ClientAuth = tls.RequireAndVerifyClientCert
	serverTLSConf.ClientCAs = clientCAs

	clientTLSConf := getTLSClientConfig()
	clientTLSConf.Certificates = []tls.Certificate{{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafPriv,
	}}

	testLargeMTLSSessionTicketDelivery(t, serverTLSConf, clientTLSConf)
}
