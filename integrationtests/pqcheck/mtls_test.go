//go:build go1.27

package pqcheck

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	quicproxy "github.com/GridCastIO/quicquic-go/integrationtests/tools/proxy"
)

// No Retry. Server presents a 1-cert Ed25519 chain; client presents an ML-DSA chain (mTLS).
// "drop" drops the first large client->server datagram carrying a Handshake packet.
func runMTLS(t *testing.T, cliChain *tls.Config, clientRoots *x509.CertPool, mode string) error {
	srvTLS, cliTLS, _ := chain(edGen, 1)
	srvTLS.ClientAuth = tls.RequireAndVerifyClientCert
	srvTLS.ClientCAs = clientRoots
	cliTLS.Certificates = cliChain.Certificates

	sc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	tr := &quic.Transport{Conn: sc}
	t.Cleanup(func() { tr.Close() })
	ln, err := tr.Listen(srvTLS, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if _, err := ln.Accept(context.Background()); err == nil {
			accepted <- struct{}{}
		}
	}()

	pc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	var mu sync.Mutex
	hit := false
	p := &quicproxy.Proxy{Conn: pc, ServerAddr: sc.LocalAddr().(*net.UDPAddr)}
	if mode == "drop" {
		p.DropPacket = func(dir quicproxy.Direction, _, _ net.Addr, b []byte) bool {
			if dir != quicproxy.DirectionIncoming {
				return false
			}
			mu.Lock()
			defer mu.Unlock()
			if hit || len(b) < 1000 || !hasHandshake(b) {
				return false
			}
			hit = true
			return true
		}
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { p.Close(); pc.Close() }()

	cc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	ctr := &quic.Transport{Conn: cc}
	t.Cleanup(func() { ctr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := ctr.Dial(ctx, p.LocalAddr(), cliTLS, &quic.Config{})
	if err != nil {
		return err
	}
	select {
	case <-accepted:
		conn.CloseWithError(0, "")
		return nil
	case <-conn.Context().Done():
		return context.Cause(conn.Context())
	case <-time.After(5 * time.Second):
		return fmt.Errorf("server never accepted")
	}
}

func TestMTLS(t *testing.T) {
	for _, k := range []struct {
		name string
		p    mldsa.Parameters
	}{{"mldsa44", mldsa.MLDSA44()}, {"mldsa65", mldsa.MLDSA65()}, {"mldsa87", mldsa.MLDSA87()}} {
		for _, n := range []int{1, 2, 3} {
			cliChain, rootsHolder, size := chain(mldsaGen(k.p), n)
			for _, mode := range []string{"clean", "drop"} {
				ok, fail := 0, 0
				var last error
				for i := 0; i < 3; i++ {
					if err := runMTLS(t, cliChain, rootsHolder.RootCAs, mode); err != nil {
						fail++
						last = err
					} else {
						ok++
					}
				}
				msg := ""
				if last != nil {
					msg = last.Error()
				}
				fmt.Printf("mTLS client %-8s wirecerts=%d certs+CV~%5dB noRetry %-5s ok=%d fail=%d %s\n", k.name, n, size+k.p.SignatureSize(), mode, ok, fail, msg)
			}
		}
	}
}
