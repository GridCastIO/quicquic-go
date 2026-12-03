//go:build go1.27

package pqcheck

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	quicproxy "github.com/GridCastIO/quicquic-go/integrationtests/tools/proxy"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

type keygen func() (crypto.PublicKey, crypto.Signer)

func mldsaGen(p mldsa.Parameters) keygen {
	return func() (crypto.PublicKey, crypto.Signer) {
		k, err := mldsa.GenerateKey(p)
		if err != nil {
			panic(err)
		}
		return k.Public(), k
	}
}

func edGen() (crypto.PublicKey, crypto.Signer) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return pub, priv
}

// chain builds root -> (wireCerts-1) intermediates -> leaf. Returns the server
// config sending wireCerts certificates, the client config, and the wire bytes.
func chain(gen keygen, wireCerts int) (*tls.Config, *tls.Config, int) {
	nb, na := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	rootPub, rootKey := gen()
	rootT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, NotBefore: nb, NotAfter: na, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, rootT, rootT, rootPub, rootKey)
	if err != nil {
		panic(err)
	}
	root, _ := x509.ParseCertificate(der)
	parent, parentKey := root, rootKey
	var inters [][]byte
	for i := 0; i < wireCerts-1; i++ {
		pub, key := gen()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(10 + i)), Subject: pkix.Name{CommonName: fmt.Sprintf("inter-%d", i)}, NotBefore: nb, NotAfter: na, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
		if err != nil {
			panic(err)
		}
		inters = append([][]byte{der}, inters...)
		parent, _ = x509.ParseCertificate(der)
		parentKey = key
	}
	pub, key := gen()
	leafT := &x509.Certificate{SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: nb, NotAfter: na, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	leaf, err := x509.CreateCertificate(rand.Reader, leafT, parent, pub, parentKey)
	if err != nil {
		panic(err)
	}
	certs := append([][]byte{leaf}, inters...)
	size := 0
	for _, c := range certs {
		size += len(c)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: certs, PrivateKey: key}}, NextProtos: []string{"pq"}},
		&tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"pq"}}, size
}

func hasHandshake(b []byte) bool {
	for len(b) > 0 && wire.IsLongHeaderPacket(b[0]) {
		hdr, _, rest, err := wire.ParsePacket(b)
		if err != nil {
			return false
		}
		if hdr.Type == protocol.PacketTypeHandshake {
			return true
		}
		b = rest
	}
	return false
}

// mode: "clean", "drop" (drop first server datagram carrying a Handshake packet),
// "reorder" (delay it 100ms instead).
func run(t *testing.T, srvTLS, cliTLS *tls.Config, retry bool, mode string) error {
	t.Helper()
	sc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: sc}
	if retry {
		tr.VerifySourceAddress = func(net.Addr) bool { return true }
	}
	t.Cleanup(func() { tr.Close() })
	ln, err := tr.Listen(srvTLS, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			_ = c
		}
	}()

	pc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	var mu sync.Mutex
	hit := false
	match := func(dir quicproxy.Direction, b []byte) bool {
		if mode == "clean" || dir != quicproxy.DirectionOutgoing {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		if hit || !hasHandshake(b) {
			return false
		}
		hit = true
		return true
	}
	p := &quicproxy.Proxy{Conn: pc, ServerAddr: sc.LocalAddr().(*net.UDPAddr)}
	switch mode {
	case "drop":
		p.DropPacket = func(dir quicproxy.Direction, _, _ net.Addr, b []byte) bool { return match(dir, b) }
	case "reorder":
		p.DelayPacket = func(dir quicproxy.Direction, _, _ net.Addr, b []byte) time.Duration {
			if match(dir, b) {
				return 100 * time.Millisecond
			}
			return 0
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
	conn.CloseWithError(0, "")
	return nil
}

func TestPQ(t *testing.T) {
	type kind struct {
		name    string
		gen     keygen
		sigSize int
	}
	kinds := []kind{
		{"ed25519", edGen, 64},
		{"mldsa44", mldsaGen(mldsa.MLDSA44()), mldsa.MLDSA44().SignatureSize()},
		{"mldsa65", mldsaGen(mldsa.MLDSA65()), mldsa.MLDSA65().SignatureSize()},
		{"mldsa87", mldsaGen(mldsa.MLDSA87()), mldsa.MLDSA87().SignatureSize()},
	}
	for _, k := range kinds {
		for _, n := range []int{1, 2, 3} {
			srv, cli, size := chain(k.gen, n)
			flight := size + k.sigSize
			for _, retry := range []bool{false, true} {
				for _, mode := range []string{"clean", "drop", "reorder"} {
					ok, fail := 0, 0
					var last error
					for i := 0; i < 3; i++ {
						if err := run(t, srv, cli, retry, mode); err != nil {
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
					fmt.Printf("%-8s wirecerts=%d certs+CV~%5dB retry=%-5t %-7s ok=%d fail=%d %s\n", k.name, n, flight, retry, mode, ok, fail, msg)
				}
			}
		}
	}
}
