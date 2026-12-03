//go:build go1.27

package pqcheck

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	quicproxy "github.com/GridCastIO/quicquic-go/integrationtests/tools/proxy"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/wire"
)

type recCache struct {
	mu    sync.Mutex
	m     map[string]*tls.ClientSessionState
	sizes chan int
}

func (c *recCache) Get(k string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.m[k]
	return s, ok
}

func (c *recCache) Put(k string, s *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s == nil {
		delete(c.m, k)
		return
	}
	c.m[k] = s
	ticket, _, _ := s.ResumptionState()
	select {
	case c.sizes <- len(ticket):
	default:
	}
}

func hasInitial(b []byte) bool {
	if len(b) == 0 || !wire.IsLongHeaderPacket(b[0]) {
		return false
	}
	hdr, _, _, err := wire.ParsePacket(b)
	return err == nil && hdr.Type == protocol.PacketTypeInitial
}

// first: "clean" | "dropTicket" (drop first large server 1-RTT datagram on connection 1)
// second: "clean" | "dropInitial" (drop first client Initial datagram on connection 2)
func runTicket(t *testing.T, p mldsa.Parameters, n int, first, second string) string {
	cliChain, holder, _ := chain(mldsaGen(p), n)
	srvTLS, cliTLS, _ := chain(edGen, 1)
	srvTLS.ClientAuth = tls.RequireAndVerifyClientCert
	srvTLS.SessionTicketsDisabled = os.Getenv("NOTICKETS") == "1"
	srvTLS.ClientCAs = holder.RootCAs
	cliTLS.Certificates = cliChain.Certificates
	cache := &recCache{m: map[string]*tls.ClientSessionState{}, sizes: make(chan int, 8)}
	cliTLS.ClientSessionCache = cache

	sc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	tr := &quic.Transport{Conn: sc}
	t.Cleanup(func() { tr.Close() })
	ln, err := tr.Listen(srvTLS, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			if _, err := ln.Accept(context.Background()); err != nil {
				return
			}
		}
	}()

	var mode atomic.Value
	mode.Store("clean")
	var hit atomic.Bool
	pc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	px := &quicproxy.Proxy{Conn: pc, ServerAddr: sc.LocalAddr().(*net.UDPAddr)}
	px.DropPacket = func(dir quicproxy.Direction, _, _ net.Addr, b []byte) bool {
		switch mode.Load().(string) {
		case "dropTicket":
			if dir == quicproxy.DirectionOutgoing && len(b) > 1000 && !wire.IsLongHeaderPacket(b[0]) && hit.CompareAndSwap(false, true) {
				return true
			}
		case "dropInitial":
			if dir == quicproxy.DirectionIncoming && hasInitial(b) && hit.CompareAndSwap(false, true) {
				return true
			}
		}
		return false
	}
	if err := px.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { px.Close(); pc.Close() }()

	dial := func() (*quic.Conn, *quic.Transport, error) {
		cc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		ctr := &quic.Transport{Conn: cc}
		t.Cleanup(func() { ctr.Close() })
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		c, err := ctr.Dial(ctx, px.LocalAddr(), cliTLS, &quic.Config{})
		return c, ctr, err
	}

	hit.Store(false)
	mode.Store(first)
	c1, _, err := dial()
	if err != nil {
		return "conn1 dial: " + err.Error()
	}
	size := -1
	select {
	case size = <-cache.sizes:
	case <-c1.Context().Done():
		return fmt.Sprintf("conn1 CLOSED before ticket: %v", context.Cause(c1.Context()))
	case <-time.After(3 * time.Second):
		return "conn1: no ticket within 3s"
	}
	c1.CloseWithError(0, "")
	if second == "" {
		return fmt.Sprintf("ticket=%dB conn1 ok", size)
	}
	hit.Store(false)
	mode.Store(second)
	c2, _, err := dial()
	if err != nil {
		return fmt.Sprintf("ticket=%dB conn2 dial FAILED: %v", size, err)
	}
	resumed := c2.ConnectionState().TLS.DidResume
	select {
	case <-c2.Context().Done():
		return fmt.Sprintf("ticket=%dB conn2 resumed=%t then CLOSED: %v", size, resumed, context.Cause(c2.Context()))
	case <-time.After(300 * time.Millisecond):
	}
	c2.CloseWithError(0, "")
	return fmt.Sprintf("ticket=%dB conn2 ok resumed=%t", size, resumed)
}

func TestTicket(t *testing.T) {
	for _, k := range []struct {
		name string
		p    mldsa.Parameters
	}{{"mldsa44", mldsa.MLDSA44()}, {"mldsa65", mldsa.MLDSA65()}, {"mldsa87", mldsa.MLDSA87()}} {
		for _, n := range []int{1, 2, 3} {
			for _, sc := range [][2]string{{"clean", "clean"}, {"dropTicket", ""}, {"clean", "dropInitial"}} {
				res := map[string]int{}
				for i := 0; i < 3; i++ {
					res[runTicket(t, k.p, n, sc[0], sc[1])]++
				}
				for r, c := range res {
					fmt.Printf("%-8s clientcerts=%d %-10s/%-11s x%d %s\n", k.name, n, sc[0], sc[1], c, r)
				}
			}
		}
	}
}
