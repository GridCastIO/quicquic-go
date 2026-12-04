// This program reproduces the Linux experiment recorded in README.md.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"sync/atomic"
	"time"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
)

const (
	serverIP = "198.18.0.1"
	clientIP = "198.18.0.2"
	alpn     = "reno-queue-experiment"
)

func main() {
	role := flag.String("role", "", "server or client")
	duration := flag.Duration("duration", 60*time.Second, "bulk measurement window")
	mode := flag.String("mode", "quiet", "reverse cross traffic: quiet, after or before")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), *duration+15*time.Second)
	defer cancel()
	localIP, peerIP := clientIP, serverIP
	if *role == "server" {
		localIP, peerIP = serverIP, clientIP
	}
	probes, err := startProbes(ctx, localIP, peerIP)
	if err != nil {
		log.Fatal(err)
	}
	defer probes.Close()

	config := &quic.Config{
		InitialStreamReceiveWindow:     32 << 20,
		MaxStreamReceiveWindow:         32 << 20,
		InitialConnectionReceiveWindow: 64 << 20,
		MaxConnectionReceiveWindow:     64 << 20,
		DisablePathMTUDiscovery:        true,
	}
	if err := config.SetCongestionControlV1("reno"); err != nil {
		log.Fatal(err)
	}
	switch *role {
	case "server":
		err = serve(ctx, config)
	case "client":
		err = download(ctx, config, probes, *duration, *mode)
	default:
		err = errors.New("select -role server or -role client")
	}
	if err != nil {
		log.Fatal(err)
	}
}

func serve(ctx context.Context, config *quic.Config) error {
	tlsConfig, err := serverTLS()
	if err != nil {
		return err
	}
	file, err := os.Create("server.sqlog")
	if err != nil {
		return err
	}
	defer file.Close()
	traceDone := make(chan error, 1)
	var bulkStart atomic.Int64
	config.Tracer = func(_ context.Context, _ bool, id quic.ConnectionID) qlogwriter.Trace {
		trace := qlogwriter.NewConnectionFileSeq(&bufferedFile{Writer: bufio.NewWriter(file), file: file, done: traceDone}, false, id, []string{qlog.EventSchema})
		go trace.Run()
		return recoveryTrace{Trace: trace, bulkStart: &bulkStart}
	}
	listener, err := quic.ListenAddr(serverIP+":4433", tlsConfig, config)
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Println("ready")
	conn, err := listener.Accept(ctx)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	fmt.Printf("accepted %d\n", time.Now().UnixNano())
	if conn.CongestionControlV1() != "reno" {
		return errors.New("server did not select Reno")
	}
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return err
	}
	if err := stream.SetDeadline(deadline(ctx)); err != nil {
		return err
	}
	var request [1]byte
	if _, err := io.ReadFull(stream, request[:]); err != nil {
		return err
	}
	var payload [64 << 10]byte
	start := time.Now()
	bulkStart.Store(start.UnixNano())
	binary.BigEndian.PutUint64(payload[:8], uint64(start.UnixNano()))
	fmt.Printf("bulk_start %d\n", start.UnixNano())
	for {
		_, err := stream.Write(payload[:])
		if err != nil {
			var closed *quic.ApplicationError
			if !errors.As(err, &closed) || !closed.Remote || closed.ErrorCode != 0 {
				return err
			}
			// Wait for the connection and its qlog producer to shut down.
			select {
			case err := <-traceDone:
				return err
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

func deadline(ctx context.Context) time.Time {
	t, _ := ctx.Deadline()
	return t
}

func download(ctx context.Context, config *quic.Config, probes *net.UDPConn, duration time.Duration, mode string) error {
	if mode != "quiet" && mode != "before" && mode != "after" {
		return fmt.Errorf("unrecognized mode: %s", mode)
	}
	loadCtx, stopLoad := context.WithCancel(ctx)
	defer stopLoad()
	startLoad := func() {
		started := make(chan struct{})
		go offerLoad(loadCtx, probes, started)
		<-started
	}
	if mode == "before" {
		startLoad()
	}
	// Give probes time to measure the reverse path before the first QUIC packet.
	time.Sleep(200 * time.Millisecond)
	tlsConfig := &tls.Config{NextProtos: []string{alpn}, InsecureSkipVerify: true} // disposable private link
	fmt.Printf("dial_start %d\n", time.Now().UnixNano())
	conn, err := quic.DialAddr(ctx, serverIP+":4433", tlsConfig, config)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	if conn.CongestionControlV1() != "reno" {
		return errors.New("client did not select Reno")
	}

	fmt.Printf("handshake %d\n", time.Now().UnixNano())
	time.Sleep(150 * time.Millisecond)
	if mode == "after" {
		startLoad()
	}
	time.Sleep(100 * time.Millisecond)
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if err := stream.SetDeadline(deadline(ctx)); err != nil {
		return err
	}
	if _, err := stream.Write([]byte{1}); err != nil {
		return err
	}
	var header [8]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return err
	}
	start := time.Unix(0, int64(binary.BigEndian.Uint64(header[:])))
	if err := stream.SetReadDeadline(start.Add(duration)); err != nil {
		return err
	}
	var buf [64 << 10]byte
	var total, firstFive int64
	nextSample := start
	for {
		n, err := stream.Read(buf[:])
		now := time.Now()
		if !now.After(start.Add(duration)) {
			total += int64(n)
			if !now.After(start.Add(5 * time.Second)) {
				firstFive += int64(n)
			}
		}
		if !now.Before(nextSample) {
			fmt.Printf("progress %d %d\n", now.UnixNano(), total)
			nextSample = now.Add(20 * time.Millisecond)
		}
		if err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				return err
			}
			if total == 0 {
				return errors.New("no bulk data delivered")
			}
			fmt.Printf("delivered %d %d %d %d\n", start.UnixNano(), duration.Nanoseconds(), firstFive, total)
			return nil
		}
	}
}

func serverTLS() (*tls.Config, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{NextProtos: []string{alpn}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, nil
}

func probeAddr(ip string) *net.UDPAddr {
	return &net.UDPAddr{IP: net.ParseIP(ip), Port: 4434}
}

func startProbes(ctx context.Context, localIP, peerIP string) (*net.UDPConn, error) {
	conn, err := net.ListenUDP("udp4", probeAddr(localIP))
	if err != nil {
		return nil, err
	}
	go func() {
		var buf [1500]byte
		for {
			n, _, err := conn.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			if n == 8 {
				now := time.Now().UnixNano()
				fmt.Printf("probe %d %d\n", now, now-int64(binary.BigEndian.Uint64(buf[:8])))
			}
		}
	}()
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		var buf [8]byte
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				binary.BigEndian.PutUint64(buf[:], uint64(time.Now().UnixNano()))
				_, _ = conn.WriteToUDP(buf[:], probeAddr(peerIP))
			}
		}
	}()
	return conn, nil
}

func offerLoad(ctx context.Context, conn *net.UDPConn, started chan<- struct{}) {
	peer := probeAddr(serverIP)
	var packet [1200]byte
	fmt.Printf("load_start %d\n", time.Now().UnixNano())
	// Preload the FIFO, then offer about 10.9 Mbit/s at the IP layer.
	for range 100 {
		_, _ = conn.WriteToUDP(packet[:], peer)
	}
	close(started)
	start := time.Now()
	for sent := int64(1); ; sent++ {
		target := start.Add(time.Duration(sent) * time.Second / 1100)
		if delay := time.Until(target); delay > 0 {
			time.Sleep(delay)
		}
		if ctx.Err() != nil {
			return
		}
		_, _ = conn.WriteToUDP(packet[:], peer)
	}
}

type recoveryTrace struct {
	qlogwriter.Trace
	bulkStart *atomic.Int64
}

func (t recoveryTrace) AddProducer() qlogwriter.Recorder {
	return recoveryRecorder{Recorder: t.Trace.AddProducer(), bulkStart: t.bulkStart}
}

type recoveryRecorder struct {
	qlogwriter.Recorder
	bulkStart *atomic.Int64
}

func (r recoveryRecorder) RecordEvent(event qlogwriter.Event) {
	switch event.(type) {
	case qlog.PacketSent:
		if start := r.bulkStart.Load(); start != 0 && time.Now().UnixNano() < start+int64(6*time.Second) {
			r.Recorder.RecordEvent(event)
		}
	case qlog.ALPNInformation, qlog.CongestionStateUpdated, qlog.MetricsUpdated, qlog.PacketLost,
		qlog.PTOCountUpdated, qlog.ECNStateUpdated, qlog.PacketReceived:
		r.Recorder.RecordEvent(event)
	default:
		if event.Name() == "reno_experiment:conservative_slow_start" {
			r.Recorder.RecordEvent(event)
		}
	}
}

type bufferedFile struct {
	*bufio.Writer
	file *os.File
	done chan<- error
}

func (f *bufferedFile) Close() error {
	err := errors.Join(f.Flush(), f.file.Close())
	f.done <- err
	return err
}
