package quic

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GridCastIO/quicquic-go/internal/protocol"
	"github.com/GridCastIO/quicquic-go/internal/testdata"
	"github.com/GridCastIO/quicquic-go/internal/wire"
	"github.com/GridCastIO/quicquic-go/qlog"
	"github.com/GridCastIO/quicquic-go/qlogwriter"
	"github.com/GridCastIO/quicquic-go/testutils/events"

	"github.com/stretchr/testify/require"
)

func TestConfigureAckFrequencyV1(t *testing.T) {
	var selection Config
	for _, cap := range []int{0, 2, 4, 8, 16} {
		require.NoError(t, selection.ConfigureAckFrequencyV1(true, cap))
		before := selection.Clone()
		for _, invalid := range []int{-1, 1, 3, 32} {
			require.Error(t, selection.ConfigureAckFrequencyV1(true, invalid))
			require.Equal(t, before, &selection)
		}
		prepared, err := prepareConfig(&selection)
		require.NoError(t, err)
		require.Equal(t, selection.ackFrequency, prepared.ackFrequency)
		require.True(t, prepared.ackFrequency.enabled)
		require.Equal(t, cap, prepared.ackFrequency.maxPacketsPerAck)
	}
	require.NoError(t, selection.ConfigureAckFrequencyV1(false, 123))
	require.Equal(t, Config{}, selection)
}

func TestAckFrequencyDirectionalAdvertisement(t *testing.T) {
	for _, tc := range []struct {
		name, requestSide string
		client, server    bool
	}{
		{name: "ordinary"},
		{name: "client only", client: true},
		{name: "selected server only", server: true},
		{name: "client requests", client: true, server: true, requestSide: "client"},
		{name: "selected server requests", client: true, server: true, requestSide: "server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				clientSocket, serverSocket, closeLink := newSimnetLink(t, 10*time.Millisecond)
				defer closeLink()
				defer clientSocket.Close()
				defer serverSocket.Close()
				var clientEvents, serverEvents events.Recorder
				config := func(side string, enabled bool, recorder *events.Recorder) *Config {
					t.Helper()
					conf := &Config{Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
						return &events.Trace{Recorder: recorder}
					}}
					if enabled {
						cap := 16
						if tc.requestSide != "" && tc.requestSide != side {
							cap = 0
						}
						require.NoError(t, conf.ConfigureAckFrequencyV1(true, cap))
					}
					return conf
				}
				serverConfig := config("server", tc.server, &serverEvents)
				serverTransport := &Transport{Conn: serverSocket}
				defer serverTransport.Close()
				ln, err := serverTransport.Listen(testdata.GetTLSConfig(), &Config{
					GetConfigForClient: func(*ClientInfo) (*Config, error) { return serverConfig, nil },
				})
				require.NoError(t, err)
				defer ln.Close()
				clientTransport := &Transport{Conn: clientSocket}
				defer clientTransport.Close()
				clientTLS := candidateClientTLS()
				// synctest starts its virtual clock in 2000, before the test certificate's NotBefore.
				clientTLS.InsecureSkipVerify = true
				client, err := clientTransport.Dial(ctx, ln.Addr(), clientTLS, config("client", tc.client, &clientEvents))
				require.NoError(t, err)
				defer client.CloseWithError(0, "")
				server, err := ln.Accept(ctx)
				require.NoError(t, err)
				defer server.CloseWithError(0, "")
				for _, peer := range []struct {
					recorder   *events.Recorder
					remoteOpts bool
				}{{&clientEvents, tc.server}, {&serverEvents, tc.client}} {
					var remote []qlog.ParametersSet
					for _, event := range peer.recorder.Events(qlog.ParametersSet{}) {
						params := event.(qlog.ParametersSet)
						if params.Initiator == qlog.InitiatorRemote && !params.Restore {
							remote = append(remote, params)
						}
					}
					require.Len(t, remote, 1)
					advertised := remote[0].MinAckDelay
					if peer.remoteOpts {
						require.NotNil(t, advertised)
						require.Equal(t, time.Millisecond, *advertised)
					} else {
						require.Nil(t, advertised)
					}
				}
				// Send application data after the handshake so the requesting endpoint
				// has both a measured RTT and a real 1-RTT packet to carry the request.
				sender, receiver := client, server
				if tc.requestSide == "server" || (tc.server && !tc.client) {
					sender, receiver = server, client
				}
				out, err := sender.OpenUniStreamSync(ctx)
				require.NoError(t, err)
				_, err = out.Write(make([]byte, 128<<10))
				require.NoError(t, err)
				require.NoError(t, out.Close())
				in, err := receiver.AcceptUniStream(ctx)
				require.NoError(t, err)
				n, err := io.Copy(io.Discard, in)
				require.NoError(t, err)
				require.EqualValues(t, 128<<10, n)
				for side, recorder := range map[string]*events.Recorder{"client": &clientEvents, "server": &serverEvents} {
					var requested bool
					for _, event := range recorder.Events(qlog.PacketSent{}) {
						packet := event.(qlog.PacketSent)
						for _, frame := range packet.Frames {
							switch frame.Frame.(type) {
							case *qlog.AckFrequencyFrame, *qlog.ImmediateAckFrame:
								require.Equal(t, qlog.PacketType1RTT, packet.Header.PacketType)
								require.Equal(t, tc.requestSide, side)
								if _, ok := frame.Frame.(*qlog.AckFrequencyFrame); ok {
									requested = true
								}
							}
						}
					}
					require.Equal(t, tc.requestSide == side, requested, "%s requests", side)
				}
			})
		})
	}
}

func TestAckFrequencyTraceSnapshots(t *testing.T) {
	minDelay := time.Millisecond
	params := &wire.TransportParameters{MinAckDelay: &minDelay}
	var recorder events.Recorder
	c := &Conn{qlogger: &recorder}
	c.qlogTransportParameters(params, protocol.PerspectiveServer)
	recorded := recorder.Events(qlog.ParametersSet{})[0].(qlog.ParametersSet)
	require.Equal(t, minDelay, *recorded.MinAckDelay)
	*recorded.MinAckDelay = 0
	require.Equal(t, time.Millisecond, *params.MinAckDelay)

	request := &wire.AckFrequencyFrame{SequenceNumber: 2, AckElicitingThreshold: 15, RequestMaxAckDelay: 25 * time.Millisecond}
	logged := toQlogFrame(request).Frame.(*qlog.AckFrequencyFrame)
	require.Equal(t, *request, *logged)
	logged.SequenceNumber = 3
	require.EqualValues(t, 2, request.SequenceNumber)
}

func TestAckFrequencyRejectsConflictingModes(t *testing.T) {
	conf := &Config{}
	require.NoError(t, conf.ConfigureAckFrequencyV1(true, 0))
	tr := &Transport{Conn: newUDPConnLocalhost(t)}
	t.Cleanup(func() { tr.Close() })
	require.NoError(t, tr.ConfigureAckThresholdV1(16))
	_, err := tr.Listen(testdata.GetTLSConfig(), conf)
	require.ErrorContains(t, err, "ConfigureAckThresholdV1")
	_, err = tr.Dial(t.Context(), tr.Conn.LocalAddr(), candidateClientTLS(), conf)
	require.ErrorContains(t, err, "ConfigureAckThresholdV1")

	multipath := conf.Clone()
	require.NoError(t, multipath.ConfigureMultipathV1(true, 2, "primary-backup"))
	_, err = tr.Listen(testdata.GetTLSConfig(), multipath)
	require.ErrorContains(t, err, "multipath")

	listener, err := tr.Listen(testdata.GetTLSConfig(), &Config{
		GetConfigForClient: func(*ClientInfo) (*Config, error) { return conf, nil },
	})
	require.NoError(t, err)
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	clientTransport := &Transport{Conn: newUDPConnLocalhost(t)}
	t.Cleanup(func() { clientTransport.Close() })
	_, err = clientTransport.Dial(ctx, listener.Addr(), candidateClientTLS(), nil)
	var refused *TransportError
	require.ErrorAs(t, err, &refused)
	require.Equal(t, ConnectionRefused, refused.ErrorCode)
}
