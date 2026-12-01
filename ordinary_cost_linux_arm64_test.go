//go:build ordinarycost && linux && arm64

package quic

import (
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/interop/multipath/relay"
	"github.com/stretchr/testify/require"
)

const ordinaryCostPrivateSmokeGrantSeam = "private Transport.configureNativeIO, root-test-only nonqualifying readiness smoke; never replaces ConfigureMultipathIOV1"

// TestOrdinaryCostLinuxARM64PreActivationRefusal verifies that Linux ARM64 public
// admission remains closed before Q2 across ordinary-cost, lifecycle, and topology
// comparison entrypoints, and that ordinaryCostGrant calls public ConfigureMultipathIOV1.
func TestOrdinaryCostLinuxARM64PreActivationRefusal(t *testing.T) {
	require.Equal(t, ordinaryCostLinuxARM64, ordinaryCostHost)
	require.False(t, multipathProfileSupported(), "Linux ARM64 public admission must stay closed until Q2")
	require.False(t, ordinaryCostHost.negotiatedMultipath)

	tr := &Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 4}
	t.Cleanup(func() { tr.Close() })
	require.ErrorIs(t, tr.ConfigureMultipathIOV1(ordinaryCostWriteBudget), ErrMultipathUnsupportedV1)
	require.ErrorIs(t, ordinaryCostGrant(tr), ErrMultipathUnsupportedV1, "public measurement entrypoint must not bypass ConfigureMultipathIOV1")

	require.ErrorContains(t, (ordinaryCostSpec{Controller: "reno", Cell: "mixed-bulk", Profile: "opted-in"}).validateFor(ordinaryCostHost), "negotiated multipath")
	require.ErrorContains(t, (ordinaryCostSpec{Controller: "reno", Cell: "stream-gso-on", Profile: "opted-in"}).validateFor(ordinaryCostHost), "public multipath admission")
	require.ErrorContains(t, (ordinaryCostLifecycleSpec{Controller: "reno", Retired: "closed"}).validateFor(ordinaryCostHost), "public multipath admission")
	require.ErrorContains(t, (topologySpec{Topology: relay.KindDisjoint, Arm: "primary-backup", Controller: "reno"}).validate(ordinaryCostHost), "negotiated multipath")
	require.ErrorContains(t, (topologySpec{Topology: relay.KindDisjoint, Arm: "aggregate", Controller: "bbrv3"}).validate(ordinaryCostHost), "negotiated multipath")
}

// TestOrdinaryCostLinuxARM64PrivateGrantSmoke is a separately selected root-test-only
// readiness smoke exercising unnegotiated ordinary traffic over a private native write
// grant before Linux ARM64 public activation (MP-ARM-C1, #1508). It never replaces the
// public measurement entrypoint (TestOrdinaryCostRole / ConfigureMultipathIOV1), never
// advertises or negotiates multipath, and never satisfies Q2 support evidence.
func TestOrdinaryCostLinuxARM64PrivateGrantSmoke(t *testing.T) {
	require.False(t, multipathProfileSupported(), "private grant smoke applies only before public ARM64 activation")
	// Confirm public grant remains refused before exercising private ordinary smoke.
	publicProbe := &Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 4}
	t.Cleanup(func() { publicProbe.Close() })
	require.ErrorIs(t, ordinaryCostGrant(publicProbe), ErrMultipathUnsupportedV1)

	privateGrant := func(tr *Transport) error {
		return tr.configureNativeIO(ordinaryCostWriteBudget)
	}
	cells := []string{"stream-gso-on", "stream-gso-off", "datagram-batch-on", "datagram-batch-off", "stateless-pressure"}
	for _, controller := range []string{"reno", "bbrv3"} {
		for _, cell := range cells {
			off := cell == "stream-gso-off" || cell == "datagram-batch-off"
			if controller == "bbrv3" && off {
				continue
			}
			t.Run(controller+"/"+cell, func(t *testing.T) {
				if off {
					t.Setenv("QUIC_GO_DISABLE_GSO", "true")
				}
				probe := newUDPConnLocalhost(t)
				address := probe.LocalAddr().String()
				require.NoError(t, probe.Close())

				startAt := time.Now().Add(time.Second).UnixNano()
				warmupNS, windowNS := int64(200*time.Millisecond), int64(time.Second)
				serverSpec := ordinaryCostSpec{
					Controller: controller, Cell: cell, Profile: "opted-in", Seed: 1,
					Address: address, StartAt: startAt, WarmupNS: warmupNS, WindowNS: windowNS,
				}
				// Client remains an ordinary unnegotiated peer.
				clientSpec := serverSpec
				clientSpec.Profile = "unregistered"

				servers := make(chan *ordinaryCostServerResult, 1)
				go func() {
					defer close(servers)
					servers <- ordinaryCostRunServerWithGrant(t, serverSpec, privateGrant, ordinaryCostPrivateSmokeGrantSeam)
				}()
				client := ordinaryCostRunClient(t, clientSpec)
				server := <-servers
				require.NotNil(t, server)

				require.Equal(t, ordinaryCostIdentity{Profile: "linux-arm64", GOOS: "linux", GOARCH: "arm64"}, server.Platform)
				require.Equal(t, ordinaryCostIdentity{Profile: "linux-arm64", GOOS: "linux", GOARCH: "arm64"}, client.Platform)
				require.True(t, server.Granted, "private grant must engage native write endpoint")
				require.True(t, server.Joined, "write authority must join on close")
				require.False(t, server.MultipathAdvertised, "private smoke must never advertise multipath")
				require.Equal(t, ordinaryCostPrivateSmokeGrantSeam, server.GrantSeam)
				require.Equal(t, !off, server.GSOCapable, "GSO capability must match cell override on Linux ARM64 loopback")
				require.Zero(t, server.WriteErrors)
				require.NotZero(t, server.ApplicationSendCall[ordinaryCostOrdinary].Count)
				require.True(t, server.SelfCPU.Available)
				require.Equal(t, ordinaryCostCPUSource, server.SelfCPU.Source)
				require.True(t, client.SelfCPU.Available)
				require.Equal(t, ordinaryCostCPUSource, client.SelfCPU.Source)
				for _, peak := range []ordinaryCostMetric{server.PeakRSSAtSample, server.PeakRSSEnd} {
					require.True(t, peak.Available)
					require.Equal(t, "kB", peak.Unit)
					require.Equal(t, ordinaryCostRSSSource, peak.Source)
					require.Equal(t, *peak.Value*1024, *peak.Bytes)
					require.NotZero(t, *peak.Bytes)
				}
				require.Equal(t, server.PeakRSSEnd.Value, server.RSSEnd)
				require.True(t, client.UsefulBytes.Available)
				require.NotZero(t, *client.UsefulBytes.Value)
				require.Equal(t, ordinaryCostUsefulSource, client.UsefulBytes.Source)
				for _, conn := range server.Connections {
					require.Empty(t, conn.CloseCause)
					require.False(t, conn.Multipath, "private ordinary smoke must never negotiate multipath")
					require.Equal(t, controller, conn.Controller)
					require.Equal(t, controller == "reno", conn.Lost.Available)
					require.Equal(t, ordinaryCostLostSource, conn.Lost.Source)
					require.Equal(t, conn.Lost.Value, conn.PacketsLost)
				}
				if cell == "stateless-pressure" {
					require.NotZero(t, client.Flood.Sent)
					require.NotZero(t, client.Flood.Resets)
				} else {
					require.Nil(t, client.Flood)
				}
			})
		}
	}
}
