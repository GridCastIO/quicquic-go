//go:build ordinarycost && linux && arm64

package quic

import (
	"context"
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/interop/multipath/relay"
	"github.com/stretchr/testify/require"
)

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

	// Verify failure-safe teardown ordering: ordinaryCostOpenTransport's closeAll joins
	// native write authority before closing the caller-owned socket, even on early abort.
	granted, stop, closeAll := ordinaryCostOpenTransport(t, "127.0.0.1:0", true, func(tr *Transport) error {
		return tr.configureNativeIO(ordinaryCostWriteBudget)
	})
	closeAll()
	require.True(t, stop(), "teardown must join native write authority before socket close")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	require.NoError(t, granted.WaitMultipathIOStoppedV1(ctx), "native grant must already be joined")
}
