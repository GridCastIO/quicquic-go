//go:build ordinarycost && linux && arm64

package quic

import (
	"context"
	"testing"
	"time"

	"github.com/GridCastIO/quicquic-go/interop/multipath/relay"
	"github.com/stretchr/testify/require"
)

// TestOrdinaryCostLinuxARM64Admission verifies that Linux ARM64 admits multipath publicly
// across ordinary-cost, lifecycle, and topology comparison entrypoints, that ordinaryCostGrant
// uses public ConfigureMultipathIOV1, and that teardown joins native write authority before
// closing the caller-owned socket.
func TestOrdinaryCostLinuxARM64Admission(t *testing.T) {
	require.Equal(t, ordinaryCostLinuxARM64, ordinaryCostHost)
	require.True(t, multipathProfileSupported(), "Linux ARM64 must admit multipath publicly")
	require.True(t, ordinaryCostHost.negotiatedMultipath)

	require.NoError(t, (ordinaryCostSpec{Controller: "reno", Cell: "mixed-bulk", Profile: "opted-in"}).validateFor(ordinaryCostHost))
	require.NoError(t, (ordinaryCostSpec{Controller: "reno", Cell: "stream-gso-on", Profile: "opted-in"}).validateFor(ordinaryCostHost))
	require.NoError(t, (ordinaryCostSpec{Controller: "bbrv3", Cell: "mixed-bulk", Profile: "opted-in"}).validateFor(ordinaryCostHost))
	require.NoError(t, (ordinaryCostLifecycleSpec{Controller: "reno", Retired: "closed"}).validateFor(ordinaryCostHost))
	require.NoError(t, (ordinaryCostLifecycleSpec{Controller: "bbrv3", Retired: "closed"}).validateFor(ordinaryCostHost))
	require.NoError(t, (topologySpec{Topology: relay.KindDisjoint, Arm: "primary-backup", Controller: "reno"}).validate(ordinaryCostHost))
	require.NoError(t, (topologySpec{Topology: relay.KindDisjoint, Arm: "aggregate", Controller: "bbrv3"}).validate(ordinaryCostHost))
	require.ErrorContains(t, (topologySpec{Topology: relay.KindDisjoint, Arm: "aggregate", Controller: "reno"}).validate(ordinaryCostHost), "requires bbrv3")

	// Verify public grant admission and failure-safe teardown ordering: ordinaryCostOpenTransport's
	// closeAll joins native write authority before closing the caller-owned socket.
	granted, stop, closeAll := ordinaryCostOpenTransport(t, "127.0.0.1:0", true, ordinaryCostGrant)
	closeAll()
	require.True(t, stop(), "teardown must join native write authority before socket close")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	require.NoError(t, granted.WaitMultipathIOStoppedV1(ctx), "native grant must already be joined")
}
