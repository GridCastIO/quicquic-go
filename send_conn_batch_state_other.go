//go:build !darwin

package quic

import "github.com/GridCastIO/quicquic-go/internal/protocol"

// sconnBatchState is empty on platforms without a batched send path.
type sconnBatchState struct{}

func (c *sconn) nativeBatchSendAvailableForRoute(*remoteAddrInfo) bool { return false }

func (c *sconn) sendNativeBatch([][]byte, protocol.ECN, *remoteAddrInfo) (int, error) { return 0, nil }
