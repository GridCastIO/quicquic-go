// Package connstate shares private QUIC connection lifecycle signals with HTTP/3.
package connstate

import "context"

// Connection is implemented by *quic.Conn. Using an interface here avoids an
// import cycle between the bridge and the package that owns the signal.
type Connection interface {
	Context() context.Context
}

// TimeoutCleanupDone is installed by quic at initialization. It returns nil
// unless a connection-owned compatibility deadline won the close decision.
// The returned channel closes after all writer and connection cleanup.
var TimeoutCleanupDone func(Connection) <-chan struct{}
