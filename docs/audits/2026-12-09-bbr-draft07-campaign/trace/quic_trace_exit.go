package quic

import "github.com/GridCastIO/quicquic-go/internal/congestion"

// Measurement-only #792 overlay (ported to #1809 with the module path only): lets the fixture write the BBR trace when it
// exits. Not a maintained hook.
func BBRTraceDumpAtExit() { congestion.TraceDumpAtExit() }
