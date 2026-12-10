package main

import quic "github.com/GridCastIO/quicquic-go"

// Measurement-only #792 overlay (ported to #1809 with the module path only): write the BBR trace after the run's own record
// (so its resource figures do not include the dump). Not a maintained hook.
func bbrTraceDumpAtExit() { quic.BBRTraceDumpAtExit() }
