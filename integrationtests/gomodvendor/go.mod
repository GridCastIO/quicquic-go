module test

go 1.26.0

toolchain go1.27.5

// The version doesn't matter here, as we're replacing it with the currently checked out code anyway.
require github.com/GridCastIO/quicquic-go v0.21.0

require (
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

replace github.com/GridCastIO/quicquic-go => ../../
