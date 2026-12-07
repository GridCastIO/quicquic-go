package main

import (
	"errors"
	"fmt"
	"testing"

	quic "github.com/GridCastIO/quicquic-go"
	"github.com/stretchr/testify/require"
)

func TestCheckVersionNegotiationResult(t *testing.T) {
	negotiationErr := &quic.VersionNegotiationError{}
	for _, tc := range []struct {
		name    string
		err     error
		wantErr string
	}{
		{name: "negotiation error", err: negotiationErr},
		{name: "wrapped negotiation error", err: fmt.Errorf("download: %w", negotiationErr)},
		{name: "unrelated error with matching text", err: errors.New("No compatible QUIC version found"), wantErr: "expect version negotiation error, got: No compatible QUIC version found"},
		{name: "successful download", wantErr: "expected version negotiation to fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkVersionNegotiationResult(tc.err)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tc.wantErr)
		})
	}
}
