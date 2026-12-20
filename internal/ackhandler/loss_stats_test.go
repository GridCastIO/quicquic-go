package ackhandler

import (
	"testing"

	"github.com/GridCastIO/quicquic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

func TestLossSubmissionReuse(t *testing.T) {
	var r LossSubmission
	var stats utils.ConnectionStats
	first := r.position(1200)
	r.Complete(1200)
	prefix := r.position(1200)
	tail := r.position(2400)
	require.Same(t, first.submission, prefix.submission)
	first.adjust(&stats, 1200)
	require.EqualValues(t, 1, stats.PacketsLost.Load())
	prefix.adjust(&stats, 1200)
	tail.adjust(&stats, 1200)
	r.Complete(1200)
	next := r.position(2400)
	r.Complete(2400)
	tail.adjust(&stats, -1200)
	require.EqualValues(t, 2, stats.PacketsLost.Load())
	first.adjust(&stats, -1200)
	prefix.adjust(&stats, -1200)
	next.adjust(&stats, 2400)
	require.EqualValues(t, 1, stats.PacketsLost.Load())
	require.EqualValues(t, 2400, stats.BytesLost.Load())
}

func TestLossSubmissionConcurrentCompletion(t *testing.T) {
	var r LossSubmission
	var stats utils.ConnectionStats
	for range 1000 {
		pos := r.position(1200)
		done := make(chan struct{})
		go func() {
			pos.adjust(&stats, 1200)
			pos.adjust(&stats, -1200)
			close(done)
		}()
		r.Complete(1200)
		later := r.position(1200)
		r.Complete(0)
		later.adjust(&stats, 1200)
		<-done
		require.Zero(t, stats.PacketsLost.Load())
		require.Zero(t, stats.BytesLost.Load())
	}
}

func TestLossSubmissionGenerationExhaustion(t *testing.T) {
	var stats utils.ConnectionStats
	r := LossSubmission{state: new(submissionState)}
	r.state.generation.Store(^uint32(0) - 1)
	last := r.position(1200)
	last.adjust(&stats, 1200)
	r.Complete(1200)
	require.EqualValues(t, 1200, stats.BytesLost.Load())
	next := r.position(1200)
	r.Complete(0)
	last.adjust(&stats, -1200)
	next.adjust(&stats, 1200)
	require.Zero(t, stats.PacketsLost.Load())
	require.Zero(t, stats.BytesLost.Load())
}
