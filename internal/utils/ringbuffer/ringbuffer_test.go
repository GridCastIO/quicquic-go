package ringbuffer

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPushPeekPop(t *testing.T) {
	r := RingBuffer[int]{}
	require.Equal(t, 0, len(r.ring))
	require.Panics(t, func() { r.PopFront() })
	r.PushBack(1)
	r.PushBack(2)
	r.PushBack(3)
	require.Equal(t, 1, r.PeekFront())
	require.Equal(t, 1, r.PeekFront())
	require.Equal(t, 1, r.PopFront())
	require.Equal(t, 2, r.PeekFront())
	require.Equal(t, 2, r.PopFront())
	r.PushBack(4)
	r.PushBack(5)
	require.Equal(t, 3, r.Len())
	r.PushBack(6)
	require.Equal(t, 4, r.Len())
	r.PushBack(7) // grow with the buffer wrapped around
	require.Equal(t, 5, r.Len())
	require.Equal(t, 3, r.PopFront())
	require.Equal(t, 4, r.PopFront())
	require.Equal(t, 5, r.PopFront())
	require.Equal(t, 6, r.PopFront())
	require.Equal(t, 7, r.PopFront())
}

func TestPanicOnEmptyBuffer(t *testing.T) {
	r := RingBuffer[string]{}
	require.True(t, r.Empty())
	require.Zero(t, r.Len())
	require.Panics(t, func() { r.PeekFront() })
	require.Panics(t, func() { r.PopFront() })
}

func TestClear(t *testing.T) {
	r := RingBuffer[int]{}
	r.Init(2)
	r.PushBack(1)
	r.PushBack(2)
	require.Equal(t, 2, r.Len())
	r.Clear()
	require.True(t, r.Empty())
	r.PushBack(3)
	require.Equal(t, 3, r.PopFront())
}

func TestDeleteFunc(t *testing.T) {
	t.Run("empty zero capacity", func(t *testing.T) {
		var r RingBuffer[int]
		r.DeleteFunc(func(int) bool { return true })
		require.True(t, r.Empty())
	})

	t.Run("unwrapped preserves FIFO order and zeroes vacated slots", func(t *testing.T) {
		var r RingBuffer[*int]
		r.Init(4)
		vals := make([]int, 4)
		for i := range vals {
			vals[i] = i + 1
			r.PushBack(&vals[i]) // headPos == 0, unwrapped
		}
		r.DeleteFunc(func(p *int) bool { return *p%2 == 0 })
		require.Equal(t, 2, r.Len())
		require.Nil(t, r.ring[:cap(r.ring)][2], "vacated slot after partial delete must be zeroed")
		require.Nil(t, r.ring[:cap(r.ring)][3], "vacated slot after partial delete must be zeroed")
		require.Equal(t, 1, *r.PopFront())
		require.Equal(t, 3, *r.PopFront())
		require.True(t, r.Empty())
	})

	t.Run("wrapped preserves FIFO order and allows reuse", func(t *testing.T) {
		var r RingBuffer[int]
		r.Init(4)
		r.PushBack(0)
		require.Equal(t, 0, r.PopFront())
		for i := range 4 {
			r.PushBack(i + 1) // wraps around
		}
		r.DeleteFunc(func(i int) bool { return i%2 == 0 })
		require.Equal(t, 2, r.Len())
		r.PushBack(5)
		r.PushBack(6)
		require.Equal(t, 4, r.Len())
		require.Equal(t, 1, r.PopFront())
		require.Equal(t, 3, r.PopFront())
		require.Equal(t, 5, r.PopFront())
		require.Equal(t, 6, r.PopFront())
		require.True(t, r.Empty())
	})

	t.Run("delete none, partial slot zeroing, and delete all on wrapped storage", func(t *testing.T) {
		var r RingBuffer[*int]
		r.Init(4)
		dummy := 99
		r.PushBack(&dummy)
		r.PopFront()
		vals := make([]int, 4)
		for i := range vals {
			vals[i] = i + 1
			r.PushBack(&vals[i]) // wraps around with headPos == 1
		}
		r.DeleteFunc(func(*int) bool { return false })
		require.Equal(t, 4, r.Len())

		// Partial deletion on wrapped storage must zero the vacated wrapped slots.
		r.DeleteFunc(func(p *int) bool { return *p%2 == 0 })
		require.Equal(t, 2, r.Len())
		ring := r.ring[:cap(r.ring)]
		require.Nil(t, ring[(r.headPos+2)%len(ring)], "vacated wrapped slot after partial delete must be zeroed")
		require.Nil(t, ring[(r.headPos+3)%len(ring)], "vacated wrapped slot after partial delete must be zeroed")

		r.DeleteFunc(func(*int) bool { return true })
		require.True(t, r.Empty())
		for _, p := range r.ring[:cap(r.ring)] {
			require.Nil(t, p, "vacated backing slots must be zeroed")
		}

		next := 42
		r.PushBack(&next)
		require.Equal(t, &next, r.PopFront())
	})
}

func BenchmarkRingBuffer(b *testing.B) {
	r := RingBuffer[int]{}

	var val int
	for b.Loop() {
		r.PushBack(val)
		r.PopFront()
		val++
	}
}

func BenchmarkRingBufferWrapped(b *testing.B) {
	var r RingBuffer[int]
	r.Init(32)
	for i := range 16 {
		r.PushBack(i)
	}

	var val int
	for b.Loop() {
		r.PushBack(val)
		val = r.PopFront()
	}
}
