package minheap

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHeap(t *testing.T) {
	var h Heap[int, string]
	require.True(t, h.Empty())
	require.Panics(t, func() { h.Peek() })
	require.Panics(t, func() { h.Pop() })

	h.Push(4, "four")
	h.Push(1, "one")
	h.Push(3, "three")
	h.Push(2, "two")
	require.Equal(t, 4, h.Len())
	key, value := h.Peek()
	require.Equal(t, 1, key)
	require.Equal(t, "one", value)
	for _, expected := range []struct {
		key   int
		value string
	}{{1, "one"}, {2, "two"}, {3, "three"}, {4, "four"}} {
		key, value = h.Pop()
		require.Equal(t, expected.key, key)
		require.Equal(t, expected.value, value)
	}
	require.True(t, h.Empty())

	h.Push(1, "one")
	h.Push(2, "two")
	h.Clear()
	require.True(t, h.Empty())
}

func TestHeapDeleteFunc(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		var h Heap[int, struct{}]
		h.DeleteFunc(func(int, struct{}) bool { return true })
		require.True(t, h.Empty())
	})

	t.Run("subset and heapify", func(t *testing.T) {
		var h Heap[int, struct{}]
		for _, k := range []int{6, 0, 4, 3, 7, 1, 8, 2, 5} {
			h.Push(k, struct{}{})
		}
		h.DeleteFunc(func(k int, _ struct{}) bool { return k%3 == 0 })
		require.Equal(t, 6, h.Len())
		for _, expected := range []int{1, 2, 4, 5, 7, 8} {
			key, _ := h.Pop()
			require.Equal(t, expected, key)
		}
		require.True(t, h.Empty())
	})

	t.Run("duplicate keys filtered by value", func(t *testing.T) {
		var h Heap[int, uint32]
		h.Push(8, 1)
		h.Push(4, 1)
		h.Push(4, 2)
		h.Push(8, 2)
		h.Push(4, 3)
		h.DeleteFunc(func(k int, v uint32) bool {
			return (k == 4 && v != 3) || (k == 8 && v != 2)
		})
		require.Equal(t, 2, h.Len())
		k, v := h.Pop()
		require.Equal(t, 4, k)
		require.Equal(t, uint32(3), v)
		k, v = h.Pop()
		require.Equal(t, 8, k)
		require.Equal(t, uint32(2), v)
		require.True(t, h.Empty())
	})

	t.Run("delete none, partial slot zeroing, and delete all", func(t *testing.T) {
		var h Heap[int, *int]
		for i := range 6 {
			v := i
			h.Push(5-i, &v)
		}
		h.DeleteFunc(func(int, *int) bool { return false })
		require.Equal(t, 6, h.Len())

		// Partial deletion must zero vacated tail slots while preserving remaining entries.
		h.DeleteFunc(func(k int, _ *int) bool { return k%2 == 0 })
		require.Equal(t, 3, h.Len())
		for _, e := range h[h.Len():cap(h)] {
			require.Nil(t, e.value, "vacated tail slots after partial delete must be zeroed")
		}

		h.DeleteFunc(func(int, *int) bool { return true })
		require.True(t, h.Empty())
		for _, e := range h[:cap(h)] {
			require.Nil(t, e.value, "deleted backing slots must be zeroed")
		}
	})
}
