package router

import "testing"

func TestNewToClientQueue(t *testing.T) {
	// ARRANGE

	// ACT
	queue := NewToClientQueue(256)

	// ASSERT
	if cap(queue) != 256 || len(queue) != 0 {
		t.Fatalf("NewToClientQueue() len/cap = %d/%d", len(queue), cap(queue))
	}
}
