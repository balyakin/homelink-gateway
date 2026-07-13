// Package clocks provides deterministic clocks for tests and integration harnesses.
package clocks

import (
	"sync"
	"time"
)

// Clock is a mutex-protected manually advanced wall clock.
type Clock struct {
	mutex sync.Mutex
	now   time.Time
}

// New constructs a clock at an exact instant.
func New(now time.Time) *Clock { return &Clock{now: now} }

// Now returns the current test instant.
func (clock *Clock) Now() time.Time {
	clock.mutex.Lock()
	defer clock.mutex.Unlock()
	return clock.now
}

// Advance moves the clock forward by duration.
func (clock *Clock) Advance(duration time.Duration) {
	clock.mutex.Lock()
	clock.now = clock.now.Add(duration)
	clock.mutex.Unlock()
}
