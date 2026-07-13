package ratelimit

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"
)

const (
	sourcePerMinute = 20.0
	sourceBurst     = 5.0
	devicePerMinute = 5.0
	deviceBurst     = 2.0
	maxSources      = 8192
	maxDevices      = 253
	maxPending      = 32
	bucketTTL       = 10 * time.Minute
)

// ErrTableFull reports fail-closed exhaustion of a bounded bucket table.
var ErrTableFull = errors.New("rate limit table is full")

type bucket struct {
	tokens         float64
	last, accessed time.Time
}

// Limiter contains all bounded operational rate-limit state.
type Limiter struct {
	mutex       sync.Mutex
	sources     map[string]*bucket
	devices     map[string]*bucket
	pending     int
	onTableFull func()
}

// New constructs an exact HomeLink/1 limiter. The callback must be nonblocking.
func New(onTableFull func()) *Limiter {
	return &Limiter{
		sources: make(map[string]*bucket, maxSources), devices: make(map[string]*bucket, maxDevices),
		onTableFull: onTableFull,
	}
}

func (l *Limiter) acquire(ctx context.Context) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	l.mutex.Lock()
	if err := context.Cause(ctx); err != nil {
		l.mutex.Unlock()
		return err
	}
	return nil
}
func (l *Limiter) release() { l.mutex.Unlock() }

// AllowSource consumes one source token and returns an absolute retry duration.
func (l *Limiter) AllowSource(ctx context.Context, address netip.Addr, now time.Time) (bool, time.Duration, error) {
	if !address.IsValid() {
		return false, 0, errors.New("valid source address is required")
	}
	key := address.Unmap().String()
	if address.Is6() {
		prefix, err := address.Prefix(64)
		if err != nil {
			return false, 0, err
		}
		key = prefix.Masked().String()
	}
	return l.allow(ctx, l.sources, key, sourcePerMinute, sourceBurst, maxSources, now)
}

// AllowDevice consumes one token only after an authenticated hello.
func (l *Limiter) AllowDevice(ctx context.Context, deviceID string, now time.Time) (bool, time.Duration, error) {
	if deviceID == "" {
		return false, 0, errors.New("device id is required")
	}
	return l.allow(ctx, l.devices, deviceID, devicePerMinute, deviceBurst, maxDevices, now)
}

func (l *Limiter) allow(
	ctx context.Context,
	table map[string]*bucket,
	key string,
	perMinute float64,
	burst float64,
	limit int,
	now time.Time,
) (bool, time.Duration, error) {
	if err := l.acquire(ctx); err != nil {
		return false, 0, err
	}
	defer l.release()
	entry, ok := table[key]
	if !ok {
		l.expireLocked(table, now)
		if len(table) >= limit {
			if l.onTableFull != nil {
				l.onTableFull()
			}
			return false, 0, ErrTableFull
		}
		entry = &bucket{tokens: burst, last: now, accessed: now}
		table[key] = entry
	}
	elapsed := now.Sub(entry.last)
	if elapsed > 0 {
		entry.tokens += elapsed.Minutes() * perMinute
		if entry.tokens > burst {
			entry.tokens = burst
		}
		entry.last = now
	}
	entry.accessed = now
	if entry.tokens >= 1 {
		entry.tokens--
		return true, 0, nil
	}
	wait := time.Duration((1 - entry.tokens) / perMinute * float64(time.Minute))
	if wait <= 0 {
		wait = time.Nanosecond
	}
	return false, wait, nil
}

// AcquirePending reserves one of exactly 32 pre-auth WebSocket slots.
func (l *Limiter) AcquirePending(ctx context.Context) (func(), bool, error) {
	if err := l.acquire(ctx); err != nil {
		return nil, false, err
	}
	if l.pending >= maxPending {
		l.release()
		return nil, false, nil
	}
	l.pending++
	l.release()
	var once sync.Once
	return func() {
		once.Do(func() { l.mutex.Lock(); l.pending--; l.mutex.Unlock() })
	}, true, nil
}

// RemoveDevices drops buckets for records no longer present after reload.
func (l *Limiter) RemoveDevices(ctx context.Context, existing map[string]struct{}) error {
	if err := l.acquire(ctx); err != nil {
		return err
	}
	defer l.release()
	for id := range l.devices {
		if _, ok := existing[id]; !ok {
			delete(l.devices, id)
		}
	}
	return nil
}

// RunCleanup owns the one-minute bucket expiration worker.
func (l *Limiter) RunCleanup(ctx context.Context) error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case now := <-ticker.C:
			if err := l.acquire(ctx); err != nil {
				return err
			}
			l.expireLocked(l.sources, now)
			l.expireLocked(l.devices, now)
			l.release()
		}
	}
}

func (l *Limiter) expireLocked(table map[string]*bucket, now time.Time) {
	for key, entry := range table {
		if now.Sub(entry.accessed) >= bucketTTL {
			delete(table, key)
		}
	}
}
