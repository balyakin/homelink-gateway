package ratelimit

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestSourceAndDeviceBuckets(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	limiter := New(nil)
	address := netip.MustParseAddr("2001:db8:1:2::1")
	for index := 0; index < int(sourceBurst); index++ {
		allowed, _, err := limiter.AllowSource(context.Background(), address, now)
		if err != nil || !allowed {
			t.Fatalf("source token %d = %v, %v", index, allowed, err)
		}
	}
	allowed, retry, err := limiter.AllowSource(context.Background(), netip.MustParseAddr("2001:db8:1:2::ffff"), now)
	if err != nil || allowed || retry != 3*time.Second || len(limiter.sources) != 1 {
		t.Fatalf("source exhaustion = %v, %v, %v, buckets=%d", allowed, retry, err, len(limiter.sources))
	}
	allowed, _, err = limiter.AllowSource(context.Background(), address, now.Add(3*time.Second))
	if err != nil || !allowed {
		t.Fatalf("source refill = %v, %v", allowed, err)
	}
	for index := 0; index < int(deviceBurst); index++ {
		allowed, _, err = limiter.AllowDevice(context.Background(), "device", now)
		if err != nil || !allowed {
			t.Fatalf("device token %d = %v, %v", index, allowed, err)
		}
	}
	allowed, retry, err = limiter.AllowDevice(context.Background(), "device", now)
	if err != nil || allowed || retry != 12*time.Second {
		t.Fatalf("device exhaustion = %v, %v, %v", allowed, retry, err)
	}
	if _, _, err := limiter.AllowSource(context.Background(), netip.Addr{}, now); err == nil {
		t.Fatal("invalid source accepted")
	}
	if _, _, err := limiter.AllowDevice(context.Background(), "", now); err == nil {
		t.Fatal("empty device accepted")
	}
}

func TestBoundedTablesPendingAndExpiry(t *testing.T) {
	now := time.Now()
	fullEvents := 0
	limiter := New(func() { fullEvents++ })
	for index := 0; index < maxSources; index++ {
		limiter.sources[string(rune(index+1))] = &bucket{tokens: 1, last: now, accessed: now}
	}
	if allowed, _, err := limiter.AllowSource(context.Background(), netip.MustParseAddr("8.8.8.8"), now); allowed || !errors.Is(err, ErrTableFull) || fullEvents != 1 {
		t.Fatalf("full table = %v, %v, events=%d", allowed, err, fullEvents)
	}
	limiter.expireLocked(limiter.sources, now.Add(bucketTTL))
	if len(limiter.sources) != 0 {
		t.Fatalf("expired source buckets remain: %d", len(limiter.sources))
	}
	releases := make([]func(), 0, maxPending)
	for index := 0; index < maxPending; index++ {
		release, acquired, err := limiter.AcquirePending(context.Background())
		if err != nil || !acquired {
			t.Fatalf("pending %d = %v, %v", index, acquired, err)
		}
		releases = append(releases, release)
	}
	if _, acquired, err := limiter.AcquirePending(context.Background()); err != nil || acquired {
		t.Fatalf("pending overflow = %v, %v", acquired, err)
	}
	for _, release := range releases {
		release()
		release()
	}
	if limiter.pending != 0 {
		t.Fatalf("pending count = %d", limiter.pending)
	}
	limiter.devices["keep"] = &bucket{}
	limiter.devices["remove"] = &bucket{}
	if err := limiter.RemoveDevices(context.Background(), map[string]struct{}{"keep": {}}); err != nil || len(limiter.devices) != 1 {
		t.Fatalf("RemoveDevices = %v, %+v", err, limiter.devices)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("stop")
	cancel(cause)
	if err := limiter.RunCleanup(ctx); !errors.Is(err, cause) {
		t.Fatalf("RunCleanup = %v", err)
	}
}
