// Package ratelimit adapts the platform limiter to the session consumer port.
package ratelimit

import (
	"context"
	"errors"
	"time"

	"github.com/balyakin/homelink-gateway/internal/application/session"
	platformratelimit "github.com/balyakin/homelink-gateway/internal/platform/ratelimit"
)

// Limiter adapts authenticated device admission to the bounded platform limiter.
type Limiter struct{ target *platformratelimit.Limiter }

// New validates and wraps the shared limiter.
func New(target *platformratelimit.Limiter) (*Limiter, error) {
	if target == nil {
		return nil, errors.New("platform rate limiter is required")
	}
	return &Limiter{target: target}, nil
}

// Allow consumes one authenticated device token.
func (l *Limiter) Allow(ctx context.Context, deviceID string, now time.Time) (bool, time.Duration, error) {
	return l.target.AllowDevice(ctx, deviceID, now)
}

var _ session.DeviceLimiter = (*Limiter)(nil)
