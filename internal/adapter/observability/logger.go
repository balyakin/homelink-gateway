// Package observability adapts application logging and metrics ports to fixed platform primitives.
package observability

import (
	"context"
	"errors"

	sessionapp "github.com/balyakin/homelink-gateway/internal/application/session"
	sessiondomain "github.com/balyakin/homelink-gateway/internal/domain/session"
	platformlogging "github.com/balyakin/homelink-gateway/internal/platform/logging"
)

// Logger implements the typed session logging port without exposing a general key/value logger.
type Logger struct{ target *platformlogging.Logger }

// NewLogger binds application logging ports to the safe platform logger.
func NewLogger(target *platformlogging.Logger) (*Logger, error) {
	if target == nil {
		return nil, errors.New("platform logger is required")
	}
	return &Logger{target: target}, nil
}

// StateChanged emits a pseudonymous state transition.
func (l *Logger) StateChanged(ctx context.Context, deviceID string, state sessiondomain.State) {
	l.target.State(ctx, deviceID, state.String())
}

// SecurityRejected emits a closed pseudonymous rejection classification.
func (l *Logger) SecurityRejected(ctx context.Context, deviceID string, kind sessiondomain.RejectReason) {
	l.target.Security(ctx, deviceID, string(kind))
}

// OperationFailed emits a stable operational failure classification.
func (l *Logger) OperationFailed(ctx context.Context, operation string, kind sessiondomain.ErrorKind) {
	l.target.Operation(ctx, operation, string(kind))
}

var _ sessionapp.SessionLogger = (*Logger)(nil)
