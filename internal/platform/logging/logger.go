package logging

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
)

// Logger emits only stable event names and typed scalar classifications.
type Logger struct {
	logger *slog.Logger
	level  *slog.LevelVar
	salt   [32]byte
}

// New creates a safe logger with mandatory sensitive-key redaction.
func New(output io.Writer, level, format string, salt [32]byte) (*Logger, error) {
	if output == nil || salt == [32]byte{} {
		return nil, errors.New("logging output and nonzero salt are required")
	}
	parsed, err := parseLevel(level)
	if err != nil {
		return nil, err
	}
	levelVar := &slog.LevelVar{}
	levelVar.Set(parsed)
	options := &slog.HandlerOptions{Level: levelVar, ReplaceAttr: redactSensitive}
	var handler slog.Handler
	switch format {
	case "json":
		handler = slog.NewJSONHandler(output, options)
	case "text":
		handler = slog.NewTextHandler(output, options)
	default:
		return nil, errors.New("logging format must be json or text")
	}
	return &Logger{logger: slog.New(handler), level: levelVar, salt: salt}, nil
}

func parseLevel(value string) (slog.Level, error) {
	switch value {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, errors.New("invalid logging level")
	}
}

// SetLevel atomically changes the only reloadable logging setting.
func (l *Logger) SetLevel(value string) error {
	level, err := parseLevel(value)
	if err != nil {
		return err
	}
	l.level.Set(level)
	return nil
}

// State emits a pseudonymous session-state transition.
func (l *Logger) State(ctx context.Context, deviceID, state string) {
	l.logger.InfoContext(
		ctx, "session_state", "device_ref", pseudonym(l.salt, "device", deviceID), "state", safeToken(state),
	)
}

// Security emits a pseudonymous security rejection classification.
func (l *Logger) Security(ctx context.Context, deviceID, kind string) {
	l.logger.WarnContext(
		ctx, "security_rejected", "device_ref", pseudonym(l.salt, "device", deviceID), "kind", safeToken(kind),
	)
}

// Operation emits a stable operational failure classification.
func (l *Logger) Operation(ctx context.Context, operation, kind string) {
	l.logger.ErrorContext(ctx, "operation_failed", "operation", safeToken(operation), "kind", safeToken(kind))
}

// Reload emits an aggregate reload outcome without record identifiers.
func (l *Logger) Reload(ctx context.Context, records int, success bool, kind string) {
	l.logger.InfoContext(ctx, "reload_result", "records", records, "success", success, "kind", safeToken(kind))
}

// Startup emits process readiness and a sanitized version token.
func (l *Logger) Startup(ctx context.Context, version string) {
	l.logger.InfoContext(ctx, "startup", "version", safeToken(version))
}

// Shutdown emits a stable process shutdown classification.
func (l *Logger) Shutdown(ctx context.Context, cause string) {
	l.logger.InfoContext(ctx, "shutdown", "cause", safeToken(cause))
}

// HTTPRuntimeError emits a payload-free net/http runtime error.
func (l *Logger) HTTPRuntimeError() { l.logger.Error("http_runtime_error") }

// HTTPHandlerPanic emits a payload-free recovered-handler panic.
func (l *Logger) HTTPHandlerPanic() { l.logger.Error("http_handler_panic") }

// ClockUnsynchronized emits the fixed clock-health warning.
func (l *Logger) ClockUnsynchronized() { l.logger.Warn("clock_unsynchronized") }

func safeToken(value string) string {
	if value == "" || len(value) > 64 {
		return "unknown"
	}
	for _, r := range value {
		allowed := r == '_' || r == '-' || r == '.' || r >= 'a' && r <= 'z' ||
			r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !allowed {
			return "unknown"
		}
	}
	return strings.ToLower(value)
}
