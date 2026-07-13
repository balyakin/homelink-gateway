package bootstrap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/balyakin/homelink-gateway/internal/adapter/httpserver"
)

func TestDaemonFatalSinkPreservesFirstCauseAndMarksHealth(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	health := &httpserver.HealthState{}
	sink := &daemonFatalSink{cancel: cancel, markFatal: health.MarkFatal}
	first, second := errors.New("first"), errors.New("second")
	sink.Fail(first)
	sink.Fail(second)
	if cause := context.Cause(ctx); !errors.Is(cause, first) {
		t.Fatalf("fatal cause = %v", cause)
	}
	health.MarkReady()
	health.Heartbeat(time.Now())
	if health.Healthy(time.Now()) {
		t.Fatal("fatal daemon remained healthy")
	}
}

func TestSystemdWatchdogRejectsNonProtocolInterval(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	sink := &daemonFatalSink{cancel: cancel}
	if err := runSystemdWatchdog(ctx, &httpserver.HealthState{}, sink, time.Second); err == nil {
		t.Fatal("invalid watchdog interval accepted")
	}
}
