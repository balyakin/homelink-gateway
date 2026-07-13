package httpserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	platformmetrics "github.com/balyakin/homelink-gateway/internal/platform/metrics"
)

type fatalRecorder struct{ err error }

func (recorder *fatalRecorder) Fail(err error) { recorder.err = err }

type runtimeLoggerRecorder struct{ runtime, panic int }

func (recorder *runtimeLoggerRecorder) HTTPRuntimeError() { recorder.runtime++ }
func (recorder *runtimeLoggerRecorder) HTTPHandlerPanic() { recorder.panic++ }

func TestHealthAndMetricsHandlers(t *testing.T) {
	state := &HealthState{}
	handler := HealthHandler(state)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unready status = %d", response.Code)
	}
	state.Heartbeat(time.Now())
	state.MarkReady()
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusOK || response.Body.String() != healthOK {
		t.Fatalf("healthy response = %d %q", response.Code, response.Body.String())
	}
	state.Heartbeat(time.Now().Add(-11 * time.Second))
	if state.Healthy(time.Now()) {
		t.Fatal("stale heartbeat remained healthy")
	}
	state.Heartbeat(time.Now().Add(time.Second))
	if state.Healthy(time.Now()) {
		t.Fatal("future heartbeat remained healthy")
	}
	state.Heartbeat(time.Now())
	state.MarkFatal()
	if state.Healthy(time.Now()) {
		t.Fatal("fatal state remained healthy")
	}
	state = &HealthState{}
	state.Heartbeat(time.Now())
	state.MarkReady()
	state.MarkStopping()
	if state.Healthy(time.Now()) {
		t.Fatal("stopping state remained healthy")
	}
	method := httptest.NewRecorder()
	handler.ServeHTTP(method, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/healthz", nil))
	if method.Code != http.StatusMethodNotAllowed || method.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("health method response = %d", method.Code)
	}

	metricsResponse := httptest.NewRecorder()
	metricsRequest := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
	MetricsHandler(&platformmetrics.Counters{}).ServeHTTP(metricsResponse, metricsRequest)
	if metricsResponse.Code != http.StatusOK || !strings.Contains(metricsResponse.Body.String(), "sessions_active_current") {
		t.Fatalf("metrics response = %d %q", metricsResponse.Code, metricsResponse.Body.String())
	}
	nilResponse := httptest.NewRecorder()
	nilRequest := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
	MetricsHandler(nil).ServeHTTP(nilResponse, nilRequest)
	if nilResponse.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil metrics status = %d", nilResponse.Code)
	}
}

func TestHardenedServerAndRecovery(t *testing.T) {
	fatal := &fatalRecorder{}
	logger := &runtimeLoggerRecorder{}
	server, err := NewServer("127.0.0.1:0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("CANARY")
	}), 16384, context.Background(), fatal, logger)
	if err != nil {
		t.Fatal(err)
	}
	if server.ReadHeaderTimeout != 5*time.Second || server.IdleTimeout != 60*time.Second ||
		server.ReadTimeout != 0 || server.WriteTimeout != 0 || server.MaxHeaderBytes != 16384 {
		t.Fatalf("unexpected server limits: %+v", server)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	server.Handler.ServeHTTP(response, request)
	if !errors.Is(fatal.err, ErrHTTPHandlerPanic) || logger.panic != 1 || response.Header().Get("Connection") != "close" {
		t.Fatalf("panic recovery = %v, %+v, %q", fatal.err, logger, response.Header().Get("Connection"))
	}
	if _, err := server.ErrorLog.Writer().Write([]byte("CANARY")); err != nil || logger.runtime != 1 {
		t.Fatalf("safe ErrorLog write = %v, %+v", err, logger)
	}
	if _, err := NewServer("", http.NotFoundHandler(), 16384, context.Background(), fatal, logger); err == nil {
		t.Fatal("invalid server accepted")
	}
}
