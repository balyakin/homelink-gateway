package httpserver

import (
	"net/http"
	"sync/atomic"
	"time"
)

const (
	healthOK          = "{\"status\":\"ok\",\"protocol\":1,\"tun\":\"up\"}"
	healthUnavailable = "{\"status\":\"unavailable\"}"
)

// HealthState contains only process readiness signals, never capacity or identities.
type HealthState struct {
	ready     atomic.Bool
	stopping  atomic.Bool
	fatal     atomic.Bool
	heartbeat atomic.Pointer[time.Time]
}

// MarkReady records completion of startup prerequisites.
func (state *HealthState) MarkReady() { state.ready.Store(true) }

// MarkStopping makes health fail before graceful shutdown begins.
func (state *HealthState) MarkStopping() { state.stopping.Store(true) }

// MarkFatal makes health fail after an unrecoverable shared-resource error.
func (state *HealthState) MarkFatal() { state.fatal.Store(true) }

// Heartbeat records successful progress by the TUN reader.
func (state *HealthState) Heartbeat(now time.Time) {
	value := now
	state.heartbeat.Store(&value)
}

// Healthy reports readiness with a TUN heartbeat no older than ten seconds.
func (state *HealthState) Healthy(now time.Time) bool {
	heartbeat := state.heartbeat.Load()
	return state.ready.Load() && !state.stopping.Load() && !state.fatal.Load() &&
		heartbeat != nil && now.Sub(*heartbeat) >= 0 && now.Sub(*heartbeat) <= 10*time.Second
}

// HealthHandler exposes the fixed local readiness document.
func HealthHandler(state *HealthState) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			response.Header().Set("Allow", http.MethodGet)
			response.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		if state != nil && state.Healthy(time.Now()) {
			response.WriteHeader(http.StatusOK)
			_, _ = response.Write([]byte(healthOK))
			return
		}
		response.WriteHeader(http.StatusServiceUnavailable)
		_, _ = response.Write([]byte(healthUnavailable))
	})
}
