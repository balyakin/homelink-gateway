package httpserver

import (
	"encoding/json"
	"net/http"

	platformmetrics "github.com/balyakin/homelink-gateway/internal/platform/metrics"
)

// MetricsHandler exposes the fixed label-free local JSON schema.
func MetricsHandler(counters *platformmetrics.Counters) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			response.Header().Set("Allow", http.MethodGet)
			response.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		if counters == nil {
			response.WriteHeader(http.StatusServiceUnavailable)
			_, _ = response.Write([]byte(healthUnavailable))
			return
		}
		_ = json.NewEncoder(response).Encode(counters.Snapshot())
	})
}
