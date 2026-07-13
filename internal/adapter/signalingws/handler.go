package signalingws

import (
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/balyakin/homelink-gateway/internal/application/session"
	platformmetrics "github.com/balyakin/homelink-gateway/internal/platform/metrics"
	platformratelimit "github.com/balyakin/homelink-gateway/internal/platform/ratelimit"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

// SessionStarter receives sole ownership of an accepted connection.
type SessionStarter interface {
	Serve(context.Context, session.StartRequest) error
}

// FatalSink escalates shared handler failures to the daemon owner.
type FatalSink interface{ Fail(error) }

// SafeLogger accepts only stable operation classifications.
type SafeLogger interface {
	Operation(context.Context, string, string)
}

// Handler performs HTTP preflight/upgrade and transfers sole connection ownership to the session service.
type Handler struct {
	starter   SessionStarter
	limiter   *platformratelimit.Limiter
	logger    SafeLogger
	metrics   *platformmetrics.Counters
	serverCtx context.Context
	fatal     FatalSink
	origins   map[string]struct{}
}

// NewHandler validates and constructs the public signaling admission boundary.
func NewHandler(
	starter SessionStarter,
	limiter *platformratelimit.Limiter,
	logger SafeLogger,
	metrics *platformmetrics.Counters,
	serverCtx context.Context,
	fatal FatalSink,
	allowedOrigins []string,
) (*Handler, error) {
	if starter == nil || limiter == nil || logger == nil || metrics == nil || serverCtx == nil || fatal == nil {
		return nil, errors.New("signaling handler dependencies are required")
	}
	origins := make(map[string]struct{}, len(allowedOrigins))
	for _, raw := range allowedOrigins {
		normalized, err := normalizeOrigin(raw)
		if err != nil {
			return nil, errors.New("invalid allowed Origin")
		}
		if _, exists := origins[normalized]; exists {
			return nil, errors.New("duplicate allowed Origin")
		}
		origins[normalized] = struct{}{}
	}
	return &Handler{
		starter: starter, limiter: limiter, logger: logger, metrics: metrics,
		serverCtx: serverCtx, fatal: fatal, origins: origins,
	}, nil
}

func (handler *Handler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/v1/signal" || request.URL.EscapedPath() != "/v1/signal" {
		http.NotFound(response, request)
		return
	}
	if request.Method != http.MethodGet {
		response.Header().Set("Allow", http.MethodGet)
		response.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	deviceID, ok := exactDeviceID(request.URL)
	if !ok {
		http.Error(response, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !handler.originAllowed(request.Header) {
		http.Error(response, "forbidden", http.StatusForbidden)
		return
	}
	remote, err := sourceAddress(request)
	if err != nil {
		http.Error(response, "unauthorized", http.StatusUnauthorized)
		return
	}
	allowed, retry, err := handler.limiter.AllowSource(request.Context(), remote, time.Now())
	if err != nil || !allowed {
		seconds := int(math.Ceil(retry.Seconds()))
		if seconds < 1 {
			seconds = 1
		}
		response.Header().Set("Retry-After", strconv.Itoa(seconds))
		handler.metrics.SignalingRateLimited()
		http.Error(response, "rate limited", http.StatusTooManyRequests)
		return
	}
	release, acquired, err := handler.limiter.AcquirePending(request.Context())
	if err != nil || !acquired {
		response.Header().Set("Retry-After", "1")
		handler.metrics.SignalingRateLimited()
		http.Error(response, "rate limited", http.StatusTooManyRequests)
		return
	}
	ws, err := websocket.Accept(response, request, &websocket.AcceptOptions{
		InsecureSkipVerify: true, CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		release()
		return
	}
	connection, err := NewConnection(ws, release)
	if err != nil {
		release()
		_ = ws.CloseNow()
		return
	}
	sessionCtx, cancel := context.WithCancelCause(handler.serverCtx)
	defer cancel(nil)
	// The upgraded connection is owned by the server tree, not by the completed HTTP request.
	//nolint:contextcheck // request cancellation must not replace the explicit server-owned session lifetime
	_ = handler.starter.Serve(sessionCtx, session.StartRequest{
		Connection: connection, DeviceID: deviceID, RemoteAddress: remote,
	})
}

func exactDeviceID(value *url.URL) (string, bool) {
	query, err := url.ParseQuery(value.RawQuery)
	if err != nil || len(query) != 1 {
		return "", false
	}
	values, ok := query["device_id"]
	if !ok || len(values) != 1 || !homelinkv1.IsCanonicalUUIDv4(values[0]) {
		return "", false
	}
	if value.RawQuery != "device_id="+values[0] {
		return "", false
	}
	return values[0], true
}

func (handler *Handler) originAllowed(header http.Header) bool {
	values, present := header["Origin"]
	if !present {
		return true
	}
	if len(values) != 1 || values[0] == "" || strings.Contains(values[0], ",") {
		return false
	}
	normalized, err := normalizeOrigin(values[0])
	if err != nil {
		return false
	}
	_, ok := handler.origins[normalized]
	return ok
}

func normalizeOrigin(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" && parsed.Path != "/" {
		return "", errors.New("invalid Origin")
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return "", errors.New("invalid Origin host")
	}
	port := parsed.Port()
	if port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host, nil
}

func sourceAddress(request *http.Request) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		return netip.Addr{}, errors.New("invalid remote address")
	}
	direct, err := netip.ParseAddr(host)
	if err != nil || direct.Zone() != "" {
		return netip.Addr{}, errors.New("invalid remote address")
	}
	direct = direct.Unmap()
	if !direct.IsLoopback() {
		return direct, nil
	}
	values := request.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return direct, nil
	}
	if len(values) != 1 || strings.Contains(values[0], ",") {
		return netip.Addr{}, errors.New("invalid forwarded address")
	}
	forwarded, err := netip.ParseAddr(values[0])
	if err != nil || forwarded.Zone() != "" {
		return netip.Addr{}, errors.New("invalid forwarded address")
	}
	return forwarded.Unmap(), nil
}

var _ SessionStarter = (*session.Service)(nil)
