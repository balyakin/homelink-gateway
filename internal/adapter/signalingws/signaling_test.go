package signalingws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/balyakin/homelink-gateway/internal/application/session"
	platformmetrics "github.com/balyakin/homelink-gateway/internal/platform/metrics"
	platformratelimit "github.com/balyakin/homelink-gateway/internal/platform/ratelimit"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

const signalSessionID = "550e8400-e29b-41d4-a716-446655440000"
const signalDeviceID = "c8886cc5-6f32-493e-88f4-6649ead8c0de"

type fixedClock struct{ now time.Time }

func (clock fixedClock) Now() time.Time { return clock.now }

func signalKey() [32]byte {
	var key [32]byte
	for index := range key {
		key[index] = byte(index + 1)
	}
	return key
}
func testEnvelope(t *testing.T, kind homelinkv1.SignalType, sequence uint64, timestamp time.Time, payload any) homelinkv1.Envelope {
	t.Helper()
	body, _ := json.Marshal(payload)
	envelope := makeEnvelope(kind, signalSessionID, body, sequence, timestamp)
	mac, err := homelinkv1.SignEnvelope(envelope, signalKey())
	if err != nil {
		t.Fatal(err)
	}
	envelope.MACB64U = mac
	return envelope
}

func TestVerifierCommitReplayAndPayload(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	hello := homelinkv1.Hello{ClientName: "iOS", ClientVersion: "1.0.0", DeviceID: signalDeviceID, ProtocolVersions: []uint16{1}, Capabilities: []string{"ipv4", "ipv6-capture", "trickle-ice"}}
	verifier := NewVerifier()
	envelope := testEnvelope(t, homelinkv1.SignalClientHello, 1, now, hello)
	verified, err := verifier.Verify(context.Background(), envelope, signalKey(), now)
	if err != nil {
		t.Fatal(err)
	}
	var decoded homelinkv1.Hello
	if err := verified.DecodePayload(&decoded); err != nil || decoded.DeviceID != signalDeviceID {
		t.Fatalf("DecodePayload=%+v,%v", decoded, err)
	}
	if err := verified.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := verified.Commit(); !errors.Is(err, ErrCommitAlreadyCalled) {
		t.Fatalf("second commit=%v", err)
	}
	if _, err := verifier.Verify(context.Background(), envelope, signalKey(), now); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay=%v", err)
	}
	second := testEnvelope(t, homelinkv1.SignalClientClose, 2, now, homelinkv1.EmptyPayload{})
	firstVerified, _ := verifier.Verify(context.Background(), second, signalKey(), now)
	third := testEnvelope(t, homelinkv1.SignalClientClose, 3, now, homelinkv1.EmptyPayload{})
	thirdVerified, _ := verifier.Verify(context.Background(), third, signalKey(), now)
	if err := thirdVerified.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := firstVerified.Commit(); !errors.Is(err, ErrStaleCommit) {
		t.Fatalf("stale=%v", err)
	}
	badMAC := third
	badMAC.MACB64U = strings.Repeat("A", 43)
	if _, err := NewVerifier().Verify(context.Background(), badMAC, signalKey(), now); err == nil {
		t.Fatal("bad MAC accepted")
	}
	outside := testEnvelope(t, homelinkv1.SignalClientClose, 1, now.Add(121*time.Second), homelinkv1.EmptyPayload{})
	if _, err := NewVerifier().Verify(context.Background(), outside, signalKey(), now); !errors.Is(err, ErrTimestampWindow) {
		t.Fatalf("outside=%v", err)
	}
	unknown := testEnvelope(t, homelinkv1.SignalType("c.unknown"), 1, now, homelinkv1.EmptyPayload{})
	value, _ := NewVerifier().Verify(context.Background(), unknown, signalKey(), now)
	var target struct{}
	if err := value.DecodePayload(&target); err == nil {
		t.Fatal("unknown type decoded")
	}
	if err := value.DecodePayload(nil); err == nil {
		t.Fatal("nil target accepted")
	}
	canceled, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("stop")
	cancel(cause)
	if _, err := NewVerifier().Verify(canceled, envelope, signalKey(), now); !errors.Is(err, cause) {
		t.Fatalf("canceled=%v", err)
	}
}

func websocketPair(t *testing.T) (*websocket.Conn, *websocket.Conn, func()) {
	t.Helper()
	accepted := make(chan *websocket.Conn, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		accepted <- connection
		<-release
	}))
	client, response, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if response != nil && response.Body != nil {
		if closeErr := response.Body.Close(); closeErr != nil {
			server.Close()
			t.Fatal(closeErr)
		}
	}
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	serverConnection := <-accepted
	cleanup := func() { _ = client.CloseNow(); _ = serverConnection.CloseNow(); close(release); server.Close() }
	return serverConnection, client, cleanup
}

func TestWriterAndConnectionRoundTrip(t *testing.T) {
	serverConnection, client, cleanup := websocketPair(t)
	defer cleanup()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := NewWriter(nil, signalKey(), signalSessionID, fixedClock{now}); err == nil {
		t.Fatal("nil connection accepted")
	}
	writer, err := NewWriter(serverConnection, signalKey(), signalSessionID, fixedClock{now})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Send(context.Background(), homelinkv1.SignalServerICEComplete, homelinkv1.EmptyPayload{}); err != nil {
		t.Fatal(err)
	}
	kind, data, err := client.Read(context.Background())
	if err != nil || kind != websocket.MessageText {
		t.Fatalf("Read=%v,%v", kind, err)
	}
	var envelope homelinkv1.Envelope
	if err := homelinkv1.StrictDecode(data, homelinkv1.EnvelopeShape, &envelope); err != nil || envelope.Sequence != 1 {
		t.Fatalf("envelope=%+v,%v", envelope, err)
	}
	writer.nextSeq = ^uint64(0)
	if err := writer.Send(context.Background(), homelinkv1.SignalServerICEComplete, homelinkv1.EmptyPayload{}); err != nil {
		t.Fatal(err)
	}
	_, _, _ = client.Read(context.Background())
	if err := writer.Send(context.Background(), homelinkv1.SignalServerICEComplete, homelinkv1.EmptyPayload{}); !errors.Is(err, ErrSequenceExhausted) {
		t.Fatalf("exhausted=%v", err)
	}
	if err := writer.Send(context.Background(), homelinkv1.SignalClientClose, homelinkv1.EmptyPayload{}); err == nil {
		t.Fatal("client type sent")
	}

	serverConnection2, client2, cleanup2 := websocketPair(t)
	defer cleanup2()
	released := 0
	connection, err := NewConnection(serverConnection2, func() { released++ })
	if err != nil {
		t.Fatal(err)
	}
	if err := connection.Send(context.Background(), homelinkv1.SignalServerICEComplete, homelinkv1.EmptyPayload{}); !errors.Is(err, ErrConnectionNotBound) {
		t.Fatalf("prebind send=%v", err)
	}
	if err := connection.BindAuthenticated(context.Background(), signalSessionID, signalKey()); err != nil || released != 1 {
		t.Fatalf("Bind=%v released=%d", err, released)
	}
	if err := connection.BindAuthenticated(context.Background(), signalSessionID, signalKey()); !errors.Is(err, ErrConnectionAlreadyBound) {
		t.Fatalf("rebind=%v", err)
	}
	incoming := testEnvelope(t, homelinkv1.SignalClientClose, 1, time.Now(), homelinkv1.EmptyPayload{})
	encoded, _ := json.Marshal(incoming)
	if err := client2.Write(context.Background(), websocket.MessageText, encoded); err != nil {
		t.Fatal(err)
	}
	got, err := connection.ReceiveEnvelope(context.Background())
	if err != nil || got.Sequence != 1 {
		t.Fatalf("ReceiveEnvelope=%+v,%v", got, err)
	}
	if err := connection.CloseNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	connection.markClosed()
}

type starterFake struct {
	mutex   sync.Mutex
	calls   int
	request session.StartRequest
}

func (starter *starterFake) Serve(ctx context.Context, request session.StartRequest) error {
	starter.mutex.Lock()
	starter.calls++
	starter.request = request
	starter.mutex.Unlock()
	return request.Connection.CloseNow(ctx)
}
func (starter *starterFake) snapshot() (int, session.StartRequest) {
	starter.mutex.Lock()
	defer starter.mutex.Unlock()
	return starter.calls, starter.request
}

type fatalFake struct{ err error }

func (fatal *fatalFake) Fail(err error) { fatal.err = err }

type loggerFake struct{}

func (*loggerFake) Operation(context.Context, string, string) {}

func newHandlerForTest(t *testing.T, origins []string) (*Handler, *starterFake, *platformratelimit.Limiter) {
	t.Helper()
	starter := &starterFake{}
	limiter := platformratelimit.New(nil)
	handler, err := NewHandler(starter, limiter, &loggerFake{}, &platformmetrics.Counters{}, context.Background(), &fatalFake{}, origins)
	if err != nil {
		t.Fatal(err)
	}
	return handler, starter, limiter
}

func TestHandlerHTTPPolicyAndUpgrade(t *testing.T) {
	handler, starter, limiter := newHandlerForTest(t, []string{"https://app.example"})
	request := func(method, target string, headers map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(context.Background(), method, target, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		for key, value := range headers {
			r.Header.Set(key, value)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if got := request(http.MethodPost, "http://local/v1/signal?device_id="+signalDeviceID, nil); got.Code != http.StatusMethodNotAllowed || got.Header().Get("Allow") != "GET" {
		t.Fatalf("method=%d", got.Code)
	}
	if got := request(http.MethodGet, "http://local/other", nil); got.Code != http.StatusNotFound {
		t.Fatalf("path=%d", got.Code)
	}
	if got := request(http.MethodGet, "http://local/v1/%73ignal?device_id="+signalDeviceID, nil); got.Code != http.StatusNotFound {
		t.Fatalf("encoded path=%d", got.Code)
	}
	if got := request(http.MethodGet, "http://local/v1/signal", nil); got.Code != http.StatusUnauthorized {
		t.Fatalf("uuid=%d", got.Code)
	}
	if got := request(http.MethodGet, "http://local/v1/signal?device_id="+signalDeviceID, map[string]string{"Origin": ""}); got.Code != http.StatusForbidden {
		t.Fatalf("empty origin=%d", got.Code)
	}
	if got := request(http.MethodGet, "http://local/v1/signal?device_id="+signalDeviceID, map[string]string{"Origin": "https://evil.example"}); got.Code != http.StatusForbidden {
		t.Fatalf("origin=%d", got.Code)
	}
	if got := request(http.MethodGet, "http://local/v1/signal?device_id="+signalDeviceID, map[string]string{"Origin": "https://app.example"}); got.Code != http.StatusUpgradeRequired {
		t.Fatalf("non-upgrade=%d", got.Code)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	url := "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/signal?device_id=" + signalDeviceID
	client, response, err := websocket.Dial(context.Background(), url, nil)
	if response != nil && response.Body != nil {
		if closeErr := response.Body.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = client.CloseNow()
	deadline := time.Now().Add(time.Second)
	calls, startedRequest := starter.snapshot()
	for calls == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		calls, startedRequest = starter.snapshot()
	}
	if calls != 1 || startedRequest.DeviceID != signalDeviceID {
		t.Fatalf("starter=%d request=%+v", calls, startedRequest)
	}
	for index := 0; index < 5; index++ {
		_, _, _ = limiter.AllowSource(context.Background(), netip.MustParseAddr("10.0.0.1"), time.Now())
	}
	if got := request(http.MethodGet, "http://local/v1/signal?device_id="+signalDeviceID, map[string]string{"X-Forwarded-For": "10.0.0.1"}); got.Code != http.StatusTooManyRequests {
		t.Fatalf("rate=%d", got.Code)
	}
}

func TestConnectionRejectsNonEnvelopeMessagesAndCloses(t *testing.T) {
	serverConnection, client, cleanup := websocketPair(t)
	defer cleanup()
	connection, err := NewConnection(serverConnection, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Write(context.Background(), websocket.MessageBinary, []byte("binary")); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.ReceiveEnvelope(context.Background()); !errors.Is(err, homelinkv1.ErrInvalidEnvelope) {
		t.Fatalf("binary ReceiveEnvelope=%v", err)
	}

	serverConnection2, client2, cleanup2 := websocketPair(t)
	defer cleanup2()
	connection2, err := NewConnection(serverConnection2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := client2.Write(context.Background(), websocket.MessageText, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if _, err := connection2.ReceiveEnvelope(context.Background()); err == nil {
		t.Fatal("malformed envelope accepted")
	}

	serverConnection3, client3, cleanup3 := websocketPair(t)
	defer cleanup3()
	connection3, err := NewConnection(serverConnection3, nil)
	if err != nil {
		t.Fatal(err)
	}
	readDone := make(chan struct{})
	go func() {
		_, _, _ = client3.Read(context.Background())
		close(readDone)
	}()
	if err := connection3.Close(context.Background(), session.CloseNormal); err != nil {
		t.Fatal(err)
	}
	<-readDone
	if err := connection3.Send(context.Background(), homelinkv1.SignalServerICEComplete, homelinkv1.EmptyPayload{}); !errors.Is(err, ErrConnectionNotBound) {
		t.Fatalf("send after close=%v", err)
	}
}

func TestIncomingShapes(t *testing.T) {
	for _, messageType := range []homelinkv1.SignalType{
		homelinkv1.SignalClientHello,
		homelinkv1.SignalClientOffer,
		homelinkv1.SignalClientICE,
		homelinkv1.SignalClientICEComplete,
		homelinkv1.SignalClientClose,
	} {
		if _, ok := incomingShape(messageType); !ok {
			t.Fatalf("missing shape for %s", messageType)
		}
	}
}

func TestOriginSourceAndConstructorGuards(t *testing.T) {
	if _, err := sourceAddress(&http.Request{RemoteAddr: "bad"}); err == nil {
		t.Fatal("bad remote accepted")
	}
	r := &http.Request{RemoteAddr: "127.0.0.1:1", Header: http.Header{"X-Forwarded-For": []string{"8.8.8.8, 1.1.1.1"}}}
	if _, err := sourceAddress(r); err == nil {
		t.Fatal("comma XFF accepted")
	}
	r.Header.Set("X-Forwarded-For", "::ffff:8.8.8.8")
	address, err := sourceAddress(r)
	if err != nil || address.String() != "8.8.8.8" {
		t.Fatalf("source=%v,%v", address, err)
	}
	for _, raw := range []string{"https://example.com", "https://example.com/", "https://example.com:8443"} {
		if _, err := normalizeOrigin(raw); err != nil {
			t.Fatalf("origin %s=%v", raw, err)
		}
	}
	for _, raw := range []string{"", "http://example.com", "https://u@example.com", "https://example.com/path"} {
		if _, err := normalizeOrigin(raw); err == nil {
			t.Fatalf("origin %s accepted", raw)
		}
	}
	if _, err := NewConnection(nil, nil); err == nil {
		t.Fatal("nil connection accepted")
	}
	if _, err := NewHandler(nil, platformratelimit.New(nil), &loggerFake{}, &platformmetrics.Counters{}, context.Background(), &fatalFake{}, nil); err == nil {
		t.Fatal("nil starter accepted")
	}
	if _, err := NewHandler(&starterFake{}, platformratelimit.New(nil), &loggerFake{}, &platformmetrics.Counters{}, context.Background(), &fatalFake{}, []string{"*"}); err == nil {
		t.Fatal("bad allowlist accepted")
	}
	query := &url.URL{RawQuery: "device_id=" + signalDeviceID + "&x=1"}
	if _, ok := exactDeviceID(query); ok {
		t.Fatal("extra query accepted")
	}
	query = &url.URL{RawQuery: "device_id=%63" + signalDeviceID[1:]}
	if _, ok := exactDeviceID(query); ok {
		t.Fatal("percent-encoded canonical query accepted")
	}
}
