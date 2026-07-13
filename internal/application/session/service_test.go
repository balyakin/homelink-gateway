package session

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/balyakin/homelink-gateway/internal/domain/device"
	sessiondomain "github.com/balyakin/homelink-gateway/internal/domain/session"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

const testSessionID = "550e8400-e29b-41d4-a716-446655440000"
const testDeviceID = "c8886cc5-6f32-493e-88f4-6649ead8c0de"

func sessionRecord() device.Record {
	var psk [32]byte
	for index := range psk {
		psk[index] = byte(index + 1)
	}
	return device.Record{DeviceID: testDeviceID, DisplayName: "Phone", ClientIPv4: netip.MustParseAddr("10.73.0.2"), ClientIPv6: netip.MustParseAddr("fd73:686f:6d65::2"), PSK: psk, Enabled: true, CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

type fakeStore struct {
	record                device.Record
	found                 bool
	lookupErr, currentErr error
	lookupDeadline        time.Time
}

func (store *fakeStore) Lookup(ctx context.Context, _ string) (device.Record, bool, error) {
	store.lookupDeadline, _ = ctx.Deadline()
	return store.record, store.found, store.lookupErr
}
func (store *fakeStore) WithCurrent(_ context.Context, _ string, read func(device.Record) error) error {
	if store.currentErr != nil {
		return store.currentErr
	}
	return read(store.record)
}

type fakeRegistry struct {
	reserveErr, promoteErr error
	reservation            Reservation
	detached               int
	promoted               bool
}

func (registry *fakeRegistry) Reserve(_ context.Context, request ReservationRequest) (Reservation, error) {
	if registry.reserveErr != nil {
		return Reservation{}, registry.reserveErr
	}
	registry.reservation = Reservation{Token: 1, DeviceID: request.DeviceID, ClientIPv4: request.ClientIPv4, ClientIPv6: request.ClientIPv6}
	return registry.reservation, nil
}
func (registry *fakeRegistry) Promote(context.Context, Reservation, chan<- []byte) error {
	registry.promoted = registry.promoteErr == nil
	return registry.promoteErr
}
func (registry *fakeRegistry) Detach(context.Context, Reservation) error {
	registry.detached++
	return nil
}

type fakeLimiter struct {
	allowed bool
	retry   time.Duration
	err     error
}

func (limiter *fakeLimiter) Allow(context.Context, string, time.Time) (bool, time.Duration, error) {
	return limiter.allowed, limiter.retry, limiter.err
}

type fakeFatal struct{}

func (*fakeFatal) Fail(error) {}

type fakeMetrics struct{}

func (*fakeMetrics) SessionStarted()                             {}
func (*fakeMetrics) SessionClosed(sessiondomain.CloseReason)     {}
func (*fakeMetrics) PacketToTUN()                                {}
func (*fakeMetrics) PacketToClient()                             {}
func (*fakeMetrics) DropToTUNQueue()                             {}
func (*fakeMetrics) ProtocolRejected(sessiondomain.RejectReason) {}

type fakeLogger struct{}

func (*fakeLogger) StateChanged(context.Context, string, sessiondomain.State)            {}
func (*fakeLogger) SecurityRejected(context.Context, string, sessiondomain.RejectReason) {}
func (*fakeLogger) OperationFailed(context.Context, string, sessiondomain.ErrorKind)     {}

type captureMetrics struct {
	fakeMetrics
	reasons []sessiondomain.RejectReason
}

func (metrics *captureMetrics) ProtocolRejected(reason sessiondomain.RejectReason) {
	metrics.reasons = append(metrics.reasons, reason)
}

type captureLogger struct {
	fakeLogger
	reasons []sessiondomain.RejectReason
}

func (logger *captureLogger) SecurityRejected(
	_ context.Context,
	_ string,
	reason sessiondomain.RejectReason,
) {
	logger.reasons = append(logger.reasons, reason)
}

type fakeSignal struct {
	mutex      sync.Mutex
	envelopes  []homelinkv1.Envelope
	sent       []homelinkv1.SignalType
	bound      bool
	closed     bool
	closeNow   bool
	closeCode  CloseCode
	sendErr    error
	receiveErr error
	bindErr    error
}

func (signal *fakeSignal) ReceiveEnvelope(ctx context.Context) (homelinkv1.Envelope, error) {
	if signal.receiveErr != nil {
		return homelinkv1.Envelope{}, signal.receiveErr
	}
	signal.mutex.Lock()
	if len(signal.envelopes) > 0 {
		value := signal.envelopes[0]
		signal.envelopes = signal.envelopes[1:]
		signal.mutex.Unlock()
		return value, nil
	}
	signal.mutex.Unlock()
	<-ctx.Done()
	return homelinkv1.Envelope{}, context.Cause(ctx)
}
func (signal *fakeSignal) BindAuthenticated(context.Context, string, [32]byte) error {
	signal.bound = true
	return signal.bindErr
}
func (signal *fakeSignal) Send(_ context.Context, kind homelinkv1.SignalType, _ homelinkv1.OutgoingPayload) error {
	signal.mutex.Lock()
	signal.sent = append(signal.sent, kind)
	signal.mutex.Unlock()
	return signal.sendErr
}
func (signal *fakeSignal) Close(_ context.Context, code CloseCode) error {
	signal.closed = true
	signal.closeCode = code
	return nil
}
func (signal *fakeSignal) CloseNow(context.Context) error {
	signal.closed = true
	signal.closeNow = true
	return nil
}

type fakeControl struct {
	psk        [32]byte
	responses  chan []byte
	closed     bool
	sendCount  int
	failSendAt int
}

func newFakeControl(psk [32]byte) *fakeControl {
	return &fakeControl{psk: psk, responses: make(chan []byte, 2)}
}
func (control *fakeControl) ReceiveText(ctx context.Context) ([]byte, error) {
	select {
	case value := <-control.responses:
		return value, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}
func (control *fakeControl) SendText(_ context.Context, payload []byte) error {
	control.sendCount++
	if control.failSendAt == control.sendCount {
		return errors.New("send failure")
	}
	var header struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(payload, &header)
	switch header.Type {
	case "challenge":
		var challenge homelinkv1.ControlChallenge
		_ = json.Unmarshal(payload, &challenge)
		clientNonce := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))
		proof, _ := homelinkv1.MakeControlProof("client", challenge.SessionID, challenge.ServerNonceB64U, clientNonce, challenge.SessionTagHex, control.psk)
		encoded, _ := json.Marshal(homelinkv1.ControlAuthenticate{Version: 1, Type: "authenticate", SessionID: challenge.SessionID, ClientNonceB64U: clientNonce, ProofB64U: proof})
		control.responses <- encoded
	case "authenticated":
		encoded, _ := json.Marshal(homelinkv1.ControlClientDisconnect{Version: 1, Type: "disconnect", Code: "CLIENT_REQUEST"})
		control.responses <- encoded
	}
	return nil
}
func (control *fakeControl) Close(context.Context) error { control.closed = true; return nil }

type fakeIP struct{}

func (*fakeIP) ReceiveBinary(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, context.Cause(ctx)
}
func (*fakeIP) SendBinary(context.Context, []byte) error  { return nil }
func (*fakeIP) BufferedAmount() uint64                    { return 0 }
func (*fakeIP) WaitBufferedLow(ctx context.Context) error { <-ctx.Done(); return context.Cause(ctx) }
func (*fakeIP) Close(context.Context) error               { return nil }
func (*fakeIP) MarkClientProofValid()                     {}

type fakePeer struct {
	control         *fakeControl
	localOnce       bool
	localEvents     []ICEEvent
	lifecycleEvents []PeerEvent
	lifecycleErr    error
	closed          bool
	applyErr        error
}

func (peer *fakePeer) ApplyOffer(context.Context, homelinkv1.SessionDescription) (homelinkv1.SessionDescription, error) {
	if peer.applyErr != nil {
		return homelinkv1.SessionDescription{}, peer.applyErr
	}
	return homelinkv1.SessionDescription{Type: "answer", SDP: "answer"}, nil
}
func (*fakePeer) AddRemoteCandidate(context.Context, homelinkv1.ICECandidate) error { return nil }
func (*fakePeer) CompleteRemoteICE(context.Context) error                           { return nil }
func (peer *fakePeer) NextLocalICE(ctx context.Context) (ICEEvent, error) {
	if len(peer.localEvents) > 0 {
		event := peer.localEvents[0]
		peer.localEvents = peer.localEvents[1:]
		return event, nil
	}
	if !peer.localOnce {
		peer.localOnce = true
		return ICEEvent{Kind: ICEEventComplete}, nil
	}
	<-ctx.Done()
	return ICEEvent{}, context.Cause(ctx)
}
func (peer *fakePeer) NextLifecycleEvent(ctx context.Context) (PeerEvent, error) {
	if peer.lifecycleErr != nil {
		return PeerEvent{}, peer.lifecycleErr
	}
	if len(peer.lifecycleEvents) > 0 {
		event := peer.lifecycleEvents[0]
		peer.lifecycleEvents = peer.lifecycleEvents[1:]
		return event, nil
	}
	<-ctx.Done()
	return PeerEvent{}, context.Cause(ctx)
}

func TestSessionWorkersAndErrorMappings(t *testing.T) {
	record := sessionRecord()
	makeRun := func(signal *fakeSignal, peer *fakePeer) *sessionRun {
		service := newTestService(t, &fakeStore{record: record, found: true}, &fakeRegistry{}, &fakeLimiter{allowed: true}, &fakePeerFactory{peer: peer})
		ctx, cancel := context.WithCancelCause(context.Background())
		return &sessionRun{service: service, ctx: ctx, cancel: cancel, request: StartRequest{Connection: signal, DeviceID: record.DeviceID, RemoteAddress: netip.MustParseAddr("8.8.8.8")}, runtime: service.runtime.Load(), state: sessiondomain.StateOfferReceived, record: record, psk: record.PSK, sessionID: testSessionID, lastSequence: 2, peer: peer, reservation: Reservation{Token: 1, DeviceID: record.DeviceID, ClientIPv4: record.ClientIPv4, ClientIPv6: record.ClientIPv6}}
	}
	mid := "0"
	index := uint16(0)
	candidate := homelinkv1.ICECandidate{Candidate: "candidate:1 1 udp 1 8.8.8.8 1234 typ host", SDPMid: &mid, SDPMLineIndex: &index}
	remoteSignal := &fakeSignal{envelopes: []homelinkv1.Envelope{
		signedEnvelope(t, homelinkv1.SignalClientICE, 3, candidate, record.PSK),
		signedEnvelope(t, homelinkv1.SignalClientICEComplete, 4, homelinkv1.EmptyPayload{}, record.PSK),
		signedEnvelope(t, homelinkv1.SignalClientClose, 5, homelinkv1.EmptyPayload{}, record.PSK),
	}}
	run := makeRun(remoteSignal, &fakePeer{})
	if err := run.receiveRemoteSignals(run.ctx); !errors.Is(err, errClientRequest) || run.lastSequence != 4 {
		t.Fatalf("receiveRemoteSignals()=%v seq=%d", err, run.lastSequence)
	}
	duplicate := &fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientICEComplete, 3, homelinkv1.EmptyPayload{}, record.PSK), signedEnvelope(t, homelinkv1.SignalClientICEComplete, 4, homelinkv1.EmptyPayload{}, record.PSK)}}
	if err := makeRun(duplicate, &fakePeer{}).receiveRemoteSignals(context.Background()); !errors.Is(err, sessiondomain.ErrDuplicateICECompletion) {
		t.Fatalf("duplicate completion=%v", err)
	}
	afterComplete := &fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientICEComplete, 3, homelinkv1.EmptyPayload{}, record.PSK), signedEnvelope(t, homelinkv1.SignalClientICE, 4, candidate, record.PSK)}}
	if err := makeRun(afterComplete, &fakePeer{}).receiveRemoteSignals(context.Background()); !errors.Is(err, sessiondomain.ErrICEAfterCompletion) {
		t.Fatalf("candidate after completion=%v", err)
	}
	localPeer := &fakePeer{localEvents: []ICEEvent{{Kind: ICEEventCandidate, Candidate: candidate}, {Kind: ICEEventComplete}}}
	localRun := makeRun(&fakeSignal{}, localPeer)
	if err := localRun.sendLocalICE(context.Background()); err != nil {
		t.Fatalf("sendLocalICE=%v", err)
	}
	gateSignal := &fakeSignal{}
	gateRun := makeRun(gateSignal, &fakePeer{localEvents: []ICEEvent{{Kind: ICEEventComplete}}})
	answerSent := make(chan struct{})
	gateDone := make(chan error, 1)
	go func() { gateDone <- gateRun.sendLocalICEAfterAnswer(gateRun.ctx, answerSent) }()
	select {
	case err := <-gateDone:
		t.Fatalf("local ICE writer crossed answer gate: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	gateSignal.mutex.Lock()
	sentBeforeAnswer := len(gateSignal.sent)
	gateSignal.mutex.Unlock()
	if sentBeforeAnswer != 0 {
		t.Fatalf("messages before answer = %d", sentBeforeAnswer)
	}
	close(answerSent)
	if err := <-gateDone; err != nil {
		t.Fatalf("gated local ICE = %v", err)
	}
	badLocal := makeRun(&fakeSignal{}, &fakePeer{localEvents: []ICEEvent{{Kind: 99}}})
	if err := badLocal.sendLocalICE(context.Background()); err == nil {
		t.Fatal("bad local ICE accepted")
	}
	badCompletion := makeRun(&fakeSignal{}, &fakePeer{localEvents: []ICEEvent{{Kind: ICEEventComplete, Candidate: candidate}}})
	if err := badCompletion.sendLocalICE(context.Background()); err == nil {
		t.Fatal("nonempty completion accepted")
	}

	control := newFakeControl(record.PSK)
	ping, _ := json.Marshal(homelinkv1.ControlPing{Version: 1, Type: "ping", ID: 7, SentAtMS: 11})
	disconnect, _ := json.Marshal(homelinkv1.ControlClientDisconnect{Version: 1, Type: "disconnect", Code: "CLIENT_REQUEST"})
	control.responses <- ping
	control.responses <- disconnect
	controlRun := makeRun(&fakeSignal{}, &fakePeer{control: control})
	controlRun.channels.Control = control
	if err := controlRun.controlLoop(context.Background()); !errors.Is(err, errClientRequest) {
		t.Fatalf("controlLoop=%v", err)
	}
	idleControl := newFakeControl(record.PSK)
	idleRun := makeRun(&fakeSignal{}, &fakePeer{control: idleControl})
	idleRun.channels.Control = idleControl
	idleRun.service.limits.ControlIdle = time.Millisecond
	if err := idleRun.controlLoop(context.Background()); !errors.Is(err, errIdleTimeout) {
		t.Fatalf("idle=%v", err)
	}

	lifecyclePeer := &fakePeer{lifecycleEvents: []PeerEvent{{Kind: PeerDisconnected}, {Kind: PeerConnected}, {Kind: PeerFailed}}}
	lifecycleRun := makeRun(&fakeSignal{}, lifecyclePeer)
	lifecycleRun.peer = lifecyclePeer
	lifecycleRun.active.Store(true)
	if err := lifecycleRun.runPeerLifecycle(context.Background()); err == nil {
		t.Fatal("terminal peer event accepted")
	}
	repeatedDisconnect := &fakePeer{lifecycleEvents: []PeerEvent{{Kind: PeerDisconnected}, {Kind: PeerDisconnected}, {Kind: PeerConnected}, {Kind: PeerClosed}}}
	repeatedRun := makeRun(&fakeSignal{}, repeatedDisconnect)
	repeatedRun.active.Store(true)
	if err := repeatedRun.runPeerLifecycle(context.Background()); err == nil {
		t.Fatal("repeated disconnect lifecycle accepted terminal event")
	}
	lifecycleError := makeRun(&fakeSignal{}, &fakePeer{lifecycleErr: errors.New("event read")})
	if err := lifecycleError.runPeerLifecycle(context.Background()); err == nil {
		t.Fatal("lifecycle read error ignored")
	}
	canceledCtx, cancelCanceled := context.WithCancelCause(context.Background())
	canceledCause := errors.New("owner canceled")
	cancelCanceled(canceledCause)
	if err := lifecycleError.runPeerLifecycle(canceledCtx); !errors.Is(err, canceledCause) {
		t.Fatalf("lifecycle cancellation = %v", err)
	}

	turnConfig := makeServerConfig(PeerConfig{ICETransportPolicy: "relay", ICEServers: []ICEServer{{URLs: []string{"turn:x"}, Username: "u", Credential: "p"}}})
	if turnConfig.ICEServers[0].Username == nil || turnConfig.ICEServers[0].Credential == nil {
		t.Fatal("TURN credentials omitted")
	}
}

func TestInitialHandshakeBudgetStartsBeforeDeviceLookup(t *testing.T) {
	stop := errors.New("stop after lookup")
	store := &fakeStore{lookupErr: stop}
	service := newTestService(t, store, &fakeRegistry{}, &fakeLimiter{allowed: true}, &fakePeerFactory{})
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	run := &sessionRun{
		service: service, ctx: ctx, cancel: cancel, runtime: service.runtime.Load(),
		request: StartRequest{Connection: &fakeSignal{}, DeviceID: testDeviceID, RemoteAddress: netip.MustParseAddr("8.8.8.8")},
	}
	started := time.Now()
	if err := run.execute(ctx); !errors.Is(err, stop) {
		t.Fatalf("execute() error = %v", err)
	}
	remaining := store.lookupDeadline.Sub(started)
	if remaining < 24*time.Second || remaining > 26*time.Second {
		t.Fatalf("lookup handshake deadline remaining = %v", remaining)
	}
}

func TestSessionCloseCauseIsFirstWriterWins(t *testing.T) {
	first, second := errors.New("first"), errors.New("second")
	run := &sessionRun{ctx: context.Background()}
	if got := run.recordCloseCause(first); !errors.Is(got, first) {
		t.Fatalf("first cause = %v", got)
	}
	if got := run.recordCloseCause(second); !errors.Is(got, first) {
		t.Fatalf("later cause replaced first = %v", got)
	}
	ctx, cancel := newSessionContext(context.Background())
	cancel(first)
	cancel(second)
	if got := context.Cause(ctx); !errors.Is(got, first) {
		t.Fatalf("later cancellation replaced first = %v", got)
	}
}

func TestEnvelopeAndPreActiveErrorBranches(t *testing.T) {
	record := sessionRecord()
	signal := &fakeSignal{}
	run := &sessionRun{request: StartRequest{Connection: signal}, signalAuthenticated: true, ctx: context.Background()}
	for _, cause := range []error{&homelinkv1.PublicError{Code: homelinkv1.ErrorBadSDP}, errClientRequest, homelinkv1.ErrInvalidJSON, errors.New("transport")} {
		run.wireSent, run.closed = false, false
		if err := run.handlePreActiveError(cause); err == nil {
			t.Fatalf("handlePreActiveError(%v)=nil", cause)
		}
	}
	invalidSignal := &fakeSignal{}
	invalidRun := &sessionRun{ctx: context.Background(), request: StartRequest{Connection: invalidSignal}}
	if err := invalidRun.sendPublicError(homelinkv1.ErrorCode("UNKNOWN"), nil, nil); err == nil {
		t.Fatal("unknown public error accepted")
	}
	if invalidRun.wireSent || invalidRun.closed || len(invalidSignal.sent) != 0 {
		t.Fatal("failed public-error construction was reported as sent")
	}
	envelope := signedEnvelope(t, homelinkv1.SignalClientHello, 1, homelinkv1.EmptyPayload{}, record.PSK)
	if err := validateEnvelopeAfterMAC(envelope, "", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	envelope.Sequence = 0
	if err := validateEnvelopeAfterMAC(envelope, "", 0, time.Now()); !errors.Is(err, homelinkv1.ErrInvalidEnvelope) {
		t.Fatal("zero sequence accepted")
	}
	envelope.Sequence = 1
	envelope.SessionID = "bad"
	if err := validateEnvelopeAfterMAC(envelope, "", 0, time.Now()); err == nil {
		t.Fatal("bad session accepted")
	}
	envelope.SessionID = testSessionID
	envelope.TimestampMS = time.Now().Add(time.Hour).UnixMilli()
	if err := validateEnvelopeAfterMAC(envelope, "", 0, time.Now()); !errors.Is(err, homelinkv1.ErrInvalidEnvelope) {
		t.Fatal("bad time accepted")
	}
}

func TestOutcomeClassificationAndPreActiveCancellation(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		cancel     error
		wantClose  sessiondomain.CloseReason
		wantReject sessiondomain.RejectReason
	}{
		{"shutdown", context.Canceled, ErrShutdown, sessiondomain.CloseShutdown, ""},
		{"revoked", context.Canceled, ErrDeviceRevoked, sessiondomain.CloseRevoked, ""},
		{"MAC", homelinkv1.ErrInvalidMAC, nil, sessiondomain.ClosePeerFailed, sessiondomain.RejectAuth},
		{"proof", &homelinkv1.PublicError{Code: homelinkv1.ErrorAuthenticationFailed}, nil,
			sessiondomain.ClosePeerFailed, sessiondomain.RejectAuth},
		{"payload", homelinkv1.ErrInvalidPayload, nil,
			sessiondomain.ClosePeerFailed, sessiondomain.RejectProtocol},
		{"public protocol", &homelinkv1.PublicError{Code: homelinkv1.ErrorProtocolViolation}, nil,
			sessiondomain.ClosePeerFailed, sessiondomain.RejectProtocol},
		{"transport", errors.New("transport"), nil, sessiondomain.ClosePeerFailed, ""},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			metrics := &captureMetrics{}
			logger := &captureLogger{}
			ctx, cancel := context.WithCancelCause(context.Background())
			if testCase.cancel != nil {
				cancel(testCase.cancel)
			}
			run := &sessionRun{
				service: &Service{metrics: metrics, logger: logger},
				ctx:     ctx, request: StartRequest{DeviceID: testDeviceID},
				closeReason: sessiondomain.ClosePeerFailed,
			}
			run.classifyOutcome(testCase.err)
			if run.closeReason != testCase.wantClose {
				t.Fatalf("close reason=%s", run.closeReason)
			}
			if testCase.wantReject == "" {
				if len(metrics.reasons) != 0 || len(logger.reasons) != 0 {
					t.Fatalf("unexpected rejection metrics=%v logs=%v", metrics.reasons, logger.reasons)
				}
			} else if len(metrics.reasons) != 1 || metrics.reasons[0] != testCase.wantReject ||
				len(logger.reasons) != 1 || logger.reasons[0] != testCase.wantReject {
				t.Fatalf("rejection metrics=%v logs=%v", metrics.reasons, logger.reasons)
			}
			cancel(nil)
		})
	}

	for _, cause := range []error{ErrDeviceRevoked, ErrShutdown} {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)
		signal := &fakeSignal{}
		run := &sessionRun{
			ctx: ctx, request: StartRequest{Connection: signal}, signalAuthenticated: true,
		}
		if err := run.handlePreActiveError(context.Canceled); !errors.Is(err, cause) {
			t.Fatalf("pre-active cancellation %v mapped to %v", cause, err)
		}
		if len(signal.sent) != 1 || signal.sent[0] != homelinkv1.SignalServerClose {
			t.Fatalf("pre-active cancellation signal=%v", signal.sent)
		}
	}
}

func TestPeerDisconnectDuringNegotiationFailsImmediately(t *testing.T) {
	run := &sessionRun{
		peer:        &fakePeer{lifecycleEvents: []PeerEvent{{Kind: PeerDisconnected}}},
		closeReason: sessiondomain.ClosePeerFailed,
	}
	if err := run.runPeerLifecycle(context.Background()); err == nil {
		t.Fatal("pre-active disconnect did not terminate negotiation")
	}
}

func TestAuthenticationAndNegotiationFailures(t *testing.T) {
	record := sessionRecord()
	baseRun := func(control *fakeControl, registry *fakeRegistry) *sessionRun {
		peer := &fakePeer{control: control}
		service := newTestService(t, &fakeStore{record: record, found: true}, registry, &fakeLimiter{allowed: true}, &fakePeerFactory{peer: peer})
		ctx, cancel := context.WithCancelCause(context.Background())
		return &sessionRun{service: service, ctx: ctx, cancel: cancel, request: StartRequest{Connection: &fakeSignal{}, DeviceID: record.DeviceID, RemoteAddress: netip.MustParseAddr("8.8.8.8")}, runtime: service.runtime.Load(), state: sessiondomain.StateChannelsOpen, record: record, psk: record.PSK, sessionID: testSessionID, reservation: Reservation{Token: 1, DeviceID: record.DeviceID, ClientIPv4: record.ClientIPv4, ClientIPv6: record.ClientIPv6}, channels: Channels{Control: control, IP: &fakeIP{}}, activeGate: make(chan struct{}), outbound: make(chan []byte, 256)}
	}
	for _, control := range []*fakeControl{{psk: record.PSK, responses: make(chan []byte, 2), failSendAt: 1}, {psk: record.PSK, responses: make(chan []byte, 2), failSendAt: 2}} {
		run := baseRun(control, &fakeRegistry{})
		if err := run.authenticateControl(context.Background()); err == nil {
			t.Fatal("control send failure accepted")
		}
		run.cancel(errors.New("done"))
	}
	badMessage := newFakeControl(record.PSK)
	badMessage.responses <- []byte(`{"v":1,"type":"authenticate"}`)
	run := baseRun(badMessage, &fakeRegistry{})
	if err := run.authenticateControl(context.Background()); err == nil {
		t.Fatal("bad authenticate accepted")
	}
	run.cancel(errors.New("done"))
	promoteFailure := baseRun(newFakeControl(record.PSK), &fakeRegistry{promoteErr: errors.New("promote")})
	if err := promoteFailure.authenticateControl(context.Background()); err == nil {
		t.Fatal("promote failure ignored")
	}
	promoteFailure.cancel(errors.New("done"))

	for _, payload := range [][]byte{[]byte(`not-json`), []byte(`{"v":1,"type":"unknown"}`), []byte(`{"v":1,"type":"ping","id":0,"sent_at_ms":1}`), []byte(`{"v":1,"type":"disconnect","code":"BAD"}`)} {
		control := newFakeControl(record.PSK)
		control.responses <- payload
		run := baseRun(control, &fakeRegistry{})
		run.service.limits.ControlIdle = time.Second
		if err := run.controlLoop(context.Background()); err == nil {
			t.Fatal("bad control accepted")
		}
		run.cancel(errors.New("done"))
	}

	helloState := func(signal *fakeSignal, peer *fakePeer, factoryErr error) *sessionRun {
		factory := &fakePeerFactory{peer: peer, err: factoryErr}
		service := newTestService(t, &fakeStore{record: record, found: true}, &fakeRegistry{}, &fakeLimiter{allowed: true}, factory)
		ctx, cancel := context.WithCancelCause(context.Background())
		return &sessionRun{service: service, ctx: ctx, cancel: cancel, request: StartRequest{Connection: signal, DeviceID: record.DeviceID, RemoteAddress: netip.MustParseAddr("8.8.8.8")}, runtime: service.runtime.Load(), state: sessiondomain.StateAdmissionReserved, record: record, psk: record.PSK, sessionID: testSessionID, lastSequence: 1, reservation: Reservation{Token: 1, DeviceID: record.DeviceID, ClientIPv4: record.ClientIPv4, ClientIPv6: record.ClientIPv6}}
	}
	offer := homelinkv1.SessionDescription{Type: "offer", SDP: "offer"}
	for _, testCase := range []struct {
		signal     *fakeSignal
		peer       *fakePeer
		factoryErr error
	}{
		{&fakeSignal{sendErr: errors.New("config send")}, &fakePeer{}, nil},
		{&fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientOffer, 2, homelinkv1.SessionDescription{Type: "answer", SDP: "x"}, record.PSK)}}, &fakePeer{}, nil},
		{&fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientOffer, 2, offer, record.PSK)}}, &fakePeer{}, errors.New("factory")},
		{&fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientOffer, 2, offer, record.PSK)}}, &fakePeer{applyErr: errors.New("apply")}, nil},
	} {
		run := helloState(testCase.signal, testCase.peer, testCase.factoryErr)
		if err := run.negotiateAndServe(context.Background()); err == nil {
			t.Fatal("negotiation failure ignored")
		}
		run.cancel(errors.New("done"))
	}
}

func TestServicePipelineFailureBranches(t *testing.T) {
	record := sessionRecord()
	validHello := homelinkv1.Hello{ClientName: "HomeLink iOS", ClientVersion: "1.0.0", DeviceID: record.DeviceID, ProtocolVersions: []uint16{1}, Capabilities: []string{"ipv4", "ipv6-capture", "trickle-ice"}}
	makeRequest := func(signal *fakeSignal, store *fakeStore, limiter *fakeLimiter) error {
		service := newTestService(t, store, &fakeRegistry{}, limiter, &fakePeerFactory{peer: &fakePeer{control: newFakeControl(record.PSK)}})
		return service.Serve(context.Background(), StartRequest{Connection: signal, DeviceID: record.DeviceID, RemoteAddress: netip.MustParseAddr("8.8.8.8")})
	}
	tests := []struct {
		signal  *fakeSignal
		store   *fakeStore
		limiter *fakeLimiter
	}{
		{&fakeSignal{receiveErr: errors.New("receive")}, &fakeStore{record: record, found: true}, &fakeLimiter{allowed: true}},
		{&fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientOffer, 1, homelinkv1.SessionDescription{Type: "offer", SDP: "x"}, record.PSK)}}, &fakeStore{record: record, found: true}, &fakeLimiter{allowed: true}},
		{&fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientHello, 1, homelinkv1.Hello{ClientName: "bad"}, record.PSK)}}, &fakeStore{record: record, found: true}, &fakeLimiter{allowed: true}},
		{&fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientHello, 1, validHello, record.PSK)}, bindErr: errors.New("bind")}, &fakeStore{record: record, found: true}, &fakeLimiter{allowed: true}},
		{&fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientHello, 1, validHello, record.PSK)}}, &fakeStore{record: record, found: true}, &fakeLimiter{allowed: true, err: errors.New("limiter")}},
		{&fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientHello, 1, validHello, record.PSK)}}, &fakeStore{record: record, found: true, currentErr: errors.New("current")}, &fakeLimiter{allowed: true}},
		{&fakeSignal{}, &fakeStore{lookupErr: errors.New("lookup")}, &fakeLimiter{allowed: true}},
	}
	for index, testCase := range tests {
		if err := makeRequest(testCase.signal, testCase.store, testCase.limiter); err == nil {
			t.Fatalf("failure case %d returned nil", index)
		}
	}
	changed := record
	changed.Enabled = false
	if err := makeRequest(&fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientHello, 1, validHello, record.PSK)}}, &fakeStore{record: changed, found: true}, &fakeLimiter{allowed: true}); err == nil {
		t.Fatal("disabled record accepted")
	}

	run := &sessionRun{state: sessiondomain.StateClosed, ctx: context.Background(), request: StartRequest{DeviceID: record.DeviceID}, service: newTestService(t, &fakeStore{}, &fakeRegistry{}, &fakeLimiter{}, &fakePeerFactory{})}
	if err := run.transition(sessiondomain.EventValidHello); err == nil {
		t.Fatal("invalid transition accepted")
	}
	bad := signedEnvelope(t, homelinkv1.SignalClientHello, 1, validHello, record.PSK)
	bad.MACB64U = strings.Repeat("A", 43)
	run.psk = record.PSK
	if err := run.verifyFollowing(bad); err == nil {
		t.Fatal("bad following MAC accepted")
	}
}

func TestWorkerLimitAndUnknownBranches(t *testing.T) {
	record := sessionRecord()
	service := newTestService(t, &fakeStore{record: record, found: true}, &fakeRegistry{}, &fakeLimiter{allowed: true}, &fakePeerFactory{})
	newRun := func(signal *fakeSignal, peer *fakePeer) *sessionRun {
		ctx, cancel := context.WithCancelCause(context.Background())
		return &sessionRun{service: service, ctx: ctx, cancel: cancel, request: StartRequest{Connection: signal, DeviceID: record.DeviceID}, runtime: service.runtime.Load(), psk: record.PSK, sessionID: testSessionID, lastSequence: 2, peer: peer}
	}
	unknown := &fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientOffer, 3, homelinkv1.SessionDescription{Type: "offer", SDP: "x"}, record.PSK)}}
	if err := newRun(unknown, &fakePeer{}).receiveRemoteSignals(context.Background()); !errors.Is(err, homelinkv1.ErrInvalidPayload) {
		t.Fatalf("unknown signal=%v", err)
	}
	badCandidate := &fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientICE, 3, homelinkv1.EmptyPayload{}, record.PSK)}}
	if err := newRun(badCandidate, &fakePeer{}).receiveRemoteSignals(context.Background()); err == nil {
		t.Fatal("invalid candidate accepted")
	}
	limitSignal := &fakeSignal{}
	lineIndex := uint16(0)
	for sequence := uint64(3); sequence < 132; sequence++ {
		limitSignal.envelopes = append(limitSignal.envelopes, signedEnvelope(t, homelinkv1.SignalClientICE, sequence, homelinkv1.ICECandidate{Candidate: "x", SDPMid: pointer("0"), SDPMLineIndex: &lineIndex}, record.PSK))
	}
	if err := newRun(limitSignal, &fakePeer{}).receiveRemoteSignals(context.Background()); !errors.Is(err, errRemoteICELimit) {
		t.Fatalf("remote limit=%v", err)
	}
	localEvents := make([]ICEEvent, 129)
	for index := range localEvents {
		localEvents[index] = ICEEvent{Kind: ICEEventCandidate, Candidate: homelinkv1.ICECandidate{Candidate: "x", SDPMid: pointer("0")}}
	}
	if err := newRun(&fakeSignal{}, &fakePeer{localEvents: localEvents}).sendLocalICE(context.Background()); err == nil {
		t.Fatal("local limit accepted")
	}
	lifecycle := &fakePeer{lifecycleEvents: []PeerEvent{{Kind: 99}}}
	if err := newRun(&fakeSignal{}, lifecycle).runPeerLifecycle(context.Background()); err == nil {
		t.Fatal("unknown lifecycle accepted")
	}
	control := newFakeControl(record.PSK)
	control.failSendAt = 1
	ping, _ := json.Marshal(homelinkv1.ControlPing{Version: 1, Type: "ping", ID: 1, SentAtMS: 1})
	control.responses <- ping
	run := newRun(&fakeSignal{}, &fakePeer{control: control})
	run.channels.Control = control
	run.service.limits.ControlIdle = time.Second
	if err := run.controlLoop(context.Background()); err == nil {
		t.Fatal("pong send failure ignored")
	}
}

func pointer(value string) *string { return &value }

func TestTeardownSendsPreActiveClose(t *testing.T) {
	record := sessionRecord()
	signal := &fakeSignal{}
	service := newTestService(t, &fakeStore{}, &fakeRegistry{}, &fakeLimiter{}, &fakePeerFactory{})
	ctx, cancel := context.WithCancelCause(context.Background())
	run := &sessionRun{service: service, ctx: ctx, cancel: cancel, request: StartRequest{Connection: signal, DeviceID: record.DeviceID}, state: sessiondomain.StateSignalAuthenticated, signalAuthenticated: true, psk: record.PSK}
	if err := run.teardown(context.Background(), errors.New("stop")); err != nil {
		t.Fatalf("teardown=%v", err)
	}
	if !signal.closed || len(signal.sent) != 1 || signal.sent[0] != homelinkv1.SignalServerClose {
		t.Fatalf("close=%v sent=%v", signal.closed, signal.sent)
	}
	if err := run.teardown(context.Background(), errors.New("later")); err != nil {
		t.Fatalf("repeated teardown=%v", err)
	}
	if len(signal.sent) != 1 {
		t.Fatalf("repeated teardown sent %d messages", len(signal.sent))
	}
}

func TestServiceRejectsBadInitialMACWithPolicyClose(t *testing.T) {
	record := sessionRecord()
	hello := homelinkv1.Hello{
		ClientName: "HomeLink iOS", ClientVersion: "1.0.0", DeviceID: record.DeviceID,
		ProtocolVersions: []uint16{1}, Capabilities: []string{"ipv4", "ipv6-capture", "trickle-ice"},
	}
	envelope := signedEnvelope(t, homelinkv1.SignalClientHello, 1, hello, record.PSK)
	envelope.MACB64U = strings.Repeat("A", 43)
	signal := &fakeSignal{envelopes: []homelinkv1.Envelope{envelope}}
	service := newTestService(
		t,
		&fakeStore{record: record, found: true},
		&fakeRegistry{},
		&fakeLimiter{allowed: true},
		&fakePeerFactory{},
	)

	err := service.Serve(context.Background(), StartRequest{
		Connection: signal, DeviceID: record.DeviceID, RemoteAddress: netip.MustParseAddr("8.8.8.8"),
	})

	if !errors.Is(err, homelinkv1.ErrInvalidMAC) {
		t.Fatalf("Serve() error = %v", err)
	}
	if signal.closeCode != ClosePolicyViolation || signal.closeNow || len(signal.sent) != 0 {
		t.Fatalf("close code=%d closeNow=%v sent=%v", signal.closeCode, signal.closeNow, signal.sent)
	}
}

func TestRemoteCloseRejectedAfterControlAuthentication(t *testing.T) {
	record := sessionRecord()
	signal := &fakeSignal{envelopes: []homelinkv1.Envelope{
		signedEnvelope(t, homelinkv1.SignalClientClose, 3, homelinkv1.EmptyPayload{}, record.PSK),
	}}
	run := &sessionRun{
		ctx: context.Background(), request: StartRequest{Connection: signal},
		psk: record.PSK, sessionID: testSessionID, lastSequence: 2,
	}
	run.controlAuthenticated.Store(true)

	if err := run.receiveRemoteSignals(context.Background()); !errors.Is(err, homelinkv1.ErrInvalidPayload) {
		t.Fatalf("receiveRemoteSignals() error = %v", err)
	}
}

func TestTeardownFallsBackToSignalingWhenControlClosed(t *testing.T) {
	record := sessionRecord()
	signal := &fakeSignal{}
	control := newFakeControl(record.PSK)
	service := newTestService(t, &fakeStore{}, &fakeRegistry{}, &fakeLimiter{}, &fakePeerFactory{})
	ctx, cancel := context.WithCancelCause(context.Background())
	run := &sessionRun{
		service: service, ctx: ctx, cancel: cancel,
		request: StartRequest{Connection: signal, DeviceID: record.DeviceID},
		state:   sessiondomain.StateActive, signalAuthenticated: true,
		channels: Channels{Control: control}, psk: record.PSK,
	}
	run.controlAuthenticated.Store(true)
	run.controlClosed.Store(true)

	if err := run.teardown(context.Background(), errors.New("control closed")); err != nil {
		t.Fatalf("teardown() error = %v", err)
	}
	if len(signal.sent) != 1 || signal.sent[0] != homelinkv1.SignalServerClose || control.sendCount != 0 {
		t.Fatalf("sent=%v control sends=%d", signal.sent, control.sendCount)
	}
}
func (peer *fakePeer) WaitChannels(context.Context) (Channels, error) {
	return Channels{Control: peer.control, IP: &fakeIP{}}, nil
}
func (peer *fakePeer) Close(context.Context) error { peer.closed = true; return nil }

type fakePeerFactory struct {
	peer  *fakePeer
	calls int
	err   error
}

func (factory *fakePeerFactory) Create(context.Context, PeerConfig) (Peer, error) {
	factory.calls++
	return factory.peer, factory.err
}

func signedEnvelope(t *testing.T, kind homelinkv1.SignalType, sequence uint64, payload any, psk [32]byte) homelinkv1.Envelope {
	t.Helper()
	body, _ := json.Marshal(payload)
	envelope := homelinkv1.Envelope{Version: 1, Type: string(kind), SessionID: testSessionID, Sequence: sequence, TimestampMS: time.Now().UnixMilli(), PayloadB64U: base64.RawURLEncoding.EncodeToString(body)}
	mac, err := homelinkv1.SignEnvelope(envelope, psk)
	if err != nil {
		t.Fatal(err)
	}
	envelope.MACB64U = mac
	return envelope
}

func newTestService(t *testing.T, store *fakeStore, registry *fakeRegistry, limiter *fakeLimiter, factory *fakePeerFactory) *Service {
	t.Helper()
	var dummy [32]byte
	dummy[0] = 9
	service, err := NewService(store, factory, registry, limiter, &fakeFatal{}, &fakeMetrics{}, &fakeLogger{}, dummy, Limits{InitialHandshake: 25 * time.Second, OfferTimeout: 10 * time.Second, ControlAuth: 5 * time.Second, ControlIdle: 30 * time.Second, Cleanup: 2 * time.Second, MaxRemoteICE: 128, MaxControlBytes: 8192, MaxIPFrameBytes: 1308})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Configure(RuntimeConfig{
		PeerConfig: PeerConfig{ICETransportPolicy: "all"}, DNSServers: []string{"9.9.9.9"},
		BypassIPv4: []string{"8.8.4.4"}, BypassIPv6: []string{},
	}); err != nil {
		t.Fatal(err)
	}
	return service
}

func TestServiceSuccessfulAuthenticationAndClientDisconnect(t *testing.T) {
	record := sessionRecord()
	control := newFakeControl(record.PSK)
	peer := &fakePeer{control: control}
	hello := homelinkv1.Hello{ClientName: "HomeLink iOS", ClientVersion: "1.0.0", DeviceID: record.DeviceID, ProtocolVersions: []uint16{1}, Capabilities: []string{"ipv4", "ipv6-capture", "trickle-ice"}}
	offer := homelinkv1.SessionDescription{Type: "offer", SDP: "offer"}
	signal := &fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientHello, 1, hello, record.PSK), signedEnvelope(t, homelinkv1.SignalClientOffer, 2, offer, record.PSK)}}
	registry := &fakeRegistry{}
	service := newTestService(t, &fakeStore{record: record, found: true}, registry, &fakeLimiter{allowed: true}, &fakePeerFactory{peer: peer})
	err := service.Serve(context.Background(), StartRequest{Connection: signal, DeviceID: record.DeviceID, RemoteAddress: netip.MustParseAddr("198.18.0.1")})
	if !errors.Is(err, errClientRequest) || !registry.promoted || registry.detached != 1 || !signal.bound || !signal.closed || !peer.closed {
		t.Fatalf("Serve() err=%v promoted=%v detached=%d", err, registry.promoted, registry.detached)
	}
}

func TestRuntimePreservesEmptyBypassArray(t *testing.T) {
	service := newTestService(
		t,
		&fakeStore{record: sessionRecord(), found: true},
		&fakeRegistry{},
		&fakeLimiter{allowed: true},
		&fakePeerFactory{},
	)
	if err := service.Configure(RuntimeConfig{
		PeerConfig: PeerConfig{ICETransportPolicy: "all"},
		DNSServers: []string{"9.9.9.9"}, BypassIPv4: []string{"8.8.8.8"}, BypassIPv6: []string{},
	}); err != nil {
		t.Fatal(err)
	}
	if service.runtime.Load().bypass6 == nil {
		t.Fatal("empty IPv6 bypass list became nil")
	}
}

func TestServiceRejectsBeforePeerAndMapsAdmission(t *testing.T) {
	record := sessionRecord()
	hello := homelinkv1.Hello{ClientName: "HomeLink iOS", ClientVersion: "1.0.0", DeviceID: record.DeviceID, ProtocolVersions: []uint16{1}, Capabilities: []string{"ipv4", "ipv6-capture", "trickle-ice"}}
	for _, testCase := range []struct {
		name       string
		found      bool
		limiter    *fakeLimiter
		reserveErr error
		wantPeer   int
	}{
		{"unknown", false, &fakeLimiter{allowed: true}, nil, 0}, {"limited", true, &fakeLimiter{allowed: false, retry: time.Second}, nil, 0},
		{"capacity", true, &fakeLimiter{allowed: true}, sessiondomain.ErrSessionCapacity, 0}, {"duplicate", true, &fakeLimiter{allowed: true}, sessiondomain.ErrDeviceAlreadyConnected, 0},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			signal := &fakeSignal{envelopes: []homelinkv1.Envelope{signedEnvelope(t, homelinkv1.SignalClientHello, 1, hello, record.PSK)}}
			factory := &fakePeerFactory{peer: &fakePeer{control: newFakeControl(record.PSK)}}
			service := newTestService(t, &fakeStore{record: record, found: testCase.found}, &fakeRegistry{reserveErr: testCase.reserveErr}, testCase.limiter, factory)
			_ = service.Serve(context.Background(), StartRequest{Connection: signal, DeviceID: record.DeviceID, RemoteAddress: netip.MustParseAddr("8.8.8.8")})
			if factory.calls != testCase.wantPeer || !signal.closed {
				t.Fatalf("peer calls=%d closed=%v", factory.calls, signal.closed)
			}
		})
	}
}

func TestServiceConstructorAndConfigureGuards(t *testing.T) {
	record := sessionRecord()
	store := &fakeStore{record: record, found: true}
	registry := &fakeRegistry{}
	limiter := &fakeLimiter{allowed: true}
	factory := &fakePeerFactory{}
	valid := Limits{InitialHandshake: 25 * time.Second, OfferTimeout: 10 * time.Second, ControlAuth: 5 * time.Second, ControlIdle: 30 * time.Second, Cleanup: 2 * time.Second, MaxRemoteICE: 128, MaxControlBytes: 8192, MaxIPFrameBytes: 1308}
	var key [32]byte
	key[0] = 1
	dependencies := []struct {
		store    DeviceStore
		factory  PeerFactory
		registry Registry
		limiter  DeviceLimiter
		fatal    FatalSink
		metrics  SessionMetrics
		logger   SessionLogger
		key      [32]byte
		limits   Limits
	}{
		{nil, factory, registry, limiter, &fakeFatal{}, &fakeMetrics{}, &fakeLogger{}, key, valid}, {store, nil, registry, limiter, &fakeFatal{}, &fakeMetrics{}, &fakeLogger{}, key, valid},
		{store, factory, nil, limiter, &fakeFatal{}, &fakeMetrics{}, &fakeLogger{}, key, valid}, {store, factory, registry, nil, &fakeFatal{}, &fakeMetrics{}, &fakeLogger{}, key, valid},
		{store, factory, registry, limiter, nil, &fakeMetrics{}, &fakeLogger{}, key, valid}, {store, factory, registry, limiter, &fakeFatal{}, nil, &fakeLogger{}, key, valid},
		{store, factory, registry, limiter, &fakeFatal{}, &fakeMetrics{}, nil, key, valid}, {store, factory, registry, limiter, &fakeFatal{}, &fakeMetrics{}, &fakeLogger{}, [32]byte{}, valid},
	}
	for _, value := range dependencies {
		if service, err := NewService(value.store, value.factory, value.registry, value.limiter, value.fatal, value.metrics, value.logger, value.key, value.limits); err == nil || service != nil {
			t.Fatal("NewService guard accepted invalid dependencies")
		}
	}
	valid.MaxRemoteICE = 1
	if _, err := NewService(store, factory, registry, limiter, &fakeFatal{}, &fakeMetrics{}, &fakeLogger{}, key, valid); err == nil {
		t.Fatal("invalid limits accepted")
	}
	service := newTestService(t, store, registry, limiter, factory)
	if err := service.Configure(RuntimeConfig{}); err == nil {
		t.Fatal("invalid runtime accepted")
	}
	if err := service.Configure(RuntimeConfig{PeerConfig: PeerConfig{ICETransportPolicy: "relay", ICEServers: []ICEServer{{URLs: []string{"turn:x"}, Username: "u", Credential: "p"}}}, DNSServers: []string{"9.9.9.9"}, BypassIPv4: []string{"8.8.8.8"}, BypassIPv6: []string{}}); err != nil {
		t.Fatal(err)
	}
	if err := service.Serve(context.Background(), StartRequest{}); err == nil {
		t.Fatal("invalid request accepted")
	}
}
