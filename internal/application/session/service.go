package session

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/balyakin/homelink-gateway/internal/domain/device"
	sessiondomain "github.com/balyakin/homelink-gateway/internal/domain/session"
	"github.com/balyakin/homelink-gateway/internal/worker"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

var (
	// ErrShutdown classifies owner-requested daemon shutdown for wire and metrics policy.
	ErrShutdown = errors.New("session shutdown")
	// ErrDeviceRevoked classifies record removal, disablement, or credential replacement.
	ErrDeviceRevoked = errors.New("session device revoked")
	// ErrCredentialChanged classifies replacement of the immutable TURN generation.
	ErrCredentialChanged = errors.New("session credential generation changed")
)

// RuntimeConfig is an immutable secret/network generation installed by bootstrap before Serve.
type RuntimeConfig struct {
	PeerConfig PeerConfig
	DNSServers []string
	BypassIPv4 []string
	BypassIPv6 []string
}

type runtimeConfig struct {
	peer                  PeerConfig
	dns, bypass4, bypass6 []string
}

// Service orchestrates one isolated HomeLink session per Serve call.
type Service struct {
	deviceStore   DeviceStore
	peerFactory   PeerFactory
	registry      Registry
	deviceLimiter DeviceLimiter
	fatalSink     FatalSink
	metrics       SessionMetrics
	logger        SessionLogger
	dummyPSK      [32]byte
	limits        Limits
	runtime       atomic.Pointer[runtimeConfig]
}

// NewService validates and composes the complete session orchestrator.
func NewService(
	deviceStore DeviceStore,
	peerFactory PeerFactory,
	registry Registry,
	deviceLimiter DeviceLimiter,
	fatalSink FatalSink,
	metrics SessionMetrics,
	logger SessionLogger,
	dummyPSK [32]byte,
	limits Limits,
) (*Service, error) {
	if deviceStore == nil {
		return nil, errors.New("device store is required")
	}
	if peerFactory == nil {
		return nil, errors.New("peer factory is required")
	}
	if registry == nil {
		return nil, errors.New("registry is required")
	}
	if deviceLimiter == nil {
		return nil, errors.New("device limiter is required")
	}
	if fatalSink == nil {
		return nil, errors.New("fatal sink is required")
	}
	if metrics == nil {
		return nil, errors.New("session metrics is required")
	}
	if logger == nil {
		return nil, errors.New("session logger is required")
	}
	if hmac.Equal(dummyPSK[:], make([]byte, 32)) {
		return nil, errors.New("dummy PSK must be nonzero")
	}
	if limits.InitialHandshake != 25*time.Second || limits.OfferTimeout != 10*time.Second ||
		limits.ControlAuth != 5*time.Second || limits.ControlIdle != 30*time.Second ||
		limits.Cleanup != 2*time.Second || limits.MaxRemoteICE != 128 ||
		limits.MaxControlBytes != 8192 || limits.MaxIPFrameBytes != 1308 {
		return nil, errors.New("session limits do not match HomeLink/1")
	}
	service := &Service{
		deviceStore: deviceStore, peerFactory: peerFactory, registry: registry,
		deviceLimiter: deviceLimiter, fatalSink: fatalSink, metrics: metrics,
		logger: logger, dummyPSK: dummyPSK, limits: limits,
	}
	return service, nil
}

// Configure atomically installs one defensively copied runtime generation.
func (service *Service) Configure(value RuntimeConfig) error {
	if err := ValidateRuntimeConfig(value); err != nil {
		return err
	}
	peer := PeerConfig{
		ICETransportPolicy: value.PeerConfig.ICETransportPolicy,
		ICEServers:         make([]ICEServer, len(value.PeerConfig.ICEServers)),
	}
	for index, server := range value.PeerConfig.ICEServers {
		peer.ICEServers[index] = ICEServer{
			URLs:     append([]string{}, server.URLs...),
			Username: server.Username, Credential: server.Credential,
		}
	}
	service.runtime.Store(&runtimeConfig{
		peer: peer, dns: append([]string{}, value.DNSServers...),
		bypass4: append([]string{}, value.BypassIPv4...),
		bypass6: append([]string{}, value.BypassIPv6...),
	})
	return nil
}

// ValidateRuntimeConfig checks a candidate without publishing it.
func ValidateRuntimeConfig(value RuntimeConfig) error {
	if value.PeerConfig.ICETransportPolicy != "all" && value.PeerConfig.ICETransportPolicy != "relay" ||
		len(value.PeerConfig.ICEServers) > 8 || len(value.DNSServers) < 1 || len(value.DNSServers) > 4 ||
		len(value.BypassIPv4) < 1 || len(value.BypassIPv4) > 8 || len(value.BypassIPv6) > 8 {
		return errors.New("invalid session runtime config")
	}
	return nil
}

type sessionRun struct {
	service              *Service
	ctx                  context.Context
	cancel               context.CancelCauseFunc
	request              StartRequest
	runtime              *runtimeConfig
	state                sessiondomain.State
	record               device.Record
	psk                  [32]byte
	sessionID            string
	lastSequence         uint64
	reservation          Reservation
	reserved             bool
	peer                 Peer
	channels             Channels
	signalAuthenticated  bool
	controlAuthenticated atomic.Bool
	controlClosed        atomic.Bool
	wireSent             bool
	closed               bool
	closeReason          sessiondomain.CloseReason
	closeCauseOnce       sync.Once
	closeCause           error
	teardownOnce         sync.Once
	teardownErr          error
	workers              *worker.Group
	active               atomic.Bool
	sessionTag           uint64
	activeGate           chan struct{}
	outbound             chan []byte
}

// Serve takes sole ownership of request.Connection and always closes it before returning.
func (service *Service) Serve(ctx context.Context, request StartRequest) error {
	if request.Connection == nil || !homelinkv1.IsCanonicalUUIDv4(request.DeviceID) || !request.RemoteAddress.IsValid() {
		return errors.New("invalid session start request")
	}
	sessionCtx, cancel := newSessionContext(ctx)
	run := &sessionRun{
		service: service, ctx: sessionCtx, cancel: cancel, request: request,
		state:       sessiondomain.StateAccepted,
		closeReason: sessiondomain.ClosePeerFailed,
	}
	service.metrics.SessionStarted()
	err := run.execute(sessionCtx)
	if err != nil {
		run.cancel(err)
	}
	cause := run.recordCloseCause(err)
	run.classifyOutcome(cause)
	teardownErr := run.teardown(sessionCtx, cause)
	service.metrics.SessionClosed(run.closeReason)
	return errors.Join(err, teardownErr)
}

func newSessionContext(parent context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, cancel := context.WithCancelCause(parent)
	var once sync.Once
	return ctx, func(cause error) { once.Do(func() { cancel(cause) }) }
}

func (run *sessionRun) recordCloseCause(cause error) error {
	if canceled := context.Cause(run.ctx); canceled != nil {
		cause = canceled
	}
	run.closeCauseOnce.Do(func() { run.closeCause = cause })
	return run.closeCause
}

func (run *sessionRun) classifyOutcome(err error) {
	cause := err
	if canceled := context.Cause(run.ctx); canceled != nil {
		cause = canceled
	}
	switch {
	case errors.Is(cause, ErrShutdown), errors.Is(cause, ErrCredentialChanged):
		run.closeReason = sessiondomain.CloseShutdown
	case errors.Is(cause, ErrDeviceRevoked):
		run.closeReason = sessiondomain.CloseRevoked
	default:
		if reason, rejected := rejectionReason(cause); rejected {
			run.service.metrics.ProtocolRejected(reason)
			run.service.logger.SecurityRejected(run.ctx, run.request.DeviceID, reason)
		}
	}
}

func rejectionReason(cause error) (sessiondomain.RejectReason, bool) {
	if errors.Is(cause, homelinkv1.ErrInvalidMAC) || errors.Is(cause, homelinkv1.ErrInvalidProof) {
		return sessiondomain.RejectAuth, true
	}
	var public *homelinkv1.PublicError
	if errors.As(cause, &public) {
		switch public.Code {
		case homelinkv1.ErrorAuthenticationFailed:
			return sessiondomain.RejectAuth, true
		case homelinkv1.ErrorBadSDP, homelinkv1.ErrorProtocolViolation:
			return sessiondomain.RejectProtocol, true
		}
	}
	if errors.Is(cause, homelinkv1.ErrInvalidJSON) ||
		errors.Is(cause, homelinkv1.ErrInvalidEnvelope) ||
		errors.Is(cause, homelinkv1.ErrInvalidPayload) ||
		errors.Is(cause, homelinkv1.ErrUnsupportedProtocol) {
		return sessiondomain.RejectProtocol, true
	}
	return "", false
}

func (run *sessionRun) execute(ctx context.Context) error {
	handshakeCtx, handshakeCancel := context.WithTimeout(ctx, run.service.limits.InitialHandshake)
	defer handshakeCancel()
	record, found, err := run.service.deviceStore.Lookup(handshakeCtx, run.request.DeviceID)
	if err != nil {
		return err
	}
	key := run.service.dummyPSK
	if found && record.Enabled {
		key = record.PSK
	}
	firstCtx, cancel := context.WithTimeout(handshakeCtx, 3*time.Second)
	envelope, receiveErr := run.request.Connection.ReceiveEnvelope(firstCtx)
	cancel()
	if receiveErr != nil {
		return receiveErr
	}
	if err := homelinkv1.VerifyEnvelopeMAC(envelope, key); err != nil {
		return err
	}
	if !found || !record.Enabled {
		return homelinkv1.ErrInvalidMAC
	}
	if err := validateEnvelopeAfterMAC(envelope, "", 0, time.Now()); err != nil {
		return err
	}
	if homelinkv1.SignalType(envelope.Type) != homelinkv1.SignalClientHello {
		return homelinkv1.ErrInvalidPayload
	}
	payload, err := envelope.DecodePayload()
	if err != nil {
		return err
	}
	var hello homelinkv1.Hello
	if err := homelinkv1.StrictDecode(payload, homelinkv1.HelloShape, &hello); err != nil {
		return err
	}
	if err := homelinkv1.ValidateHello(hello, run.request.DeviceID); err != nil {
		return err
	}
	run.record, run.psk, run.sessionID, run.lastSequence = record, record.PSK, envelope.SessionID, envelope.Sequence
	run.signalAuthenticated = true
	if err := run.transition(sessiondomain.EventValidHello); err != nil {
		return err
	}
	if err := run.request.Connection.BindAuthenticated(handshakeCtx, run.sessionID, run.psk); err != nil {
		return err
	}
	allowed, retry, err := run.service.deviceLimiter.Allow(handshakeCtx, run.request.DeviceID, time.Now())
	if err != nil {
		return run.sendPublicError(homelinkv1.ErrorServerUnavailable, nil, err)
	}
	if !allowed {
		seconds := int(math.Ceil(retry.Seconds()))
		if seconds < 1 {
			seconds = 1
		}
		if seconds > 60 {
			seconds = 60
		}
		return run.sendPublicError(homelinkv1.ErrorDeviceRateLimited, &seconds, nil)
	}
	var reservation Reservation
	err = run.service.deviceStore.WithCurrent(handshakeCtx, run.request.DeviceID, func(current device.Record) error {
		if !current.Enabled || current.ClientIPv4 != record.ClientIPv4 ||
			current.ClientIPv6 != record.ClientIPv6 || !hmac.Equal(current.PSK[:], record.PSK[:]) {
			return homelinkv1.ErrInvalidMAC
		}
		runtime := run.service.runtime.Load()
		if runtime == nil {
			return errors.New("session runtime config is not installed")
		}
		var reserveErr error
		reservation, reserveErr = run.service.registry.Reserve(handshakeCtx, ReservationRequest{
			DeviceID: current.DeviceID, ClientIPv4: current.ClientIPv4,
			ClientIPv6: current.ClientIPv6, Cancel: run.cancel,
		})
		if reserveErr == nil {
			run.runtime = runtime
		}
		return reserveErr
	})
	if err != nil {
		switch {
		case errors.Is(err, sessiondomain.ErrSessionCapacity):
			return run.sendPublicError(homelinkv1.ErrorServerCapacity, nil, err)
		case errors.Is(err, sessiondomain.ErrDeviceAlreadyConnected):
			return run.sendPublicError(homelinkv1.ErrorDeviceConnected, nil, err)
		default:
			return run.sendPublicError(homelinkv1.ErrorAuthenticationFailed, nil, err)
		}
	}
	run.reservation, run.reserved = reservation, true
	if err := run.transition(sessiondomain.EventReservationAcquired); err != nil {
		return err
	}
	err = run.negotiateAndServe(handshakeCtx)
	if err != nil && !run.wireSent && !run.controlAuthenticated.Load() {
		return run.handlePreActiveError(err)
	}
	return err
}

func validateEnvelopeAfterMAC(envelope homelinkv1.Envelope, sessionID string, last uint64, now time.Time) error {
	if !homelinkv1.IsCanonicalUUIDv4(envelope.SessionID) || sessionID != "" && envelope.SessionID != sessionID {
		return homelinkv1.ErrInvalidEnvelope
	}
	if (last == 0 && envelope.Sequence != 1) ||
		(last != 0 && (envelope.Sequence == 0 || envelope.Sequence <= last)) {
		return fmt.Errorf("%w: invalid signaling sequence", homelinkv1.ErrInvalidEnvelope)
	}
	minimum, maximum := now.Add(-120*time.Second).UnixMilli(), now.Add(120*time.Second).UnixMilli()
	if envelope.TimestampMS < minimum || envelope.TimestampMS > maximum {
		return fmt.Errorf("%w: signaling timestamp outside allowed window", homelinkv1.ErrInvalidEnvelope)
	}
	return nil
}

func (run *sessionRun) transition(event sessiondomain.Event) error {
	next, err := sessiondomain.Transition(run.state, event)
	if err != nil {
		return err
	}
	run.state = next
	run.service.logger.StateChanged(run.ctx, run.request.DeviceID, next)
	return nil
}

func (run *sessionRun) sendPublicError(code homelinkv1.ErrorCode, retry *int, cause error) error {
	payload, err := homelinkv1.MakeServerError(code, retry)
	public := &homelinkv1.PublicError{Code: code, Cause: cause}
	if err != nil {
		return errors.Join(public, err)
	}
	err = run.request.Connection.Send(run.ctx, homelinkv1.SignalServerError, payload)
	run.wireSent = true
	closeCode, codeErr := homelinkv1.PublicErrorCloseCode(code)
	if codeErr != nil {
		return errors.Join(public, err, codeErr)
	}
	closeErr := run.request.Connection.Close(run.ctx, CloseCode(closeCode))
	run.closed = true
	return errors.Join(public, err, closeErr)
}

func (run *sessionRun) handlePreActiveError(cause error) error {
	if canceled := context.Cause(run.ctx); canceled != nil {
		cause = canceled
	}
	var public *homelinkv1.PublicError
	if errors.As(cause, &public) {
		return run.sendPublicError(public.Code, nil, cause)
	}
	if errors.Is(cause, errClientRequest) {
		run.closeReason = sessiondomain.CloseClientRequest
		return run.sendServerClose("CLIENT_REQUEST", cause)
	}
	if errors.Is(cause, homelinkv1.ErrInvalidMAC) || errors.Is(cause, homelinkv1.ErrInvalidProof) {
		return run.sendPublicError(homelinkv1.ErrorAuthenticationFailed, nil, cause)
	}
	if errors.Is(cause, ErrDeviceRevoked) {
		return run.sendServerClose("DEVICE_REVOKED", cause)
	}
	if errors.Is(cause, ErrShutdown) || errors.Is(cause, context.Canceled) && context.Cause(run.ctx) != nil {
		return run.sendServerClose("SERVER_SHUTDOWN", cause)
	}
	if errors.Is(cause, homelinkv1.ErrInvalidJSON) ||
		errors.Is(cause, homelinkv1.ErrInvalidEnvelope) || errors.Is(cause, homelinkv1.ErrInvalidPayload) {
		return run.sendPublicError(homelinkv1.ErrorProtocolViolation, nil, cause)
	}
	return run.sendPublicError(homelinkv1.ErrorNegotiationFailed, nil, cause)
}

func (run *sessionRun) sendServerClose(code string, cause error) error {
	retryable := code == "SERVER_SHUTDOWN" || code == "IDLE_TIMEOUT"
	err := run.request.Connection.Send(
		run.ctx, homelinkv1.SignalServerClose,
		homelinkv1.ServerClose{Code: code, Retryable: retryable},
	)
	run.wireSent = true
	closeErr := run.request.Connection.Close(run.ctx, CloseNormal)
	run.closed = true
	return errors.Join(cause, err, closeErr)
}
