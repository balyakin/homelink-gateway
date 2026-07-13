package session

import (
	"context"
	"net/netip"
	"time"

	"github.com/balyakin/homelink-gateway/internal/domain/device"
	sessiondomain "github.com/balyakin/homelink-gateway/internal/domain/session"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

//go:generate go tool mockgen -typed -source=ports.go -destination=mock_ports_test.go -package=session

// CloseCode is a WebSocket close status without a reason string.
type CloseCode uint16

const (
	// CloseNormal completes a protocol-level normal shutdown.
	CloseNormal CloseCode = 1000
	// ClosePolicyViolation rejects an invalid or unauthorized peer.
	ClosePolicyViolation CloseCode = 1008
	// CloseInternalError reports a safe server-side transport failure.
	CloseInternalError CloseCode = 1011
)

// PeerConfig is the immutable per-session Pion configuration.
type PeerConfig struct {
	ICETransportPolicy string
	ICEServers         []ICEServer
}

// Limits contains fixed HomeLink/1 session limits.
type Limits struct {
	InitialHandshake time.Duration
	OfferTimeout     time.Duration
	ControlAuth      time.Duration
	ControlIdle      time.Duration
	Cleanup          time.Duration
	MaxRemoteICE     uint32
	MaxControlBytes  int
	MaxIPFrameBytes  int
}

// ICEServer is one runtime secret generation value.
type ICEServer struct {
	URLs       []string
	Username   string
	Credential string
}

// ICEEventKind identifies a local candidate or completion sentinel.
type ICEEventKind uint8

const (
	// ICEEventCandidate carries one gathered candidate.
	ICEEventCandidate ICEEventKind = iota + 1
	// ICEEventComplete is the sole gathering-completion sentinel.
	ICEEventComplete
)

// ICEEvent is the local ICE callback sum type.
type ICEEvent struct {
	Kind      ICEEventKind
	Candidate homelinkv1.ICECandidate
}

// PeerEventKind identifies a transport lifecycle change.
type PeerEventKind uint8

const (
	// PeerConnected reports an established PeerConnection.
	PeerConnected PeerEventKind = iota + 1
	// PeerDisconnected starts the bounded recovery window.
	PeerDisconnected
	// PeerFailed reports terminal PeerConnection failure.
	PeerFailed
	// PeerClosed reports terminal PeerConnection closure.
	PeerClosed
	// ControlChannelClosed reports loss of the control plane.
	ControlChannelClosed
	// IPChannelClosed reports loss of the data plane.
	IPChannelClosed
)

// PeerEvent is one typed transport event.
type PeerEvent struct{ Kind PeerEventKind }

// Channels contains exactly the two required DataChannels.
type Channels struct {
	Control ControlChannel
	IP      IPChannel
}

// ReservationRequest is an admission request with an idempotent cancellation handle.
type ReservationRequest struct {
	DeviceID   string
	ClientIPv4 netip.Addr
	ClientIPv6 netip.Addr
	Cancel     context.CancelCauseFunc
}

// Reservation is an opaque generation token and immutable address tuple.
type Reservation struct {
	Token      uint64
	DeviceID   string
	ClientIPv4 netip.Addr
	ClientIPv6 netip.Addr
}

// StartRequest is the WebSocket-to-session ownership handoff.
type StartRequest struct {
	Connection    SignalingConnection
	DeviceID      string
	RemoteAddress netip.Addr
}

// DeviceStore provides immutable record lookup under the required lock order.
type DeviceStore interface {
	Lookup(ctx context.Context, deviceID string) (device.Record, bool, error)
	WithCurrent(ctx context.Context, deviceID string, read func(device.Record) error) error
}

// Registry reserves, promotes and token-guards one session generation.
type Registry interface {
	Reserve(ctx context.Context, request ReservationRequest) (Reservation, error)
	Promote(ctx context.Context, reservation Reservation, outbound chan<- []byte) error
	Detach(ctx context.Context, reservation Reservation) error
}

// SignalingConnection is the authenticated, serialized signaling boundary.
type SignalingConnection interface {
	ReceiveEnvelope(ctx context.Context) (homelinkv1.Envelope, error)
	BindAuthenticated(ctx context.Context, sessionID string, psk [32]byte) error
	Send(ctx context.Context, messageType homelinkv1.SignalType, payload homelinkv1.OutgoingPayload) error
	Close(ctx context.Context, code CloseCode) error
	CloseNow(ctx context.Context) error
}

// PeerFactory creates one isolated PeerConnection adapter.
type PeerFactory interface {
	Create(ctx context.Context, config PeerConfig) (Peer, error)
}

// Peer is the narrow Pion adapter used by orchestration.
type Peer interface {
	ApplyOffer(ctx context.Context, offer homelinkv1.SessionDescription) (homelinkv1.SessionDescription, error)
	AddRemoteCandidate(ctx context.Context, candidate homelinkv1.ICECandidate) error
	CompleteRemoteICE(ctx context.Context) error
	NextLocalICE(ctx context.Context) (ICEEvent, error)
	NextLifecycleEvent(ctx context.Context) (PeerEvent, error)
	WaitChannels(ctx context.Context) (Channels, error)
	Close(ctx context.Context) error
}

// ControlChannel is the ordered reliable text channel.
type ControlChannel interface {
	ReceiveText(ctx context.Context) ([]byte, error)
	SendText(ctx context.Context, payload []byte) error
	Close(ctx context.Context) error
}

// IPChannel is the unordered zero-retransmit binary channel.
type IPChannel interface {
	ReceiveBinary(ctx context.Context) ([]byte, error)
	SendBinary(ctx context.Context, payload []byte) error
	BufferedAmount() uint64
	WaitBufferedLow(ctx context.Context) error
	Close(ctx context.Context) error
}

// FatalSink escalates shared failures to the daemon owner.
type FatalSink interface{ Fail(err error) }

// DeviceLimiter consumes authenticated per-device rate tokens.
type DeviceLimiter interface {
	Allow(ctx context.Context, deviceID string, now time.Time) (bool, time.Duration, error)
}

// SessionMetrics records only fixed aggregate session metrics.
type SessionMetrics interface {
	SessionStarted()
	SessionClosed(reason sessiondomain.CloseReason)
	PacketToTUN()
	PacketToClient()
	DropToTUNQueue()
	ProtocolRejected(reason sessiondomain.RejectReason)
}

// SessionLogger accepts only stable typed classifications.
type SessionLogger interface {
	StateChanged(ctx context.Context, deviceID string, state sessiondomain.State)
	SecurityRejected(ctx context.Context, deviceID string, kind sessiondomain.RejectReason)
	OperationFailed(ctx context.Context, operation string, kind sessiondomain.ErrorKind)
}
