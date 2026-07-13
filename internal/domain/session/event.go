package session

// Event is a coarse session state-machine event.
type Event uint8

const (
	// EventValidHello authenticates the first signaling message.
	EventValidHello Event = iota + 1
	// EventReservationAcquired records bounded admission.
	EventReservationAcquired
	// EventConfigSent records delivery of server negotiation policy.
	EventConfigSent
	// EventValidOffer records a strict authenticated offer.
	EventValidOffer
	// EventPeerStarted records construction of the peer adapter.
	EventPeerStarted
	// EventChannelsOpen records both exact DataChannels opening.
	EventChannelsOpen
	// EventChallengeSent starts mutual control authentication.
	EventChallengeSent
	// EventMutualAuthComplete records proof verification and promotion.
	EventMutualAuthComplete
	// EventClose begins idempotent teardown.
	EventClose
	// EventTeardownComplete finishes owned cleanup.
	EventTeardownComplete
)

// CloseReason is a stable close metric classification.
type CloseReason string

// RejectReason is a stable security rejection classification.
type RejectReason string

// ErrorKind is a stable operational failure classification.
type ErrorKind string

const (
	// CloseClientRequest records a clean peer-requested shutdown.
	CloseClientRequest CloseReason = "client_request"
	// ClosePeerFailed records terminal WebRTC transport failure.
	ClosePeerFailed CloseReason = "peer_failed"
	// CloseIdleTimeout records control-channel liveness expiry.
	CloseIdleTimeout CloseReason = "idle_timeout"
	// CloseShutdown records daemon-owned shutdown.
	CloseShutdown CloseReason = "shutdown"
	// CloseRevoked records device revocation or credential replacement.
	CloseRevoked CloseReason = "revoked"

	// RejectProtocol classifies strict wire-protocol rejection.
	RejectProtocol RejectReason = "protocol"
	// RejectAuth classifies authentication rejection.
	RejectAuth RejectReason = "authentication"
	// RejectPolicy classifies data-plane policy rejection.
	RejectPolicy RejectReason = "packet_policy"

	// ErrorTransport classifies WebSocket or WebRTC failure.
	ErrorTransport ErrorKind = "transport"
	// ErrorTUN classifies shared TUN failure.
	ErrorTUN ErrorKind = "tun"
	// ErrorStorage classifies repository failure.
	ErrorStorage ErrorKind = "storage"
	// ErrorInternal classifies a safe internal invariant failure.
	ErrorInternal ErrorKind = "internal"
)
