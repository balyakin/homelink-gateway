package homelinkv1

import "errors"

var (
	// ErrInvalidJSON reports a strict JSON shape or encoding violation.
	ErrInvalidJSON = errors.New("invalid strict JSON")
	// ErrInvalidEnvelope reports an invalid signaling envelope.
	ErrInvalidEnvelope = errors.New("invalid signaling envelope")
	// ErrInvalidPayload reports invalid message semantics.
	ErrInvalidPayload = errors.New("invalid protocol payload")
	// ErrInvalidMAC reports failed signaling authentication.
	ErrInvalidMAC = errors.New("invalid signaling MAC")
	// ErrInvalidProof reports failed control-channel authentication.
	ErrInvalidProof = errors.New("invalid control proof")
	// ErrBadFrame reports an invalid HomeLink/1 binary frame.
	ErrBadFrame = errors.New("bad HomeLink frame")
	// ErrBadIPPacket reports an invalid IPv4 or IPv6 packet.
	ErrBadIPPacket = errors.New("bad IP packet")
	// ErrOutgoingPayloadMismatch reports a signal type/payload mismatch.
	ErrOutgoingPayloadMismatch = errors.New("outgoing signaling payload mismatch")
	// ErrUnsupportedProtocol reports a protocol version other than HomeLink/1.
	ErrUnsupportedProtocol = errors.New("unsupported HomeLink protocol")
)
