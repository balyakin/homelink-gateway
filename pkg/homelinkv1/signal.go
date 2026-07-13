package homelinkv1

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// SignalType identifies an exact HomeLink/1 signaling message.
type SignalType string

const (
	// SignalClientHello begins an authenticated HomeLink/1 session.
	SignalClientHello SignalType = "c.hello"
	// SignalClientOffer carries the sole WebRTC offer.
	SignalClientOffer SignalType = "c.offer"
	// SignalClientICE carries one remote trickle candidate.
	SignalClientICE SignalType = "c.ice"
	// SignalClientICEComplete ends remote candidate gathering.
	SignalClientICEComplete SignalType = "c.ice-complete"
	// SignalClientClose requests signaling shutdown before active state.
	SignalClientClose SignalType = "c.close"
	// SignalServerConfig publishes immutable negotiation policy.
	SignalServerConfig SignalType = "s.config"
	// SignalServerAnswer carries the sole WebRTC answer.
	SignalServerAnswer SignalType = "s.answer"
	// SignalServerICE carries one local trickle candidate.
	SignalServerICE SignalType = "s.ice"
	// SignalServerICEComplete ends local candidate gathering.
	SignalServerICEComplete SignalType = "s.ice-complete"
	// SignalServerClose reports a closed normal shutdown classification.
	SignalServerClose SignalType = "s.close"
	// SignalServerError reports a closed public failure classification.
	SignalServerError SignalType = "s.error"
)

// OutgoingPayload is sealed to the exact server payload value types.
type OutgoingPayload interface{ isOutgoingPayload() }

// Hello is the exact c.hello payload.
type Hello struct {
	ClientName       string   `json:"client_name" validate:"required,max=64"`
	ClientVersion    string   `json:"client_version" validate:"required,semver"`
	DeviceID         string   `json:"device_id" validate:"required,uuid4"`
	ProtocolVersions []uint16 `json:"protocol_versions" validate:"required,min=1,max=4,dive,eq=1"`
	Capabilities     []string `json:"capabilities" validate:"required,min=3,max=3,dive,required"`
}

// ICEServer is one exact signaling ICE-server record.
type ICEServer struct {
	URLs       []string `json:"urls" validate:"required,min=1,max=4,dive,required"`
	Username   *string  `json:"username,omitempty" validate:"omitempty,max=128"`
	Credential *string  `json:"credential,omitempty" validate:"omitempty,max=4096"`
}

// ServerConfig is the exact s.config payload.
type ServerConfig struct {
	ProtocolVersion    int         `json:"protocol_version" validate:"required,eq=1"`
	ICETransportPolicy string      `json:"ice_transport_policy" validate:"required,oneof=all relay"`
	ICEServers         []ICEServer `json:"ice_servers" validate:"max=8,dive"`
	OfferTimeoutSec    int         `json:"offer_timeout_seconds" validate:"required,eq=10"`
}

// SessionDescription is an offer or answer payload.
type SessionDescription struct {
	Type string `json:"type" validate:"required,oneof=offer answer"`
	SDP  string `json:"sdp" validate:"required,max=163840"`
}

// ICECandidate is one trickled ICE candidate.
type ICECandidate struct {
	Candidate     string  `json:"candidate" validate:"required,max=8192"`
	SDPMid        *string `json:"sdp_mid" validate:"omitempty,max=64"`
	SDPMLineIndex *uint16 `json:"sdp_mline_index"`
}

// EmptyPayload is an exact empty JSON object.
type EmptyPayload struct{}

// ServerClose is the exact s.close payload.
type ServerClose struct {
	Code      string `json:"code" validate:"required,oneof=SERVER_SHUTDOWN DEVICE_REVOKED IDLE_TIMEOUT CLIENT_REQUEST"`
	Retryable bool   `json:"retryable"`
}

// ErrorCode is a closed public error identifier.
type ErrorCode string

const (
	// ErrorServerCapacity reports exhaustion of the four-session gateway bound.
	ErrorServerCapacity ErrorCode = "SERVER_CAPACITY"
	// ErrorDeviceConnected reports an existing generation for the same device.
	ErrorDeviceConnected ErrorCode = "DEVICE_ALREADY_CONNECTED"
	// ErrorDeviceRateLimited reports authenticated per-device throttling.
	ErrorDeviceRateLimited ErrorCode = "DEVICE_RATE_LIMITED"
	// ErrorBadSDP reports a safe rejected session description.
	ErrorBadSDP ErrorCode = "BAD_SDP"
	// ErrorProtocolViolation reports an authenticated wire violation.
	ErrorProtocolViolation ErrorCode = "PROTOCOL_VIOLATION"
	// ErrorAuthenticationFailed reports mutual or signaling authentication failure.
	ErrorAuthenticationFailed ErrorCode = "AUTHENTICATION_FAILED"
	// ErrorNegotiationFailed reports a retryable peer negotiation failure.
	ErrorNegotiationFailed ErrorCode = "NEGOTIATION_FAILED"
	// ErrorServerUnavailable reports a retryable internal service failure.
	ErrorServerUnavailable ErrorCode = "SERVER_UNAVAILABLE"
)

// PublicError wraps an internal cause with a closed safe wire code.
type PublicError struct {
	Code  ErrorCode
	Cause error
}

func (publicError *PublicError) Error() string { return string(publicError.Code) }
func (publicError *PublicError) Unwrap() error { return publicError.Cause }

// ServerError is the exact s.error payload.
type ServerError struct {
	Code              ErrorCode `json:"code" validate:"required"`
	Message           string    `json:"message" validate:"required,max=64"`
	Retryable         bool      `json:"retryable"`
	RetryAfterSeconds *int      `json:"retry_after_seconds,omitempty" validate:"omitempty,min=1,max=60"`
}

type publicErrorDefinition struct {
	message   string
	retryable bool
	closeCode uint16
}

func publicErrorDefinitionFor(code ErrorCode) (publicErrorDefinition, bool) {
	switch code {
	case ErrorServerCapacity:
		return publicErrorDefinition{"gateway session capacity reached", true, 1000}, true
	case ErrorDeviceConnected:
		return publicErrorDefinition{"device session already exists", true, 1000}, true
	case ErrorDeviceRateLimited:
		return publicErrorDefinition{"device request rate exceeded", true, 1000}, true
	case ErrorBadSDP:
		return publicErrorDefinition{"unsupported session description", false, 1000}, true
	case ErrorProtocolViolation:
		return publicErrorDefinition{"protocol violation", false, 1000}, true
	case ErrorAuthenticationFailed:
		return publicErrorDefinition{"authentication failed", false, 1000}, true
	case ErrorNegotiationFailed:
		return publicErrorDefinition{"peer negotiation failed", true, 1000}, true
	case ErrorServerUnavailable:
		return publicErrorDefinition{"gateway temporarily unavailable", true, 1011}, true
	default:
		return publicErrorDefinition{}, false
	}
}

func serverCloseRetryable(code string) (bool, bool) {
	switch code {
	case "SERVER_SHUTDOWN", "IDLE_TIMEOUT":
		return true, true
	case "DEVICE_REVOKED", "CLIENT_REQUEST":
		return false, true
	default:
		return false, false
	}
}

func (ServerConfig) isOutgoingPayload()       {}
func (SessionDescription) isOutgoingPayload() {}
func (ICECandidate) isOutgoingPayload()       {}
func (EmptyPayload) isOutgoingPayload()       {}
func (ServerClose) isOutgoingPayload()        {}
func (ServerError) isOutgoingPayload()        {}

// MakeServerError constructs a safe error from the closed table.
func MakeServerError(code ErrorCode, retryAfterSeconds *int) (ServerError, error) {
	definition, ok := publicErrorDefinitionFor(code)
	if !ok {
		return ServerError{}, fmt.Errorf("%w: unknown public error code", ErrInvalidPayload)
	}
	if code == ErrorDeviceRateLimited {
		if retryAfterSeconds == nil || *retryAfterSeconds < 1 || *retryAfterSeconds > 60 {
			return ServerError{}, fmt.Errorf("%w: invalid retry delay", ErrInvalidPayload)
		}
	} else if retryAfterSeconds != nil {
		return ServerError{}, fmt.Errorf("%w: unexpected retry delay", ErrInvalidPayload)
	}
	return ServerError{
		Code: code, Message: definition.message, Retryable: definition.retryable, RetryAfterSeconds: retryAfterSeconds,
	}, nil
}

// PublicErrorCloseCode returns the normative WebSocket close code.
func PublicErrorCloseCode(code ErrorCode) (uint16, error) {
	definition, ok := publicErrorDefinitionFor(code)
	if !ok {
		return 0, fmt.Errorf("%w: unknown public error code", ErrInvalidPayload)
	}
	return definition.closeCode, nil
}

// ValidateOutgoing exhaustively validates an outgoing signal type/payload pair.
func ValidateOutgoing(messageType SignalType, payload OutgoingPayload) error {
	valid := false
	switch messageType {
	case SignalServerConfig:
		value, ok := payload.(ServerConfig)
		valid = ok && validateServerConfig(value) == nil
	case SignalServerAnswer:
		value, ok := payload.(SessionDescription)
		valid = ok && value.Type == "answer" && value.SDP != "" && len(value.SDP) <= 163840
	case SignalServerICE:
		value, ok := payload.(ICECandidate)
		valid = ok && validateICECandidate(value) == nil
	case SignalServerICEComplete:
		_, valid = payload.(EmptyPayload)
	case SignalServerClose:
		value, ok := payload.(ServerClose)
		retryable, known := serverCloseRetryable(value.Code)
		valid = ok && known && value.Retryable == retryable
	case SignalServerError:
		value, ok := payload.(ServerError)
		if ok {
			expected, makeErr := MakeServerError(value.Code, value.RetryAfterSeconds)
			valid = makeErr == nil && value.Code == expected.Code && value.Message == expected.Message &&
				value.Retryable == expected.Retryable
		}
	}
	if !valid {
		return ErrOutgoingPayloadMismatch
	}
	return nil
}

// ValidateHello checks exact HomeLink/1 c.hello semantics.
func ValidateHello(hello Hello, expectedDeviceID string) error {
	if hello.ClientName == "" || len([]rune(hello.ClientName)) > 64 || !validSemver(hello.ClientVersion) {
		return fmt.Errorf("%w: invalid client identity", ErrInvalidPayload)
	}
	if !IsCanonicalUUIDv4(hello.DeviceID) || hello.DeviceID != expectedDeviceID {
		return fmt.Errorf("%w: device mismatch", ErrInvalidPayload)
	}
	if len(hello.ProtocolVersions) < 1 || len(hello.ProtocolVersions) > 4 {
		return fmt.Errorf("%w: protocol versions", ErrInvalidPayload)
	}
	for _, version := range hello.ProtocolVersions {
		if version != ProtocolVersion {
			return fmt.Errorf("%w: protocol versions", ErrInvalidPayload)
		}
	}
	want := []string{"ipv4", "ipv6-capture", "trickle-ice"}
	got := append([]string(nil), hello.Capabilities...)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return fmt.Errorf("%w: capabilities", ErrInvalidPayload)
	}
	return nil
}

func validateServerConfig(config ServerConfig) error {
	if config.ProtocolVersion != 1 || config.OfferTimeoutSec != 10 ||
		(config.ICETransportPolicy != "all" && config.ICETransportPolicy != "relay") || len(config.ICEServers) > 8 {
		return ErrInvalidPayload
	}
	hasTURN := false
	for _, server := range config.ICEServers {
		if len(server.URLs) == 0 || len(server.URLs) > 4 {
			return ErrInvalidPayload
		}
		entryTURN := false
		for index, rawURL := range server.URLs {
			parsed, err := url.Parse(rawURL)
			if err != nil {
				return ErrInvalidPayload
			}
			turn := parsed.Scheme == "turn" || parsed.Scheme == "turns"
			stun := parsed.Scheme == "stun" || parsed.Scheme == "stuns"
			if !turn && !stun || index > 0 && turn != entryTURN {
				return ErrInvalidPayload
			}
			entryTURN = turn
		}
		if entryTURN {
			hasTURN = true
			if server.Username == nil || server.Credential == nil || *server.Username == "" || *server.Credential == "" {
				return ErrInvalidPayload
			}
		} else if server.Username != nil || server.Credential != nil {
			return ErrInvalidPayload
		}
	}
	if config.ICETransportPolicy == "relay" && !hasTURN {
		return ErrInvalidPayload
	}
	return nil
}

func validateICECandidate(candidate ICECandidate) error {
	if candidate.Candidate == "" || len(candidate.Candidate) > 8192 ||
		(candidate.SDPMid == nil && candidate.SDPMLineIndex == nil) {
		return ErrInvalidPayload
	}
	if candidate.SDPMid != nil && len(*candidate.SDPMid) > 64 {
		return ErrInvalidPayload
	}
	return nil
}

func validSemver(value string) bool {
	if value == "" || strings.Count(value, "+") > 1 {
		return false
	}
	parts := strings.SplitN(value, "+", 2)
	if len(parts) == 2 && !validSemverIdentifiers(parts[1], false) {
		return false
	}
	coreAndPre := strings.SplitN(parts[0], "-", 2)
	if len(coreAndPre) == 2 && !validSemverIdentifiers(coreAndPre[1], true) {
		return false
	}
	core := strings.Split(coreAndPre[0], ".")
	if len(core) != 3 {
		return false
	}
	for _, part := range core {
		if part == "" || len(part) > 1 && part[0] == '0' {
			return false
		}
		for _, character := range part {
			if character < '0' || character > '9' {
				return false
			}
		}
	}
	return true
}

func validSemverIdentifiers(value string, rejectNumericLeadingZero bool) bool {
	if value == "" {
		return false
	}
	for _, identifier := range strings.Split(value, ".") {
		if identifier == "" {
			return false
		}
		numeric := true
		for _, character := range identifier {
			if character < '0' || character > '9' {
				numeric = false
			}
			asciiDigit := character >= '0' && character <= '9'
			asciiUpper := character >= 'A' && character <= 'Z'
			asciiLower := character >= 'a' && character <= 'z'
			if !asciiDigit && !asciiUpper && !asciiLower && character != '-' {
				return false
			}
		}
		if rejectNumericLeadingZero && numeric && len(identifier) > 1 && identifier[0] == '0' {
			return false
		}
	}
	return true
}

var (
	// HelloShape describes c.hello.
	HelloShape = objectShape(map[string]JSONField{
		"client_name": required(stringShape()), "client_version": required(stringShape()),
		"device_id": required(stringShape()), "protocol_versions": required(arrayShape(numberShape())),
		"capabilities": required(arrayShape(stringShape())),
	})
	// ServerConfigShape describes s.config.
	ServerConfigShape = objectShape(map[string]JSONField{
		"protocol_version": required(numberShape()), "ice_transport_policy": required(stringShape()),
		"ice_servers": required(arrayShape(objectShape(map[string]JSONField{
			"urls": required(arrayShape(stringShape())), "username": optional(stringShape()),
			"credential": optional(stringShape()),
		}))), "offer_timeout_seconds": required(numberShape()),
	})
	// SessionDescriptionShape describes offer/answer.
	SessionDescriptionShape = objectShape(map[string]JSONField{
		"type": required(stringShape()), "sdp": required(stringShape()),
	})
	// ICECandidateShape describes an ICE candidate.
	ICECandidateShape = objectShape(map[string]JSONField{
		"candidate": required(stringShape()), "sdp_mid": optional(stringShape()),
		"sdp_mline_index": optional(numberShape()),
	})
	// EmptyPayloadShape describes {}.
	EmptyPayloadShape = objectShape(map[string]JSONField{})
	// ServerCloseShape describes s.close.
	ServerCloseShape = objectShape(map[string]JSONField{
		"code": required(stringShape()), "retryable": required(boolShape()),
	})
	// ServerErrorShape describes s.error.
	ServerErrorShape = objectShape(map[string]JSONField{
		"code": required(stringShape()), "message": required(stringShape()), "retryable": required(boolShape()),
		"retry_after_seconds": optional(numberShape()),
	})
)
