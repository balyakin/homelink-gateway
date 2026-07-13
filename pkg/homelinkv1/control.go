package homelinkv1

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"
)

const (
	// MaxControlMessageLen is the maximum control-channel text message size.
	MaxControlMessageLen = 8192
	// ControlProtocol is the exact DataChannel protocol property.
	ControlProtocol = "homelink/1"
	// ControlChannelLabel is the exact reliable control label.
	ControlChannelLabel = "control.v1"
	// IPChannelLabel is the exact unreliable IP label.
	IPChannelLabel = "ip.v1"
)

// ControlChallenge is the exact server challenge.
type ControlChallenge struct {
	Version         int      `json:"v" validate:"required,eq=1"`
	Type            string   `json:"type" validate:"required,eq=challenge"`
	SessionID       string   `json:"session_id" validate:"required,uuid4"`
	ServerNonceB64U string   `json:"server_nonce_b64u" validate:"required,len=22"`
	SessionTagHex   string   `json:"session_tag_hex" validate:"required,len=16,lowercase,hexadecimal"`
	MTU             int      `json:"mtu" validate:"required,eq=1280"`
	ClientIPv4      string   `json:"client_ipv4" validate:"required,ip4_addr"`
	ServerIPv4      string   `json:"server_ipv4" validate:"required,ip4_addr"`
	ClientIPv6      string   `json:"client_ipv6" validate:"required,ip6_addr"`
	ServerIPv6      string   `json:"server_ipv6" validate:"required,ip6_addr"`
	IPv6Mode        string   `json:"ipv6_mode" validate:"required,eq=block"`
	DNSServers      []string `json:"dns_servers" validate:"required,min=1,max=4,dive,ip4_addr"`
	BypassIPv4      []string `json:"bypass_ipv4" validate:"required,min=1,max=8,dive,ip4_addr"`
	BypassIPv6      []string `json:"bypass_ipv6" validate:"max=8,dive,ip6_addr"`
}

// ControlAuthenticate is the exact client proof message.
type ControlAuthenticate struct {
	Version         int    `json:"v" validate:"required,eq=1"`
	Type            string `json:"type" validate:"required,eq=authenticate"`
	SessionID       string `json:"session_id" validate:"required,uuid4"`
	ClientNonceB64U string `json:"client_nonce_b64u" validate:"required,len=22"`
	ProofB64U       string `json:"proof_b64u" validate:"required,len=43"`
}

// ControlAuthenticated is the exact server proof message.
type ControlAuthenticated struct {
	Version   int    `json:"v" validate:"required,eq=1"`
	Type      string `json:"type" validate:"required,eq=authenticated"`
	SessionID string `json:"session_id" validate:"required,uuid4"`
	ProofB64U string `json:"proof_b64u" validate:"required,len=43"`
}

// ControlPing is a client liveness message.
type ControlPing struct {
	Version  int    `json:"v" validate:"required,eq=1"`
	Type     string `json:"type" validate:"required,eq=ping"`
	ID       uint64 `json:"id" validate:"required"`
	SentAtMS int64  `json:"sent_at_ms" validate:"required"`
}

// ControlPong is the exact server echo.
type ControlPong struct {
	Version  int    `json:"v" validate:"required,eq=1"`
	Type     string `json:"type" validate:"required,eq=pong"`
	ID       uint64 `json:"id" validate:"required"`
	SentAtMS int64  `json:"sent_at_ms" validate:"required"`
}

// ControlClientDisconnect is the only client disconnect command.
type ControlClientDisconnect struct {
	Version int    `json:"v" validate:"required,eq=1"`
	Type    string `json:"type" validate:"required,eq=disconnect"`
	Code    string `json:"code" validate:"required,eq=CLIENT_REQUEST"`
}

// ControlServerDisconnect is the closed server disconnect payload.
type ControlServerDisconnect struct {
	Version   int    `json:"v" validate:"required,eq=1"`
	Type      string `json:"type" validate:"required,eq=disconnect"`
	Code      string `json:"code" validate:"required,oneof=CLIENT_REQUEST SERVER_SHUTDOWN DEVICE_REVOKED IDLE_TIMEOUT"`
	Retryable *bool  `json:"retryable" validate:"required"`
}

// ControlError is the exact safe control error payload.
type ControlError struct {
	Version   int    `json:"v" validate:"required,eq=1"`
	Type      string `json:"type" validate:"required,eq=error"`
	Code      string `json:"code" validate:"required,oneof=PROTOCOL_VIOLATION INTERNAL_ERROR"`
	Retryable bool   `json:"retryable"`
}

var (
	// ControlChallengeShape describes the exact challenge object.
	ControlChallengeShape = objectShape(map[string]JSONField{
		"v": required(numberShape()), "type": required(stringShape()), "session_id": required(stringShape()),
		"server_nonce_b64u": required(stringShape()), "session_tag_hex": required(stringShape()),
		"mtu": required(numberShape()), "client_ipv4": required(stringShape()), "server_ipv4": required(stringShape()),
		"client_ipv6": required(stringShape()), "server_ipv6": required(stringShape()),
		"ipv6_mode": required(stringShape()), "dns_servers": required(arrayShape(stringShape())),
		"bypass_ipv4": required(arrayShape(stringShape())), "bypass_ipv6": required(arrayShape(stringShape())),
	})
	// ControlAuthenticateShape describes the exact authenticate object.
	ControlAuthenticateShape = objectShape(map[string]JSONField{
		"v": required(numberShape()), "type": required(stringShape()), "session_id": required(stringShape()),
		"client_nonce_b64u": required(stringShape()), "proof_b64u": required(stringShape()),
	})
	// ControlAuthenticatedShape describes the exact authenticated object.
	ControlAuthenticatedShape = objectShape(map[string]JSONField{
		"v": required(numberShape()), "type": required(stringShape()), "session_id": required(stringShape()),
		"proof_b64u": required(stringShape()),
	})
	// ControlPingShape describes ping.
	ControlPingShape = objectShape(map[string]JSONField{
		"v": required(numberShape()), "type": required(stringShape()), "id": required(numberShape()),
		"sent_at_ms": required(numberShape()),
	})
	// ControlPongShape describes pong.
	ControlPongShape = ControlPingShape
	// ControlClientDisconnectShape describes a client disconnect.
	ControlClientDisconnectShape = objectShape(map[string]JSONField{
		"v": required(numberShape()), "type": required(stringShape()), "code": required(stringShape()),
	})
	// ControlServerDisconnectShape describes a server disconnect.
	ControlServerDisconnectShape = objectShape(map[string]JSONField{
		"v": required(numberShape()), "type": required(stringShape()), "code": required(stringShape()),
		"retryable": required(boolShape()),
	})
	// ControlErrorShape describes a control error.
	ControlErrorShape = ControlServerDisconnectShape
)

// ValidateControlChallenge checks all fixed values and address-list presence.
func ValidateControlChallenge(challenge ControlChallenge) error {
	if challenge.Version != 1 || challenge.Type != "challenge" || !IsCanonicalUUIDv4(challenge.SessionID) ||
		!validNonce(challenge.ServerNonceB64U) || !validSessionTagHex(challenge.SessionTagHex) ||
		challenge.MTU != MaxIPPacketLen || challenge.IPv6Mode != "block" {
		return fmt.Errorf("%w: challenge fixed fields", ErrInvalidPayload)
	}
	if !validAddress(challenge.ClientIPv4, true) || challenge.ServerIPv4 != "10.73.0.1" ||
		!validAddress(challenge.ClientIPv6, false) || challenge.ServerIPv6 != "fd73:686f:6d65::1" ||
		len(challenge.DNSServers) < 1 || len(challenge.DNSServers) > 4 ||
		len(challenge.BypassIPv4) < 1 || len(challenge.BypassIPv4) > 8 || len(challenge.BypassIPv6) > 8 {
		return fmt.Errorf("%w: challenge network fields", ErrInvalidPayload)
	}
	for _, address := range append(append([]string{}, challenge.DNSServers...), challenge.BypassIPv4...) {
		if !validAddress(address, true) {
			return fmt.Errorf("%w: challenge IPv4 list", ErrInvalidPayload)
		}
	}
	for _, address := range challenge.BypassIPv6 {
		if !validAddress(address, false) {
			return fmt.Errorf("%w: challenge IPv6 list", ErrInvalidPayload)
		}
	}
	return nil
}

// ValidateControlAuthenticate checks exact client authentication semantics.
func ValidateControlAuthenticate(message ControlAuthenticate, sessionID string) error {
	proof, proofErr := base64.RawURLEncoding.Strict().DecodeString(message.ProofB64U)
	if message.Version != 1 || message.Type != "authenticate" || message.SessionID != sessionID ||
		!validNonce(message.ClientNonceB64U) || proofErr != nil || len(proof) != 32 {
		return fmt.Errorf("%w: authenticate", ErrInvalidPayload)
	}
	return nil
}

// ValidateControlPing checks a post-authentication ping.
func ValidateControlPing(message ControlPing) error {
	if message.Version != 1 || message.Type != "ping" || message.ID == 0 {
		return fmt.Errorf("%w: ping", ErrInvalidPayload)
	}
	return nil
}

// MakeControlServerDisconnect constructs a closed-table disconnect.
func MakeControlServerDisconnect(code string) (ControlServerDisconnect, error) {
	retryable, ok := serverCloseRetryable(code)
	if !ok {
		return ControlServerDisconnect{}, fmt.Errorf("%w: disconnect code", ErrInvalidPayload)
	}
	return ControlServerDisconnect{Version: 1, Type: "disconnect", Code: code, Retryable: &retryable}, nil
}

// IsCanonicalUUIDv4 reports whether value is a lowercase RFC 4122 UUIDv4.
func IsCanonicalUUIDv4(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' ||
		value[14] != '4' || (value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b') ||
		value != strings.ToLower(value) {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		digit := character >= '0' && character <= '9'
		lowerHex := character >= 'a' && character <= 'f'
		if !digit && !lowerHex {
			return false
		}
	}
	return true
}

func validSessionTagHex(value string) bool {
	if len(value) != 16 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 8 && !allZero(decoded)
}

func validAddress(value string, ipv4 bool) bool {
	if !utf8.ValidString(value) {
		return false
	}
	address, err := netip.ParseAddr(value)
	return err == nil && address.Is4() == ipv4 && address.String() == value
}
