package homelinkv1

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

const (
	// ProtocolVersion is the HomeLink/1 numeric protocol version.
	ProtocolVersion = 1
	// MaxSignalingMessageLen is the maximum encoded signaling message length.
	MaxSignalingMessageLen = 262144
	// MaxSignalingPayloadLen is the maximum decoded signaling payload length.
	MaxSignalingPayloadLen = 194560
	// MaxSignalingPayloadB64ULen is the maximum encoded signaling payload field length.
	MaxSignalingPayloadB64ULen = 259414
)

// Envelope is the exact HomeLink/1 signaling envelope.
type Envelope struct {
	Version     int    `json:"v" validate:"required,eq=1"`
	Type        string `json:"type" validate:"required,max=32,ascii"`
	SessionID   string `json:"session_id" validate:"required,max=36,ascii"`
	Sequence    uint64 `json:"seq"`
	TimestampMS int64  `json:"ts_ms"`
	PayloadB64U string `json:"payload_b64u" validate:"required,max=259414"`
	MACB64U     string `json:"mac_b64u" validate:"required,len=43"`
}

// EnvelopeShape describes the exact signaling envelope JSON object.
var EnvelopeShape = objectShape(map[string]JSONField{
	"v":            required(numberShape()),
	"type":         required(stringShape()),
	"session_id":   required(stringShape()),
	"seq":          required(numberShape()),
	"ts_ms":        required(numberShape()),
	"payload_b64u": required(stringShape()),
	"mac_b64u":     required(stringShape()),
})

// CanonicalMACInput returns the exact six-line signaling HMAC input.
func (envelope Envelope) CanonicalMACInput() []byte {
	canonical := strings.Join([]string{
		"WTUN-SIGNAL/1",
		envelope.Type,
		envelope.SessionID,
		strconv.FormatUint(envelope.Sequence, 10),
		strconv.FormatInt(envelope.TimestampMS, 10),
		envelope.PayloadB64U,
	}, "\n")
	return []byte(canonical)
}

// ValidateBasic validates fields that are safe to classify before HMAC verification.
func (envelope Envelope) ValidateBasic() error {
	if envelope.Version != ProtocolVersion {
		return ErrUnsupportedProtocol
	}
	if len(envelope.Type) == 0 || len(envelope.Type) > 32 || !isASCII(envelope.Type) {
		return fmt.Errorf("%w: invalid type", ErrInvalidEnvelope)
	}
	if len(envelope.SessionID) == 0 || len(envelope.SessionID) > 36 || !isASCII(envelope.SessionID) {
		return fmt.Errorf("%w: invalid session ID shape", ErrInvalidEnvelope)
	}
	if envelope.PayloadB64U == "" || len(envelope.PayloadB64U) > MaxSignalingPayloadB64ULen {
		return fmt.Errorf("%w: invalid payload encoding length", ErrInvalidEnvelope)
	}
	if len(envelope.MACB64U) != 43 {
		return fmt.Errorf("%w: invalid MAC encoding length", ErrInvalidEnvelope)
	}
	return nil
}

// DecodePayload decodes the strict Raw Base64URL payload and enforces its decoded size.
func (envelope Envelope) DecodePayload() ([]byte, error) {
	payload, err := base64.RawURLEncoding.Strict().DecodeString(envelope.PayloadB64U)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid payload encoding", ErrInvalidEnvelope)
	}
	if len(payload) > MaxSignalingPayloadLen {
		return nil, fmt.Errorf("%w: payload too large", ErrInvalidEnvelope)
	}
	return payload, nil
}

func isASCII(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] > 0x7f {
			return false
		}
	}
	return true
}
