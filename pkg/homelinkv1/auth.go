package homelinkv1

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

const (
	// PSKLength is the exact HomeLink/1 pre-shared-key size.
	PSKLength = 32
	// NonceLength is the exact mutual-authentication nonce size.
	NonceLength = 16
)

// SignEnvelope returns the strict Raw Base64URL HMAC-SHA256 for envelope.
func SignEnvelope(envelope Envelope, psk [PSKLength]byte) (string, error) {
	if envelope.Version != ProtocolVersion {
		return "", ErrUnsupportedProtocol
	}
	if allZero(psk[:]) {
		return "", fmt.Errorf("%w: zero PSK", ErrInvalidMAC)
	}
	mac := hmac.New(sha256.New, psk[:])
	_, _ = mac.Write(envelope.CanonicalMACInput())
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifyEnvelopeMAC verifies an envelope HMAC in constant time.
func VerifyEnvelopeMAC(envelope Envelope, psk [PSKLength]byte) error {
	if err := envelope.ValidateBasic(); err != nil {
		return err
	}
	actual, err := base64.RawURLEncoding.Strict().DecodeString(envelope.MACB64U)
	if err != nil || len(actual) != sha256.Size {
		return ErrInvalidMAC
	}
	expectedEncoded, err := SignEnvelope(envelope, psk)
	if err != nil {
		return err
	}
	expected, err := base64.RawURLEncoding.Strict().DecodeString(expectedEncoded)
	if err != nil {
		return fmt.Errorf("%w: derived MAC", ErrInvalidMAC)
	}
	if !hmac.Equal(actual, expected) {
		return ErrInvalidMAC
	}
	return nil
}

// ControlProofInput returns the exact six-line role-separated proof input.
func ControlProofInput(role, sessionID, serverNonceB64U, clientNonceB64U, sessionTagHex string) ([]byte, error) {
	if role != "client" && role != "server" {
		return nil, fmt.Errorf("%w: invalid proof role", ErrInvalidProof)
	}
	if !IsCanonicalUUIDv4(sessionID) || !validNonce(serverNonceB64U) || !validNonce(clientNonceB64U) ||
		!validSessionTagHex(sessionTagHex) {
		return nil, fmt.Errorf("%w: invalid proof input", ErrInvalidProof)
	}
	return []byte(strings.Join([]string{
		"WTUN-AUTH/1", role, sessionID, serverNonceB64U, clientNonceB64U, sessionTagHex,
	}, "\n")), nil
}

// MakeControlProof computes a strict Raw Base64URL control proof.
func MakeControlProof(
	role string,
	sessionID string,
	serverNonceB64U string,
	clientNonceB64U string,
	sessionTagHex string,
	psk [PSKLength]byte,
) (string, error) {
	input, err := ControlProofInput(role, sessionID, serverNonceB64U, clientNonceB64U, sessionTagHex)
	if err != nil {
		return "", err
	}
	if allZero(psk[:]) {
		return "", fmt.Errorf("%w: zero PSK", ErrInvalidProof)
	}
	mac := hmac.New(sha256.New, psk[:])
	_, _ = mac.Write(input)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifyControlProof verifies a supplied proof in constant time.
func VerifyControlProof(
	proofB64U string,
	role string,
	sessionID string,
	serverNonceB64U string,
	clientNonceB64U string,
	sessionTagHex string,
	psk [PSKLength]byte,
) error {
	actual, err := base64.RawURLEncoding.Strict().DecodeString(proofB64U)
	if err != nil || len(actual) != sha256.Size {
		return ErrInvalidProof
	}
	expectedEncoded, err := MakeControlProof(role, sessionID, serverNonceB64U, clientNonceB64U, sessionTagHex, psk)
	if err != nil {
		return err
	}
	expected, err := base64.RawURLEncoding.Strict().DecodeString(expectedEncoded)
	if err != nil || !hmac.Equal(actual, expected) {
		return ErrInvalidProof
	}
	return nil
}

func validNonce(encoded string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && len(decoded) == NonceLength
}

func allZero(value []byte) bool {
	var aggregate byte
	for _, item := range value {
		aggregate |= item
	}
	return aggregate == 0
}
