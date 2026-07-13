package homelinkv1

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestEnvelopeCanonicalInput(t *testing.T) {
	// ARRANGE
	envelope := Envelope{
		Version: 1, Type: "c.offer", SessionID: "550e8400-e29b-41d4-a716-446655440000", Sequence: 1,
		TimestampMS: 1710000000000, PayloadB64U: "eyJ0eXBlIjoib2ZmZXIiLCJzZHAiOiJ2PTBcclxuIn0",
	}
	want := strings.Join([]string{
		"WTUN-SIGNAL/1", "c.offer", "550e8400-e29b-41d4-a716-446655440000", "1", "1710000000000",
		"eyJ0eXBlIjoib2ZmZXIiLCJzZHAiOiJ2PTBcclxuIn0",
	}, "\n")

	// ACT
	got := string(envelope.CanonicalMACInput())

	// ASSERT
	if got != want {
		t.Fatalf("CanonicalMACInput() = %q, want %q", got, want)
	}
}

func TestEnvelopeBasicAndPayload(t *testing.T) {
	valid := Envelope{
		Version: 1, Type: "c.offer", SessionID: "550e8400-e29b-41d4-a716-446655440000", Sequence: 1,
		PayloadB64U: base64.RawURLEncoding.EncodeToString([]byte(`{}`)),
		MACB64U:     base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
	}
	testCases := []struct {
		name   string
		mutate func(*Envelope)
	}{
		{name: "valid", mutate: func(*Envelope) {}},
		{name: "version", mutate: func(value *Envelope) { value.Version = 2 }},
		{name: "empty type", mutate: func(value *Envelope) { value.Type = "" }},
		{name: "non ASCII", mutate: func(value *Envelope) { value.Type = "c.привет" }},
		{name: "bad MAC length", mutate: func(value *Envelope) { value.MACB64U = "short" }},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE
			value := valid
			testCase.mutate(&value)

			// ACT
			err := value.ValidateBasic()

			// ASSERT
			if testCase.name == "valid" && err != nil {
				t.Fatalf("ValidateBasic() error = %v", err)
			}
			if testCase.name != "valid" && err == nil {
				t.Fatal("ValidateBasic() error = nil")
			}
		})
	}
	invalidMAC := valid
	invalidMAC.MACB64U = strings.Repeat("!", 43)
	if err := invalidMAC.ValidateBasic(); err != nil {
		t.Fatalf("ValidateBasic(non-base64 MAC) error = %v", err)
	}
	if err := VerifyEnvelopeMAC(invalidMAC, [PSKLength]byte{1}); !errors.Is(err, ErrInvalidMAC) {
		t.Fatalf("VerifyEnvelopeMAC(non-base64 MAC) error = %v", err)
	}

	decoded, err := valid.DecodePayload()
	if err != nil || string(decoded) != `{}` {
		t.Fatalf("DecodePayload() = %q, %v", decoded, err)
	}
	invalid := valid
	invalid.PayloadB64U = "="
	if _, err := invalid.DecodePayload(); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("DecodePayload() error = %v", err)
	}
}
