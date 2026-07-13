package homelinkv1

import (
	"encoding/hex"
	"errors"
	"testing"
)

func vectorPSK(t *testing.T) [PSKLength]byte {
	t.Helper()
	decoded, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatalf("DecodeString() error = %v", err)
	}
	var psk [PSKLength]byte
	copy(psk[:], decoded)
	return psk
}

func TestSignEnvelopeGoldenVector(t *testing.T) {
	// ARRANGE
	envelope := Envelope{
		Version: 1, Type: "c.offer", SessionID: "550e8400-e29b-41d4-a716-446655440000", Sequence: 1,
		TimestampMS: 1710000000000, PayloadB64U: "eyJ0eXBlIjoib2ZmZXIiLCJzZHAiOiJ2PTBcclxuIn0",
	}

	// ACT
	mac, err := SignEnvelope(envelope, vectorPSK(t))

	// ASSERT
	if err != nil {
		t.Fatalf("SignEnvelope() error = %v", err)
	}
	if mac != "2yLlwjZEr9VLTxb-GfarNEEz0ES5rcaS8ANwkXYnuaY" {
		t.Fatalf("SignEnvelope() = %q", mac)
	}
	envelope.MACB64U = mac
	if err := VerifyEnvelopeMAC(envelope, vectorPSK(t)); err != nil {
		t.Fatalf("VerifyEnvelopeMAC() error = %v", err)
	}
	envelope.Sequence++
	if err := VerifyEnvelopeMAC(envelope, vectorPSK(t)); !errors.Is(err, ErrInvalidMAC) {
		t.Fatalf("VerifyEnvelopeMAC() error = %v", err)
	}
}

func TestControlProofGoldenVectors(t *testing.T) {
	testCases := []struct {
		role string
		want string
	}{
		{role: "client", want: "4ALcSIb1zp6ALRla2PqR9Rp5dt6XV3AgycBEj1gv0Nc"},
		{role: "server", want: "ZEFxX9pIIYxXR1mCANTKhoSsYpThaar766Vo5OSOqAo"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.role, func(t *testing.T) {
			// ARRANGE

			// ACT
			proof, err := MakeControlProof(
				testCase.role, "550e8400-e29b-41d4-a716-446655440000", "AAECAwQFBgcICQoLDA0ODw",
				"8PHy8_T19vf4-fr7_P3-_w", "0102030405060708", vectorPSK(t),
			)

			// ASSERT
			if err != nil || proof != testCase.want {
				t.Fatalf("MakeControlProof() = %q, %v", proof, err)
			}
			if err := VerifyControlProof(
				proof, testCase.role, "550e8400-e29b-41d4-a716-446655440000", "AAECAwQFBgcICQoLDA0ODw",
				"8PHy8_T19vf4-fr7_P3-_w", "0102030405060708", vectorPSK(t),
			); err != nil {
				t.Fatalf("VerifyControlProof() error = %v", err)
			}
		})
	}
}
