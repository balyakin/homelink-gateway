package homelinkv1

import (
	"errors"
	"testing"
)

func TestControlValidation(t *testing.T) {
	// ARRANGE
	sessionID := "550e8400-e29b-41d4-a716-446655440000"
	authenticate := ControlAuthenticate{
		Version: 1, Type: "authenticate", SessionID: sessionID,
		ClientNonceB64U: "8PHy8_T19vf4-fr7_P3-_w", ProofB64U: "4ALcSIb1zp6ALRla2PqR9Rp5dt6XV3AgycBEj1gv0Nc",
	}

	// ACT
	err := ValidateControlAuthenticate(authenticate, sessionID)

	// ASSERT
	if err != nil {
		t.Fatalf("ValidateControlAuthenticate() error = %v", err)
	}
	authenticate.SessionID = "c8886cc5-6f32-493e-88f4-6649ead8c0de"
	if err := ValidateControlAuthenticate(authenticate, sessionID); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("ValidateControlAuthenticate() error = %v", err)
	}
	if !IsCanonicalUUIDv4(sessionID) || IsCanonicalUUIDv4("550E8400-e29b-41d4-a716-446655440000") {
		t.Fatal("IsCanonicalUUIDv4() returned unexpected result")
	}
}

func TestControlDisconnectClosedTable(t *testing.T) {
	testCases := []struct {
		code      string
		retryable bool
	}{
		{code: "SERVER_SHUTDOWN", retryable: true},
		{code: "DEVICE_REVOKED", retryable: false},
		{code: "IDLE_TIMEOUT", retryable: true},
		{code: "CLIENT_REQUEST", retryable: false},
	}
	for _, testCase := range testCases {
		t.Run(testCase.code, func(t *testing.T) {
			// ARRANGE

			// ACT
			message, err := MakeControlServerDisconnect(testCase.code)

			// ASSERT
			if err != nil || message.Retryable == nil || *message.Retryable != testCase.retryable {
				t.Fatalf("MakeControlServerDisconnect() = %+v, %v", message, err)
			}
		})
	}
}
