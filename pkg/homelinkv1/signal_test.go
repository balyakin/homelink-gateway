package homelinkv1

import (
	"errors"
	"testing"
)

func TestValidateOutgoing(t *testing.T) {
	retry := 5
	rateError, err := MakeServerError(ErrorDeviceRateLimited, &retry)
	if err != nil {
		t.Fatalf("MakeServerError() error = %v", err)
	}
	testCases := []struct {
		name        string
		messageType SignalType
		payload     OutgoingPayload
		wantErr     bool
	}{
		{name: "config", messageType: SignalServerConfig, payload: ServerConfig{ProtocolVersion: 1, ICETransportPolicy: "all", ICEServers: []ICEServer{}, OfferTimeoutSec: 10}},
		{name: "answer", messageType: SignalServerAnswer, payload: SessionDescription{Type: "answer", SDP: "v=0"}},
		{name: "candidate", messageType: SignalServerICE, payload: ICECandidate{Candidate: "candidate:1", SDPMLineIndex: uint16Pointer(0)}},
		{name: "complete", messageType: SignalServerICEComplete, payload: EmptyPayload{}},
		{name: "error", messageType: SignalServerError, payload: rateError},
		{name: "client type", messageType: SignalClientOffer, payload: SessionDescription{Type: "answer", SDP: "v=0"}, wantErr: true},
		{name: "wrong description", messageType: SignalServerAnswer, payload: SessionDescription{Type: "offer", SDP: "v=0"}, wantErr: true},
		{name: "pointer mismatch", messageType: SignalServerAnswer, payload: &SessionDescription{Type: "answer", SDP: "v=0"}, wantErr: true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE

			// ACT
			err := ValidateOutgoing(testCase.messageType, testCase.payload)

			// ASSERT
			if testCase.wantErr && !errors.Is(err, ErrOutgoingPayloadMismatch) {
				t.Fatalf("ValidateOutgoing() error = %v", err)
			}
			if !testCase.wantErr && err != nil {
				t.Fatalf("ValidateOutgoing() error = %v", err)
			}
		})
	}
}

func TestValidateHello(t *testing.T) {
	// ARRANGE
	deviceID := "c8886cc5-6f32-493e-88f4-6649ead8c0de"
	hello := Hello{
		ClientName: "HomeLink iOS", ClientVersion: "1.0.0", DeviceID: deviceID,
		ProtocolVersions: []uint16{1}, Capabilities: []string{"trickle-ice", "ipv4", "ipv6-capture"},
	}

	// ACT
	err := ValidateHello(hello, deviceID)

	// ASSERT
	if err != nil {
		t.Fatalf("ValidateHello() error = %v", err)
	}
	hello.ProtocolVersions = []uint16{1, 1, 1, 1}
	if err := ValidateHello(hello, deviceID); err != nil {
		t.Fatalf("ValidateHello(four supported versions) error = %v", err)
	}
	hello.ProtocolVersions = []uint16{1}
	hello.Capabilities[0] = "unknown"
	if err := ValidateHello(hello, deviceID); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("ValidateHello() error = %v", err)
	}
	hello.Capabilities[0] = "trickle-ice"
	for _, version := range []string{
		"1.0.0-alpha.1+build.5", "2.10.3-rc.0", "1.0.0+001",
	} {
		hello.ClientVersion = version
		if err := ValidateHello(hello, deviceID); err != nil {
			t.Fatalf("valid semver %q rejected: %v", version, err)
		}
	}
	for _, version := range []string{
		"1.0.0-", "1.0.0+", "1.0.0-alpha..1", "1.0.0-01", "1.0.0+bad!", "1.0.0+x+y",
	} {
		hello.ClientVersion = version
		if err := ValidateHello(hello, deviceID); !errors.Is(err, ErrInvalidPayload) {
			t.Fatalf("invalid semver %q accepted: %v", version, err)
		}
	}
}

func uint16Pointer(value uint16) *uint16 { return &value }
