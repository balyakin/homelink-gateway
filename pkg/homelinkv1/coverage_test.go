package homelinkv1

import (
	"errors"
	"strings"
	"testing"
)

func TestControlChallengeAndPingValidation(t *testing.T) {
	base := ControlChallenge{
		Version: 1, Type: "challenge", SessionID: "550e8400-e29b-41d4-a716-446655440000",
		ServerNonceB64U: "AAECAwQFBgcICQoLDA0ODw", SessionTagHex: "0102030405060708", MTU: 1280,
		ClientIPv4: "10.73.0.2", ServerIPv4: "10.73.0.1", ClientIPv6: "fd73:686f:6d65::2",
		ServerIPv6: "fd73:686f:6d65::1", IPv6Mode: "block", DNSServers: []string{"9.9.9.9"},
		BypassIPv4: []string{"8.8.4.4"}, BypassIPv6: []string{},
	}
	testCases := []struct {
		name   string
		mutate func(*ControlChallenge)
	}{
		{name: "valid", mutate: func(*ControlChallenge) {}},
		{name: "fixed field", mutate: func(value *ControlChallenge) { value.MTU = 1500 }},
		{name: "client address", mutate: func(value *ControlChallenge) { value.ClientIPv4 = "::1" }},
		{name: "DNS", mutate: func(value *ControlChallenge) { value.DNSServers = []string{"::1"} }},
		{name: "bypass v6", mutate: func(value *ControlChallenge) { value.BypassIPv6 = []string{"1.1.1.1"} }},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE
			value := base
			testCase.mutate(&value)

			// ACT
			err := ValidateControlChallenge(value)

			// ASSERT
			if testCase.name == "valid" && err != nil {
				t.Fatalf("ValidateControlChallenge() error = %v", err)
			}
			if testCase.name != "valid" && !errors.Is(err, ErrInvalidPayload) {
				t.Fatalf("ValidateControlChallenge() error = %v", err)
			}
		})
	}
	if err := ValidateControlPing(ControlPing{Version: 1, Type: "ping", ID: 1}); err != nil {
		t.Fatalf("ValidateControlPing() error = %v", err)
	}
	if err := ValidateControlPing(ControlPing{Version: 1, Type: "ping"}); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("ValidateControlPing() error = %v", err)
	}
	if _, err := MakeControlServerDisconnect("UNKNOWN"); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("MakeControlServerDisconnect() error = %v", err)
	}
}

func TestAuthValidationFailures(t *testing.T) {
	validEnvelope := Envelope{
		Version: 1, Type: "c.offer", SessionID: "550e8400-e29b-41d4-a716-446655440000", Sequence: 1,
		PayloadB64U: "e30", MACB64U: strings.Repeat("A", 43),
	}
	zeroPSK := [PSKLength]byte{}
	if _, err := SignEnvelope(validEnvelope, zeroPSK); !errors.Is(err, ErrInvalidMAC) {
		t.Fatalf("SignEnvelope() error = %v", err)
	}
	invalidVersion := validEnvelope
	invalidVersion.Version = 2
	if _, err := SignEnvelope(invalidVersion, vectorPSK(t)); !errors.Is(err, ErrUnsupportedProtocol) {
		t.Fatalf("SignEnvelope() error = %v", err)
	}
	if err := VerifyEnvelopeMAC(validEnvelope, vectorPSK(t)); !errors.Is(err, ErrInvalidMAC) {
		t.Fatalf("VerifyEnvelopeMAC() error = %v", err)
	}

	proofArguments := []struct {
		name, role, sessionID, serverNonce, clientNonce, tag string
	}{
		{name: "role", role: "peer", sessionID: "550e8400-e29b-41d4-a716-446655440000", serverNonce: "AAECAwQFBgcICQoLDA0ODw", clientNonce: "8PHy8_T19vf4-fr7_P3-_w", tag: "0102030405060708"},
		{name: "session", role: "client", sessionID: "bad", serverNonce: "AAECAwQFBgcICQoLDA0ODw", clientNonce: "8PHy8_T19vf4-fr7_P3-_w", tag: "0102030405060708"},
		{name: "nonce", role: "client", sessionID: "550e8400-e29b-41d4-a716-446655440000", serverNonce: "bad", clientNonce: "8PHy8_T19vf4-fr7_P3-_w", tag: "0102030405060708"},
		{name: "tag", role: "client", sessionID: "550e8400-e29b-41d4-a716-446655440000", serverNonce: "AAECAwQFBgcICQoLDA0ODw", clientNonce: "8PHy8_T19vf4-fr7_P3-_w", tag: "0000000000000000"},
	}
	for _, testCase := range proofArguments {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE

			// ACT
			_, err := ControlProofInput(
				testCase.role, testCase.sessionID, testCase.serverNonce, testCase.clientNonce, testCase.tag,
			)

			// ASSERT
			if !errors.Is(err, ErrInvalidProof) {
				t.Fatalf("ControlProofInput() error = %v", err)
			}
		})
	}
	if _, err := MakeControlProof(
		"client", "550e8400-e29b-41d4-a716-446655440000", "AAECAwQFBgcICQoLDA0ODw",
		"8PHy8_T19vf4-fr7_P3-_w", "0102030405060708", zeroPSK,
	); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("MakeControlProof() error = %v", err)
	}
	if err := VerifyControlProof(
		"bad", "client", "550e8400-e29b-41d4-a716-446655440000", "AAECAwQFBgcICQoLDA0ODw",
		"8PHy8_T19vf4-fr7_P3-_w", "0102030405060708", vectorPSK(t),
	); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("VerifyControlProof() error = %v", err)
	}
}

func TestSignalClosedTablesAndServerConfig(t *testing.T) {
	for _, code := range []ErrorCode{
		ErrorServerCapacity, ErrorDeviceConnected, ErrorDeviceRateLimited, ErrorBadSDP,
		ErrorProtocolViolation, ErrorAuthenticationFailed, ErrorNegotiationFailed, ErrorServerUnavailable,
	} {
		var retry *int
		if code == ErrorDeviceRateLimited {
			value := 1
			retry = &value
		}
		payload, err := MakeServerError(code, retry)
		if err != nil {
			t.Fatalf("MakeServerError(%s) error = %v", code, err)
		}
		if _, err := PublicErrorCloseCode(code); err != nil {
			t.Fatalf("PublicErrorCloseCode(%s) error = %v", code, err)
		}
		payload.isOutgoingPayload()
	}
	if _, err := MakeServerError(ErrorCode("UNKNOWN"), nil); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("MakeServerError() error = %v", err)
	}
	badRetry := 0
	if _, err := MakeServerError(ErrorDeviceRateLimited, &badRetry); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("MakeServerError() error = %v", err)
	}
	if _, err := MakeServerError(ErrorBadSDP, &badRetry); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("MakeServerError() error = %v", err)
	}
	if _, err := PublicErrorCloseCode(ErrorCode("UNKNOWN")); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("PublicErrorCloseCode() error = %v", err)
	}

	username, credential := "homelink", "secret"
	validTURN := ServerConfig{ProtocolVersion: 1, ICETransportPolicy: "relay", OfferTimeoutSec: 10, ICEServers: []ICEServer{{
		URLs: []string{"turn:turn.example.com:3478?transport=udp"}, Username: &username, Credential: &credential,
	}}}
	if err := ValidateOutgoing(SignalServerConfig, validTURN); err != nil {
		t.Fatalf("ValidateOutgoing(TURN) error = %v", err)
	}
	invalidConfigs := []ServerConfig{
		{ProtocolVersion: 2, ICETransportPolicy: "all", OfferTimeoutSec: 10},
		{ProtocolVersion: 1, ICETransportPolicy: "relay", OfferTimeoutSec: 10},
		{ProtocolVersion: 1, ICETransportPolicy: "all", OfferTimeoutSec: 10, ICEServers: []ICEServer{{URLs: nil}}},
		{ProtocolVersion: 1, ICETransportPolicy: "all", OfferTimeoutSec: 10, ICEServers: []ICEServer{{URLs: []string{"http:x"}}}},
		{ProtocolVersion: 1, ICETransportPolicy: "all", OfferTimeoutSec: 10, ICEServers: []ICEServer{{URLs: []string{"stun:a", "turn:b"}}}},
		{ProtocolVersion: 1, ICETransportPolicy: "all", OfferTimeoutSec: 10, ICEServers: []ICEServer{{URLs: []string{"turn:a"}}}},
		{ProtocolVersion: 1, ICETransportPolicy: "all", OfferTimeoutSec: 10, ICEServers: []ICEServer{{URLs: []string{"stun:a"}, Username: &username}}},
	}
	for index, config := range invalidConfigs {
		if err := ValidateOutgoing(SignalServerConfig, config); !errors.Is(err, ErrOutgoingPayloadMismatch) {
			t.Fatalf("ValidateOutgoing(config %d) error = %v", index, err)
		}
	}

	values := []OutgoingPayload{
		ServerConfig{}, SessionDescription{}, ICECandidate{}, EmptyPayload{}, ServerClose{}, ServerError{},
	}
	for _, value := range values {
		value.isOutgoingPayload()
	}
	public := &PublicError{Code: ErrorBadSDP, Cause: ErrInvalidPayload}
	if public.Error() != string(ErrorBadSDP) || !errors.Is(public, ErrInvalidPayload) {
		t.Fatal("PublicError did not preserve its closed code and cause")
	}
}

func TestStrictDecodeAllKindsAndEncodingFailures(t *testing.T) {
	type allKinds struct {
		Items []string `json:"items"`
		Flag  bool     `json:"flag"`
		Count int      `json:"count"`
	}
	shape := objectShape(map[string]JSONField{
		"items": required(arrayShape(stringShape())), "flag": required(boolShape()), "count": required(numberShape()),
	})
	var value allKinds
	if err := StrictDecode([]byte(`{"items":["x"],"flag":true,"count":1}`), shape, &value); err != nil {
		t.Fatalf("StrictDecode() error = %v", err)
	}
	if err := StrictDecode([]byte(`{"items":[]}`), shape, &value); err == nil {
		t.Fatal("StrictDecode() accepted missing fields")
	}
	valid := []byte{'{', '"', 'i', 't', 'e', 'm', 's', '"', ':', '[', '"', 'x', '"', ']', ',', '"', 'f', 'l', 'a', 'g', '"', ':', 't', 'r', 'u', 'e', ',', '"', 'c', 'o', 'u', 'n', 't', '"', ':', '1', '}'}
	if err := StrictDecode(valid, shape, &value); err != nil {
		t.Fatalf("StrictDecode() error = %v", err)
	}
	failures := [][]byte{
		[]byte("\"unterminated"), []byte("\"\\"), []byte("\"\\u12xz\""), []byte("\"\n\""),
		[]byte(`[]`), []byte(`{"items":{},"flag":true,"count":1}`),
	}
	for index, data := range failures {
		if err := StrictDecode(data, shape, &value); !errors.Is(err, ErrInvalidJSON) {
			t.Fatalf("StrictDecode(failure %d) error = %v", index, err)
		}
	}
}

func TestFrameAndIPFailureBranches(t *testing.T) {
	packet := goldenPacket(t)
	for _, testCase := range []struct {
		family byte
		tag    uint64
		seq    uint64
		packet []byte
	}{
		{family: FrameIPv4, tag: 0, seq: 1, packet: packet},
		{family: FrameIPv4, tag: 1, seq: 0, packet: packet},
		{family: 3, tag: 1, seq: 1, packet: packet},
		{family: FrameIPv4, tag: 1, seq: 1, packet: nil},
	} {
		if _, err := EncodeFrame(testCase.family, testCase.tag, testCase.seq, testCase.packet); !errors.Is(err, ErrBadFrame) {
			t.Fatalf("EncodeFrame() error = %v", err)
		}
	}
	if _, err := InspectIP(3, packet); !errors.Is(err, ErrBadIPPacket) {
		t.Fatalf("InspectIP() error = %v", err)
	}
	if _, err := InspectIPv6(make([]byte, 39)); !errors.Is(err, ErrBadIPPacket) {
		t.Fatalf("InspectIPv6() error = %v", err)
	}
}

func TestHelloAndCandidateFailureBranches(t *testing.T) {
	deviceID := "c8886cc5-6f32-493e-88f4-6649ead8c0de"
	base := Hello{ClientName: "client", ClientVersion: "1.0.0", DeviceID: deviceID, ProtocolVersions: []uint16{1},
		Capabilities: []string{"ipv4", "ipv6-capture", "trickle-ice"}}
	mutations := []func(*Hello){
		func(value *Hello) { value.ClientVersion = "01.0.0" }, func(value *Hello) { value.DeviceID = "bad" },
		func(value *Hello) { value.ProtocolVersions = []uint16{2} }, func(value *Hello) { value.Capabilities = nil },
	}
	for _, mutate := range mutations {
		value := base
		mutate(&value)
		if err := ValidateHello(value, deviceID); !errors.Is(err, ErrInvalidPayload) {
			t.Fatalf("ValidateHello() error = %v", err)
		}
	}
	tooLongMID := strings.Repeat("x", 65)
	for _, candidate := range []ICECandidate{
		{}, {Candidate: strings.Repeat("x", 8193), SDPMLineIndex: uint16Pointer(0)},
		{Candidate: "candidate:1", SDPMid: &tooLongMID},
	} {
		if err := ValidateOutgoing(SignalServerICE, candidate); !errors.Is(err, ErrOutgoingPayloadMismatch) {
			t.Fatalf("ValidateOutgoing(candidate) error = %v", err)
		}
	}
}
