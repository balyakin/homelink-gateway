package pion

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pion/webrtc/v4"

	"github.com/balyakin/homelink-gateway/internal/application/session"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

type testPionMetrics struct{ drops, host, srflx, relay int }

func (metrics *testPionMetrics) DropToTUNQueue()    { metrics.drops++ }
func (metrics *testPionMetrics) ICECandidateHost()  { metrics.host++ }
func (metrics *testPionMetrics) ICECandidateSrflx() { metrics.srflx++ }
func (metrics *testPionMetrics) ICECandidateRelay() { metrics.relay++ }

func TestAPIAndRTCConfigurationGuards(t *testing.T) {
	if _, err := NewAPI(APIConfig{UDPPortMin: 50000, UDPPortMax: 50100}); err == nil {
		t.Fatal("API without a UDP family accepted")
	}
	api, err := NewAPI(APIConfig{
		UDPPortMin: 50000, UDPPortMax: 50100, EnableUDP4: true,
		PublicIPs: []string{"203.0.113.10"},
	})
	if err != nil {
		t.Fatal(err)
	}
	metrics := &testPionMetrics{}
	if _, err := NewFactory(nil, metrics); err == nil {
		t.Fatal("nil API accepted")
	}
	if _, err := NewFactory(api, nil); err == nil {
		t.Fatal("nil drop metric accepted")
	}
	factory, err := NewFactory(api, metrics)
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("stop")
	cancel(cause)
	if _, err := factory.Create(canceled, session.PeerConfig{}); !errors.Is(err, cause) {
		t.Fatalf("Create canceled error = %v", err)
	}
	configuration := makeRTCConfiguration(session.PeerConfig{
		ICETransportPolicy: "relay",
		ICEServers:         []session.ICEServer{{URLs: []string{"turn:turn.example:3478"}, Username: "u", Credential: "p"}},
	})
	if configuration.ICETransportPolicy != webrtc.ICETransportPolicyRelay ||
		configuration.BundlePolicy != webrtc.BundlePolicyMaxBundle ||
		len(configuration.ICEServers) != 1 ||
		configuration.ICEServers[0].CredentialType != webrtc.ICECredentialTypePassword {
		t.Fatalf("unexpected RTC configuration: %+v", configuration)
	}
}

func TestInboundIPCopyAndFullQueueMetric(t *testing.T) {
	metrics := &testPionMetrics{}
	value := newPeer(context.Background(), nil, metrics)
	inbound := make(chan []byte, 1)
	payload := []byte{1, 2, 3}
	value.enqueueIP(inbound, payload)
	payload[0] = 9
	if received := <-inbound; received[0] != 1 {
		t.Fatalf("callback data was not copied: %v", received)
	}
	inbound <- []byte{4}
	value.enqueueIP(inbound, []byte{5})
	if metrics.drops != 1 {
		t.Fatalf("full inbound queue drops=%d", metrics.drops)
	}
}

func TestLocalICEQueueOverflowKeepsStableCause(t *testing.T) {
	value := newPeer(context.Background(), nil, &testPionMetrics{})
	for range localICEQueueCapacity {
		value.enqueueICE(session.ICEEvent{Kind: session.ICEEventCandidate})
	}
	value.enqueueICE(session.ICEEvent{Kind: session.ICEEventCandidate})
	for range localICEQueueCapacity {
		<-value.localICE
	}
	if _, err := value.NextLocalICE(context.Background()); !errors.Is(err, ErrCandidateQueueFull) {
		t.Fatalf("overflow cause=%v", err)
	}
}

func TestChannelReceiversPreserveProtocolFailure(t *testing.T) {
	value := newPeer(context.Background(), nil, &testPionMetrics{})
	control := &controlChannel{
		inbound: make(chan []byte), failure: value.failure, failureCause: value.failureCause,
	}
	ip := &ipChannel{
		inbound: make(chan []byte), low: make(chan struct{}),
		failure: value.failure, failureCause: value.failureCause,
	}
	value.fail(homelinkv1.ErrInvalidPayload)

	if _, err := control.ReceiveText(context.Background()); !errors.Is(err, homelinkv1.ErrInvalidPayload) {
		t.Fatalf("ReceiveText() error = %v", err)
	}
	if _, err := ip.ReceiveBinary(context.Background()); !errors.Is(err, homelinkv1.ErrInvalidPayload) {
		t.Fatalf("ReceiveBinary() error = %v", err)
	}
	if err := ip.WaitBufferedLow(context.Background()); !errors.Is(err, homelinkv1.ErrInvalidPayload) {
		t.Fatalf("WaitBufferedLow() error = %v", err)
	}
}

func TestValidateOfferSDP(t *testing.T) {
	connection, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := connection.Close(); err != nil {
			t.Error(err)
		}
	})
	protocol := homelinkv1.ControlProtocol
	if _, err := connection.CreateDataChannel(homelinkv1.ControlChannelLabel, &webrtc.DataChannelInit{Protocol: &protocol}); err != nil {
		t.Fatal(err)
	}
	offer, err := connection.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	offer.SDP = strings.Replace(offer.SDP, "a=mid:0\r\n", "a=mid:0\r\na=ice-options:trickle\r\n", 1)
	validated, err := validateOfferSDP(offer.SDP)
	if err != nil || validated.mid == "" {
		t.Fatalf("valid offer rejected: %+v, %v\n%s", validated, err, offer.SDP)
	}

	mutations := map[string]func(string) string{
		"empty":               func(string) string { return "" },
		"oversize":            func(string) string { return strings.Repeat("x", 163841) },
		"audio":               func(value string) string { return strings.Replace(value, "m=application", "m=audio", 1) },
		"wrong protocol":      func(value string) string { return strings.Replace(value, "UDP/DTLS/SCTP", "RTP/AVP", 1) },
		"wrong format":        func(value string) string { return strings.Replace(value, "webrtc-datachannel", "wrong", 1) },
		"missing fingerprint": func(value string) string { return removeSDPAttribute(value, "fingerprint") },
		"wrong setup":         func(value string) string { return strings.Replace(value, "a=setup:actpass", "a=setup:active", 1) },
		"missing ufrag":       func(value string) string { return removeSDPAttribute(value, "ice-ufrag") },
		"missing pwd":         func(value string) string { return removeSDPAttribute(value, "ice-pwd") },
		"missing port":        func(value string) string { return removeSDPAttribute(value, "sctp-port") },
		"missing mid":         func(value string) string { return removeSDPAttribute(value, "mid") },
		"missing trickle":     func(value string) string { return removeSDPAttribute(value, "ice-options") },
		"end candidates":      func(value string) string { return value + "a=end-of-candidates\r\n" },
		"forbidden rid":       func(value string) string { return value + "a=rid:x send\r\n" },
		"session candidate": func(value string) string {
			return strings.Replace(
				value,
				"m=application",
				"a=candidate:1 1 udp 2130706431 192.0.2.1 50000 typ host\r\nm=application",
				1,
			)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			if _, err := validateOfferSDP(mutate(offer.SDP)); !errors.Is(err, ErrBadSDP) {
				t.Fatalf("mutation accepted: %v", err)
			}
		})
	}
}

func removeSDPAttribute(raw, key string) string {
	lines := strings.Split(raw, "\r\n")
	kept := lines[:0]
	for _, line := range lines {
		if !strings.HasPrefix(line, "a="+key+":") && line != "a="+key {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\r\n")
}

func TestValidateRemoteCandidate(t *testing.T) {
	mid := "0"
	line := uint16(0)
	candidate := homelinkv1.ICECandidate{
		Candidate: "candidate:1 1 udp 2130706431 192.0.2.1 50000 typ host",
		SDPMid:    &mid, SDPMLineIndex: &line,
	}
	if err := validateRemoteCandidate(candidate, mid); err != nil {
		t.Fatalf("valid candidate rejected: %v", err)
	}
	wrongMid := "1"
	wrongLine := uint16(1)
	for _, value := range []homelinkv1.ICECandidate{
		{},
		{Candidate: candidate.Candidate, SDPMid: &wrongMid},
		{Candidate: candidate.Candidate, SDPMLineIndex: &wrongLine},
		{Candidate: "candidate:bad", SDPMid: &mid},
	} {
		if err := validateRemoteCandidate(value, mid); !errors.Is(err, ErrBadCandidate) {
			t.Fatalf("bad candidate accepted: %+v, %v", value, err)
		}
	}
}

func TestDataChannelExactProperties(t *testing.T) {
	connection, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := connection.Close(); err != nil {
			t.Error(err)
		}
	})
	protocol := homelinkv1.ControlProtocol
	ordered, unordered := true, false
	zero, one := uint16(0), uint16(1)
	negotiated := true
	lifetime := uint16(10)
	testCases := []struct {
		name    string
		label   string
		options *webrtc.DataChannelInit
		wantErr error
	}{
		{name: "control", label: homelinkv1.ControlChannelLabel, options: &webrtc.DataChannelInit{Protocol: &protocol, Ordered: &ordered}},
		{name: "ip", label: homelinkv1.IPChannelLabel, options: &webrtc.DataChannelInit{Protocol: &protocol, Ordered: &unordered, MaxRetransmits: &zero}},
		{name: "wrong label", label: "extra.v1", options: &webrtc.DataChannelInit{Protocol: &protocol}, wantErr: ErrUnexpectedDataChannel},
		{name: "wrong protocol", label: homelinkv1.ControlChannelLabel, options: &webrtc.DataChannelInit{}, wantErr: ErrBadDataChannel},
		{name: "negotiated", label: homelinkv1.ControlChannelLabel, options: &webrtc.DataChannelInit{Protocol: &protocol, Negotiated: &negotiated}, wantErr: ErrBadDataChannel},
		{name: "control unordered", label: homelinkv1.ControlChannelLabel, options: &webrtc.DataChannelInit{Protocol: &protocol, Ordered: &unordered}, wantErr: ErrBadDataChannel},
		{name: "control retry", label: homelinkv1.ControlChannelLabel, options: &webrtc.DataChannelInit{Protocol: &protocol, MaxRetransmits: &zero}, wantErr: ErrBadDataChannel},
		{name: "control lifetime", label: homelinkv1.ControlChannelLabel, options: &webrtc.DataChannelInit{Protocol: &protocol, MaxPacketLifeTime: &lifetime}, wantErr: ErrBadDataChannel},
		{name: "ip ordered", label: homelinkv1.IPChannelLabel, options: &webrtc.DataChannelInit{Protocol: &protocol, Ordered: &ordered, MaxRetransmits: &zero}, wantErr: ErrBadDataChannel},
		{name: "ip retry", label: homelinkv1.IPChannelLabel, options: &webrtc.DataChannelInit{Protocol: &protocol, Ordered: &unordered, MaxRetransmits: &one}, wantErr: ErrBadDataChannel},
		{name: "ip reliable", label: homelinkv1.IPChannelLabel, options: &webrtc.DataChannelInit{Protocol: &protocol, Ordered: &unordered}, wantErr: ErrBadDataChannel},
		{name: "ip lifetime", label: homelinkv1.IPChannelLabel, options: &webrtc.DataChannelInit{Protocol: &protocol, Ordered: &unordered, MaxPacketLifeTime: &lifetime}, wantErr: ErrBadDataChannel},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			channel, err := connection.CreateDataChannel(testCase.label, testCase.options)
			if err != nil {
				t.Fatal(err)
			}
			err = validateDataChannel(channel)
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("validateDataChannel() = %v, want %v", err, testCase.wantErr)
			}
		})
	}
	if !errors.Is(validateDataChannel(nil), ErrBadDataChannel) {
		t.Fatal("nil channel accepted")
	}
}
