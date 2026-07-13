package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/pion/webrtc/v4"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

type pairingBundle struct {
	SchemaVersion int      `json:"schema_version"`
	DeviceID      string   `json:"device_id"`
	ClientIPv4    string   `json:"client_ipv4"`
	ClientIPv6    string   `json:"client_ipv6"`
	PSKB64U       string   `json:"psk_b64u"`
	BypassIPv4    []string `json:"bootstrap_bypass_ips"`
	BypassIPv6    []string `json:"bootstrap_bypass_ipv6"`
}

type clientOptions struct {
	signalingURL string
	bundlePath   string
	targetIP     string
	targetPort   uint16
	expectNAT    string
	payload      []byte
	stay         time.Duration
	repeatPacket time.Duration
	negative     bool
	burst        int
	tagOutput    string
	oldTagFile   string
	tunName      string
}

type signalWriter struct {
	connection *websocket.Conn
	psk        [32]byte
	sessionID  string
	mutex      sync.Mutex
	next       uint64
}

type peerClient struct {
	options        clientOptions
	bundle         pairingBundle
	psk            [32]byte
	signaling      *websocket.Conn
	signalWriter   *signalWriter
	peer           *webrtc.PeerConnection
	control        *webrtc.DataChannel
	ip             *webrtc.DataChannel
	controlInbox   chan []byte
	ipInbox        chan []byte
	peerFailure    chan error
	controlOpen    chan struct{}
	ipOpen         chan struct{}
	controlOnce    sync.Once
	ipOnce         sync.Once
	serverSequence uint64
}

func runClient(ctx context.Context, options clientOptions) error {
	client := &peerClient{
		options: options, controlInbox: make(chan []byte, 8), ipInbox: make(chan []byte, 256),
		peerFailure: make(chan error, 1), controlOpen: make(chan struct{}), ipOpen: make(chan struct{}),
	}
	if err := client.loadBundle(); err != nil {
		return err
	}
	if err := client.connect(ctx); err != nil {
		return err
	}
	defer client.close()
	if err := client.negotiate(ctx); err != nil {
		return err
	}
	challenge, err := client.authenticate(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("{\"state\":\"active\",\"device_id\":%q,\"client_ipv4\":%q}\n", client.bundle.DeviceID, challenge.ClientIPv4)
	if options.tagOutput != "" {
		if err := writeSessionTag(options.tagOutput, challenge.SessionTagHex); err != nil {
			return err
		}
	}
	if options.oldTagFile != "" {
		if err := client.probeOldTag(ctx, challenge, options.oldTagFile); err != nil {
			return err
		}
	}
	if options.tunName != "" {
		if options.stay <= 0 {
			return errors.New("--tun-name requires a positive --stay duration")
		}
		if err := client.runTunnel(ctx, challenge, options.tunName, options.stay); err != nil {
			return err
		}
	} else {
		if options.targetIP != "" {
			if err := client.exchangePacket(ctx, challenge); err != nil {
				return err
			}
		}
		if options.negative {
			if err := client.probeNegativePackets(ctx, challenge); err != nil {
				return err
			}
		}
		if options.burst > 0 {
			if err := client.sendBurst(challenge, options.burst); err != nil {
				return err
			}
		}
		if options.stay > 0 {
			if err := client.keepAlive(ctx, challenge, options.stay); err != nil {
				return err
			}
		}
	}
	disconnect, err := json.Marshal(homelinkv1.ControlClientDisconnect{Version: 1, Type: "disconnect", Code: "CLIENT_REQUEST"})
	if err != nil {
		return errors.New("encode disconnect")
	}
	if err := client.control.SendText(string(disconnect)); err != nil {
		return errors.New("send disconnect")
	}
	return nil
}

func (client *peerClient) loadBundle() error {
	data, err := os.ReadFile(client.options.bundlePath)
	if err != nil {
		return errors.New("read pairing bundle")
	}
	if err := json.Unmarshal(data, &client.bundle); err != nil || client.bundle.SchemaVersion != 2 ||
		!homelinkv1.IsCanonicalUUIDv4(client.bundle.DeviceID) {
		return errors.New("invalid pairing bundle")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(client.bundle.PSKB64U)
	if err != nil || len(decoded) != len(client.psk) {
		return errors.New("invalid pairing key")
	}
	copy(client.psk[:], decoded)
	if address, err := netip.ParseAddr(client.bundle.ClientIPv4); err != nil || !address.Is4() {
		return errors.New("invalid paired IPv4 address")
	}
	return nil
}

func (client *peerClient) connect(ctx context.Context) error {
	endpoint, err := url.Parse(client.options.signalingURL)
	if err != nil || endpoint.Scheme != "ws" && endpoint.Scheme != "wss" || endpoint.Path != "/v1/signal" {
		return errors.New("invalid signaling URL")
	}
	endpoint.RawQuery = url.Values{"device_id": []string{client.bundle.DeviceID}}.Encode()
	connection, response, err := websocket.Dial(
		ctx,
		endpoint.String(),
		&websocket.DialOptions{CompressionMode: websocket.CompressionDisabled},
	)
	if response != nil && response.Body != nil {
		if closeErr := response.Body.Close(); closeErr != nil {
			return errors.New("close signaling handshake response")
		}
	}
	if err != nil {
		return errors.New("dial signaling")
	}
	connection.SetReadLimit(homelinkv1.MaxSignalingMessageLen)
	sessionID, err := randomUUIDv4()
	if err != nil {
		_ = connection.CloseNow()
		return err
	}
	client.signaling = connection
	client.signalWriter = &signalWriter{connection: connection, psk: client.psk, sessionID: sessionID, next: 1}
	hello := homelinkv1.Hello{
		ClientName: "Pion integration", ClientVersion: "1.0.0", DeviceID: client.bundle.DeviceID,
		ProtocolVersions: []uint16{1}, Capabilities: []string{"ipv4", "ipv6-capture", "trickle-ice"},
	}
	return client.signalWriter.send(ctx, homelinkv1.SignalClientHello, hello)
}

func (writer *signalWriter) send(ctx context.Context, messageType homelinkv1.SignalType, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return errors.New("encode signaling payload")
	}
	writer.mutex.Lock()
	defer writer.mutex.Unlock()
	if writer.next == 0 {
		return errors.New("signaling sequence exhausted")
	}
	envelope := homelinkv1.Envelope{
		Version: 1, Type: string(messageType), SessionID: writer.sessionID, Sequence: writer.next,
		TimestampMS: time.Now().UnixMilli(), PayloadB64U: base64.RawURLEncoding.EncodeToString(body),
	}
	envelope.MACB64U, err = homelinkv1.SignEnvelope(envelope, writer.psk)
	if err != nil {
		return errors.New("sign signaling envelope")
	}
	encoded, err := json.Marshal(envelope)
	if err != nil || len(encoded) > homelinkv1.MaxSignalingMessageLen {
		return errors.New("encode signaling envelope")
	}
	if err := writer.connection.Write(ctx, websocket.MessageText, encoded); err != nil {
		return errors.New("write signaling envelope")
	}
	writer.next++
	return nil
}

func (client *peerClient) receiveSignal(ctx context.Context) (homelinkv1.Envelope, []byte, error) {
	messageType, data, err := client.signaling.Read(ctx)
	if err != nil {
		return homelinkv1.Envelope{}, nil, errors.New("read signaling envelope")
	}
	if messageType != websocket.MessageText {
		return homelinkv1.Envelope{}, nil, errors.New("non-text signaling message")
	}
	var envelope homelinkv1.Envelope
	if err := homelinkv1.StrictDecode(data, homelinkv1.EnvelopeShape, &envelope); err != nil {
		return homelinkv1.Envelope{}, nil, errors.New("invalid signaling envelope")
	}
	if err := homelinkv1.VerifyEnvelopeMAC(envelope, client.psk); err != nil ||
		envelope.SessionID != client.signalWriter.sessionID || envelope.Sequence != client.serverSequence+1 ||
		envelope.TimestampMS < time.Now().Add(-120*time.Second).UnixMilli() ||
		envelope.TimestampMS > time.Now().Add(120*time.Second).UnixMilli() {
		return homelinkv1.Envelope{}, nil, errors.New("unauthenticated signaling envelope")
	}
	payload, err := envelope.DecodePayload()
	if err != nil {
		return homelinkv1.Envelope{}, nil, errors.New("decode signaling payload")
	}
	client.serverSequence = envelope.Sequence
	return envelope, payload, nil
}

func (client *peerClient) negotiate(ctx context.Context) error {
	envelope, payload, err := client.receiveSignal(ctx)
	if err != nil {
		return err
	}
	if homelinkv1.SignalType(envelope.Type) == homelinkv1.SignalServerError {
		return decodeServerError(payload)
	}
	if homelinkv1.SignalType(envelope.Type) != homelinkv1.SignalServerConfig {
		return errors.New("expected server config")
	}
	var serverConfig homelinkv1.ServerConfig
	if err := homelinkv1.StrictDecode(payload, homelinkv1.ServerConfigShape, &serverConfig); err != nil ||
		serverConfig.ProtocolVersion != 1 || serverConfig.OfferTimeoutSec != 10 {
		return errors.New("invalid server config")
	}
	rtcConfig := webrtc.Configuration{BundlePolicy: webrtc.BundlePolicyMaxBundle}
	if serverConfig.ICETransportPolicy == "relay" {
		rtcConfig.ICETransportPolicy = webrtc.ICETransportPolicyRelay
	}
	for _, server := range serverConfig.ICEServers {
		value := webrtc.ICEServer{URLs: append([]string(nil), server.URLs...)}
		if server.Username != nil {
			value.Username = *server.Username
		}
		if server.Credential != nil {
			value.Credential = *server.Credential
			value.CredentialType = webrtc.ICECredentialTypePassword
		}
		rtcConfig.ICEServers = append(rtcConfig.ICEServers, value)
	}
	peer, err := webrtc.NewPeerConnection(rtcConfig)
	if err != nil {
		return errors.New("create peer connection")
	}
	client.peer = peer
	if err := client.createChannels(); err != nil {
		return err
	}
	localICE := make(chan *webrtc.ICECandidate, 129)
	peer.OnICECandidate(func(candidate *webrtc.ICECandidate) {
		select {
		case localICE <- candidate:
		default:
			client.fail(errors.New("local ICE queue full"))
		}
	})
	peer.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		if state == webrtc.PeerConnectionStateFailed || state == webrtc.PeerConnectionStateClosed {
			client.fail(errors.New("peer connection failed"))
		}
	})
	offer, err := peer.CreateOffer(nil)
	if err != nil {
		return errors.New("create offer")
	}
	if err := peer.SetLocalDescription(offer); err != nil {
		return errors.New("set local offer")
	}
	wireSDP := offer.SDP
	if !strings.Contains(wireSDP, "a=ice-options:trickle") {
		wireSDP = strings.Replace(wireSDP, "a=mid:0\r\n", "a=mid:0\r\na=ice-options:trickle\r\n", 1)
	}
	if err := client.signalWriter.send(ctx, homelinkv1.SignalClientOffer, homelinkv1.SessionDescription{Type: "offer", SDP: wireSDP}); err != nil {
		return err
	}
	iceDone := make(chan error, 1)
	go func() { iceDone <- client.sendLocalICE(ctx, localICE) }()
	answerApplied := false
	for !answerApplied {
		envelope, payload, err = client.receiveSignal(ctx)
		if err != nil {
			return err
		}
		switch homelinkv1.SignalType(envelope.Type) {
		case homelinkv1.SignalServerAnswer:
			var answer homelinkv1.SessionDescription
			if err := homelinkv1.StrictDecode(payload, homelinkv1.SessionDescriptionShape, &answer); err != nil || answer.Type != "answer" {
				return errors.New("invalid server answer")
			}
			if err := peer.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer.SDP}); err != nil {
				return errors.New("apply server answer")
			}
			answerApplied = true
		case homelinkv1.SignalServerError:
			return decodeServerError(payload)
		default:
			return errors.New("server answer ordering violation")
		}
	}
	signalDone := make(chan error, 1)
	go func() { signalDone <- client.receiveRemoteICE(ctx) }()
	select {
	case <-client.controlOpen:
	case err := <-signalDone:
		return err
	case err := <-iceDone:
		if err != nil {
			return err
		}
		select {
		case <-client.controlOpen:
		case err := <-signalDone:
			return err
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	case err := <-client.peerFailure:
		return err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	select {
	case <-client.ipOpen:
		return nil
	case err := <-signalDone:
		return err
	case err := <-client.peerFailure:
		return err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (client *peerClient) createChannels() error {
	protocol := homelinkv1.ControlProtocol
	ordered, unordered := true, false
	zero := uint16(0)
	control, err := client.peer.CreateDataChannel(homelinkv1.ControlChannelLabel, &webrtc.DataChannelInit{
		Ordered: &ordered, Protocol: &protocol,
	})
	if err != nil {
		return errors.New("create control channel")
	}
	ip, err := client.peer.CreateDataChannel(homelinkv1.IPChannelLabel, &webrtc.DataChannelInit{
		Ordered: &unordered, MaxRetransmits: &zero, Protocol: &protocol,
	})
	if err != nil {
		return errors.New("create IP channel")
	}
	client.control, client.ip = control, ip
	control.OnOpen(func() { client.controlOnce.Do(func() { close(client.controlOpen) }) })
	ip.OnOpen(func() { client.ipOnce.Do(func() { close(client.ipOpen) }) })
	control.OnMessage(func(message webrtc.DataChannelMessage) {
		if !message.IsString || len(message.Data) > homelinkv1.MaxControlMessageLen {
			client.fail(errors.New("invalid control message"))
			return
		}
		select {
		case client.controlInbox <- append([]byte(nil), message.Data...):
		default:
			client.fail(errors.New("control inbox full"))
		}
	})
	ip.OnMessage(func(message webrtc.DataChannelMessage) {
		if message.IsString || len(message.Data) > homelinkv1.MaxFrameLen {
			client.fail(errors.New("invalid IP message"))
			return
		}
		select {
		case client.ipInbox <- append([]byte(nil), message.Data...):
		default:
		}
	})
	return nil
}

func (client *peerClient) sendLocalICE(ctx context.Context, candidates <-chan *webrtc.ICECandidate) error {
	total := 0
	for {
		select {
		case candidate := <-candidates:
			if candidate == nil {
				return client.signalWriter.send(ctx, homelinkv1.SignalClientICEComplete, homelinkv1.EmptyPayload{})
			}
			total++
			if total > 128 {
				return errors.New("too many local candidates")
			}
			value := candidate.ToJSON()
			if err := client.signalWriter.send(ctx, homelinkv1.SignalClientICE, homelinkv1.ICECandidate{
				Candidate: value.Candidate, SDPMid: value.SDPMid, SDPMLineIndex: value.SDPMLineIndex,
			}); err != nil {
				return err
			}
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

func (client *peerClient) receiveRemoteICE(ctx context.Context) error {
	total, complete := 0, false
	for {
		envelope, payload, err := client.receiveSignal(ctx)
		if err != nil {
			return err
		}
		switch homelinkv1.SignalType(envelope.Type) {
		case homelinkv1.SignalServerICE:
			if complete {
				return errors.New("server ICE after completion")
			}
			var candidate homelinkv1.ICECandidate
			if err := homelinkv1.StrictDecode(payload, homelinkv1.ICECandidateShape, &candidate); err != nil {
				return errors.New("invalid server candidate")
			}
			total++
			if total > 128 || client.peer.AddICECandidate(webrtc.ICECandidateInit{
				Candidate: candidate.Candidate, SDPMid: candidate.SDPMid, SDPMLineIndex: candidate.SDPMLineIndex,
			}) != nil {
				return errors.New("apply server candidate")
			}
		case homelinkv1.SignalServerICEComplete:
			if complete {
				return errors.New("duplicate server ICE completion")
			}
			var empty homelinkv1.EmptyPayload
			if err := homelinkv1.StrictDecode(payload, homelinkv1.EmptyPayloadShape, &empty); err != nil ||
				client.peer.AddICECandidate(webrtc.ICECandidateInit{}) != nil {
				return errors.New("apply server ICE completion")
			}
			complete = true
		case homelinkv1.SignalServerError:
			return decodeServerError(payload)
		case homelinkv1.SignalServerClose:
			return errors.New("server closed session")
		default:
			return errors.New("unexpected server signaling message")
		}
	}
}

func decodeServerError(payload []byte) error {
	var serverError homelinkv1.ServerError
	if err := homelinkv1.StrictDecode(payload, homelinkv1.ServerErrorShape, &serverError); err != nil {
		return errors.New("invalid public server error")
	}
	return fmt.Errorf("server error %s", serverError.Code)
}

func (client *peerClient) authenticate(ctx context.Context) (homelinkv1.ControlChallenge, error) {
	authCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	message, err := receiveBytes(authCtx, client.controlInbox, client.peerFailure)
	if err != nil {
		return homelinkv1.ControlChallenge{}, err
	}
	var challenge homelinkv1.ControlChallenge
	if err := homelinkv1.StrictDecode(message, homelinkv1.ControlChallengeShape, &challenge); err != nil ||
		homelinkv1.ValidateControlChallenge(challenge) != nil || challenge.SessionID != client.signalWriter.sessionID {
		return homelinkv1.ControlChallenge{}, errors.New("invalid control challenge")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return homelinkv1.ControlChallenge{}, errors.New("generate client nonce")
	}
	clientNonce := base64.RawURLEncoding.EncodeToString(nonce[:])
	proof, err := homelinkv1.MakeControlProof(
		"client", challenge.SessionID, challenge.ServerNonceB64U, clientNonce, challenge.SessionTagHex, client.psk,
	)
	if err != nil {
		return homelinkv1.ControlChallenge{}, errors.New("make client proof")
	}
	authenticate, err := json.Marshal(homelinkv1.ControlAuthenticate{
		Version: 1, Type: "authenticate", SessionID: challenge.SessionID,
		ClientNonceB64U: clientNonce, ProofB64U: proof,
	})
	if err != nil || client.control.SendText(string(authenticate)) != nil {
		return homelinkv1.ControlChallenge{}, errors.New("send client proof")
	}
	message, err = receiveBytes(authCtx, client.controlInbox, client.peerFailure)
	if err != nil {
		return homelinkv1.ControlChallenge{}, err
	}
	var authenticated homelinkv1.ControlAuthenticated
	if err := homelinkv1.StrictDecode(message, homelinkv1.ControlAuthenticatedShape, &authenticated); err != nil ||
		authenticated.SessionID != challenge.SessionID || homelinkv1.VerifyControlProof(
		authenticated.ProofB64U, "server", challenge.SessionID, challenge.ServerNonceB64U,
		clientNonce, challenge.SessionTagHex, client.psk,
	) != nil {
		return homelinkv1.ControlChallenge{}, errors.New("invalid server proof")
	}
	return challenge, nil
}

func (client *peerClient) exchangePacket(ctx context.Context, challenge homelinkv1.ControlChallenge) error {
	source, err := netip.ParseAddr(challenge.ClientIPv4)
	if err != nil {
		return errors.New("invalid challenge source address")
	}
	destination, err := netip.ParseAddr(client.options.targetIP)
	if err != nil || !destination.Is4() {
		return errors.New("invalid target IPv4 address")
	}
	packet, err := makeUDPv4(source, destination, 40000, client.options.targetPort, client.options.payload)
	if err != nil {
		return err
	}
	tagBytes, err := hex.DecodeString(challenge.SessionTagHex)
	if err != nil || len(tagBytes) != 8 {
		return errors.New("invalid session tag")
	}
	frame, err := homelinkv1.EncodeFrame(homelinkv1.FrameIPv4, binary.BigEndian.Uint64(tagBytes), 1, packet)
	if err != nil || client.ip.Send(frame) != nil {
		return errors.New("send IP frame")
	}
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		message, err := receiveBytes(waitCtx, client.ipInbox, client.peerFailure)
		if err != nil {
			return err
		}
		decoded, err := homelinkv1.DecodeFrame(message, binary.BigEndian.Uint64(tagBytes))
		if err != nil {
			continue
		}
		response, err := parseUDPv4(decoded.Packet)
		if err != nil || response.source != destination || response.destination != source || response.destinationPort != 40000 {
			continue
		}
		expectedSource := client.options.expectNAT
		if expectedSource == "" {
			expectedSource = challenge.ServerIPv4
		}
		wantPrefix := "peer=" + expectedSource + ";"
		if !strings.HasPrefix(string(response.payload), wantPrefix) ||
			!strings.HasSuffix(string(response.payload), string(client.options.payload)) {
			return errors.New("UDP echo did not observe the expected NAT source")
		}
		fmt.Printf("{\"state\":\"packet-ok\",\"device_id\":%q}\n", client.bundle.DeviceID)
		return nil
	}
}

func (client *peerClient) keepAlive(
	ctx context.Context,
	challenge homelinkv1.ControlChallenge,
	duration time.Duration,
) error {
	deadline := time.NewTimer(duration)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	var repeatTicker *time.Ticker
	var repeat <-chan time.Time
	if client.options.repeatPacket > 0 && client.options.targetIP != "" {
		repeatTicker = time.NewTicker(client.options.repeatPacket)
		repeat = repeatTicker.C
		defer repeatTicker.Stop()
	}
	identifier := uint64(1)
	for {
		select {
		case now := <-ticker.C:
			ping, err := json.Marshal(homelinkv1.ControlPing{
				Version: 1, Type: "ping", ID: identifier, SentAtMS: now.UnixMilli(),
			})
			if err != nil || client.control.SendText(string(ping)) != nil {
				return errors.New("send control ping")
			}
			message, err := receiveBytes(ctx, client.controlInbox, client.peerFailure)
			if err != nil {
				return err
			}
			var pong homelinkv1.ControlPong
			if err := homelinkv1.StrictDecode(message, homelinkv1.ControlPongShape, &pong); err != nil ||
				pong.ID != identifier || pong.SentAtMS != now.UnixMilli() {
				return errors.New("invalid control pong")
			}
			identifier++
		case <-repeat:
			if err := client.exchangePacket(ctx, challenge); err != nil {
				return err
			}
		case <-deadline.C:
			return nil
		case err := <-client.peerFailure:
			return err
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

func writeSessionTag(path, value string) (returnErr error) {
	if !filepath.IsAbs(path) {
		return errors.New("session tag output path must be absolute")
	}
	// This test-only path is supplied by the privileged integration harness and must be exclusive.
	//nolint:gosec // G304: the harness owns the absolute temporary output path
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("create session tag output")
	}
	defer func() { returnErr = errors.Join(returnErr, file.Close()) }()
	if _, err := file.WriteString(value + "\n"); err != nil {
		return errors.New("write session tag output")
	}
	if err := file.Sync(); err != nil {
		return errors.New("sync session tag output")
	}
	return nil
}

func receiveBytes(ctx context.Context, inbox <-chan []byte, failure <-chan error) ([]byte, error) {
	select {
	case value := <-inbox:
		return value, nil
	case err := <-failure:
		return nil, err
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

func (client *peerClient) fail(err error) {
	select {
	case client.peerFailure <- err:
	default:
	}
}

func (client *peerClient) close() {
	client.psk = [32]byte{}
	if client.control != nil {
		_ = client.control.Close()
	}
	if client.ip != nil {
		_ = client.ip.Close()
	}
	if client.peer != nil {
		_ = client.peer.Close()
	}
	if client.signaling != nil {
		_ = client.signaling.CloseNow()
	}
}

func randomUUIDv4() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", errors.New("generate session UUID")
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		value[0:4], value[4:6], value[6:8], value[8:10], value[10:16]), nil
}
