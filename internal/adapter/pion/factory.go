package pion

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	pionlogging "github.com/pion/logging"
	"github.com/pion/webrtc/v4"

	"github.com/balyakin/homelink-gateway/internal/application/session"
)

const (
	// ICEDisconnectedTimeout bounds transient ICE disconnection recovery.
	ICEDisconnectedTimeout = 10 * time.Second
	// ICEFailedTimeout bounds terminal ICE failure detection.
	ICEFailedTimeout = 25 * time.Second
	// ICEKeepaliveInterval maintains mobile NAT bindings.
	ICEKeepaliveInterval = 2 * time.Second
	// SCTPMaxMessageSize bounds individual DataChannel messages.
	SCTPMaxMessageSize = 16 * 1024
	// SCTPMaxReceiveBuffer bounds aggregate SCTP receive memory.
	SCTPMaxReceiveBuffer = 1024 * 1024
)

// APIConfig contains only validated Pion process-wide network settings.
type APIConfig struct {
	UDPPortMin, UDPPortMax uint16
	PublicIPs              []string
	EnableUDP4, EnableUDP6 bool
}

// NewAPI constructs a logging-disabled, UDP-only constrained Pion API.
func NewAPI(config APIConfig) (*webrtc.API, error) {
	var settingEngine webrtc.SettingEngine
	loggerFactory := pionlogging.NewDefaultLoggerFactory()
	loggerFactory.DefaultLogLevel = pionlogging.LogLevelDisabled
	loggerFactory.ScopeLevels = nil
	loggerFactory.Writer = io.Discard
	settingEngine.LoggerFactory = loggerFactory
	if err := settingEngine.SetEphemeralUDPPortRange(config.UDPPortMin, config.UDPPortMax); err != nil {
		return nil, fmt.Errorf("set UDP port range: %w", err)
	}
	networkTypes := make([]webrtc.NetworkType, 0, 2)
	if config.EnableUDP4 {
		networkTypes = append(networkTypes, webrtc.NetworkTypeUDP4)
	}
	if config.EnableUDP6 {
		networkTypes = append(networkTypes, webrtc.NetworkTypeUDP6)
	}
	if len(networkTypes) == 0 {
		return nil, errors.New("at least one UDP network type is required")
	}
	settingEngine.SetNetworkTypes(networkTypes)
	settingEngine.SetICETimeouts(ICEDisconnectedTimeout, ICEFailedTimeout, ICEKeepaliveInterval)
	settingEngine.SetSCTPMaxMessageSize(SCTPMaxMessageSize)
	settingEngine.SetSCTPMaxReceiveBufferSize(SCTPMaxReceiveBuffer)
	if len(config.PublicIPs) > 0 {
		rule := webrtc.ICEAddressRewriteRule{
			External:        append([]string(nil), config.PublicIPs...),
			AsCandidateType: webrtc.ICECandidateTypeSrflx,
			Mode:            webrtc.ICEAddressRewriteAppend,
		}
		if err := settingEngine.SetICEAddressRewriteRules(rule); err != nil {
			return nil, fmt.Errorf("set ICE address rewrite rules: %w", err)
		}
	}
	return webrtc.NewAPI(webrtc.WithSettingEngine(settingEngine)), nil
}

// Factory creates one isolated PeerConnection adapter per session.
type Factory struct {
	api     *webrtc.API
	metrics Metrics
}

// Metrics records callback-only Pion outcomes without dynamic labels.
type Metrics interface {
	DropToTUNQueue()
	ICECandidateHost()
	ICECandidateSrflx()
	ICECandidateRelay()
}

// NewFactory validates and wraps the process-wide API.
func NewFactory(api *webrtc.API, metrics Metrics) (*Factory, error) {
	if api == nil || metrics == nil {
		return nil, errors.New("pion API is required")
	}
	return &Factory{api: api, metrics: metrics}, nil
}

// Create constructs one callback-registered peer adapter.
func (factory *Factory) Create(ctx context.Context, config session.PeerConfig) (session.Peer, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	connection, err := factory.api.NewPeerConnection(makeRTCConfiguration(config))
	if err != nil {
		return nil, errors.New("create PeerConnection")
	}
	peer := newPeer(ctx, connection, factory.metrics)
	peer.registerCallbacks()
	return peer, nil
}

func makeRTCConfiguration(config session.PeerConfig) webrtc.Configuration {
	servers := make([]webrtc.ICEServer, 0, len(config.ICEServers))
	for _, server := range config.ICEServers {
		servers = append(servers, webrtc.ICEServer{
			URLs: append([]string(nil), server.URLs...), Username: server.Username,
			Credential: server.Credential, CredentialType: webrtc.ICECredentialTypePassword,
		})
	}
	policy := webrtc.ICETransportPolicyAll
	if config.ICETransportPolicy == "relay" {
		policy = webrtc.ICETransportPolicyRelay
	}
	return webrtc.Configuration{
		ICEServers: servers, ICETransportPolicy: policy, BundlePolicy: webrtc.BundlePolicyMaxBundle,
	}
}

var _ session.PeerFactory = (*Factory)(nil)
