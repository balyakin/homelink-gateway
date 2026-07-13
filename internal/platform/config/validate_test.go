package config

import (
	"context"
	"strings"
	"testing"
)

func decodedValidConfig(t *testing.T) Config {
	t.Helper()
	config, err := Decode(context.Background(), []byte(validYAML), NewValidator())
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	return config
}

func TestValidateSemanticAggregatesIndependentErrors(t *testing.T) {
	// ARRANGE
	config := decodedValidConfig(t)
	config.Listen.HTTP = "0.0.0.0:8787"
	config.Network.MTU = 1500
	config.Devices.OneActiveSessionPerDevice = false
	config.Security.MaxPendingPackets = 257
	config.Logging.SaltFile = "/tmp/salt"

	// ACT
	err := ValidateSemantic(config)

	// ASSERT
	if err == nil {
		t.Fatal("ValidateSemantic() error = nil")
	}
	for _, path := range []string{"listen.http", "network.mtu", "devices.one_active_session_per_device",
		"security.max_pending_packets", "logging.salt_file"} {
		if !strings.Contains(err.Error(), path) {
			t.Fatalf("ValidateSemantic() error %q does not contain %q", err, path)
		}
	}
}

func TestValidateSemanticAddressURLICEAndOriginRules(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "signaling query", mutate: func(value *Config) { value.Public.SignalingURL += "?x=1" }},
		{name: "documentation bypass", mutate: func(value *Config) { value.Public.BootstrapBypassIPs = []string{"192.0.2.1"} }},
		{name: "private IPv6 bypass", mutate: func(value *Config) { value.Public.BootstrapBypassIPv6 = []string{"fd00::1"} }},
		{name: "wildcard origin", mutate: func(value *Config) { value.Signaling.AllowedOrigins = []string{"*"} }},
		{name: "no UDP", mutate: func(value *Config) { value.WebRTC.EnableUDP4 = false }},
		{name: "family mismatch", mutate: func(value *Config) { value.WebRTC.PublicIPs = []string{"2606:4700:4700::1111"} }},
		{name: "private public IP", mutate: func(value *Config) { value.WebRTC.PublicIPs = []string{"10.0.0.1"} }},
		{name: "duplicate public IP", mutate: func(value *Config) { value.WebRTC.PublicIPs = []string{"8.8.8.8", "8.8.8.8"} }},
		{name: "relay without TURN", mutate: func(value *Config) { value.WebRTC.ICETransportPolicy = "relay" }},
		{name: "STUN credentials", mutate: func(value *Config) {
			value.WebRTC.ICEServers = []ICEServerConfig{{URLs: []string{"stun:stun.example.com"}, Username: "x", CredentialFile: "/etc/homelink/secrets/x"}}
		}},
		{name: "invalid TURN query", mutate: func(value *Config) {
			value.WebRTC.ICEServers = []ICEServerConfig{{URLs: []string{"turn:turn.example.com?transport=sctp"}, Username: "x", CredentialFile: "/etc/homelink/secrets/x"}}
		}},
		{name: "ICE userinfo", mutate: func(value *Config) {
			value.WebRTC.ICEServers = []ICEServerConfig{{URLs: []string{"turn:user@turn.example.com:3478"}, Username: "x", CredentialFile: "/etc/homelink/secrets/x"}}
		}},
		{name: "empty ICE target", mutate: func(value *Config) {
			value.WebRTC.ICEServers = []ICEServerConfig{{URLs: []string{"stun:"}}}
		}},
		{name: "private DNS", mutate: func(value *Config) { value.Network.DNSServers = []string{"10.0.0.1"} }},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE
			config := decodedValidConfig(t)
			testCase.mutate(&config)

			// ACT
			err := ValidateSemantic(config)

			// ASSERT
			if err == nil {
				t.Fatal("ValidateSemantic() error = nil")
			}
		})
	}
}
