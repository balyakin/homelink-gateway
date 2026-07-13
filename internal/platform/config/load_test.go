package config

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const validYAML = `version: 1
listen:
  http: "127.0.0.1:8787"
  metrics: "127.0.0.1:8788"
  max_header_bytes: 16384
public:
  signaling_url: "wss://vpn.example.com/v1/signal"
  bootstrap_bypass_ips:
    - "8.8.4.4"
  bootstrap_bypass_ipv6: []
signaling:
  allowed_origins: []
webrtc:
  udp_port_min: 50000
  udp_port_max: 50100
  public_ips:
    - "8.8.8.8"
  enable_udp4: true
  enable_udp6: false
  ice_transport_policy: "all"
  ice_servers: []
network:
  tun_name: "hlink0"
  wan_interface: "enp3s0"
  mtu: 1280
  server_ipv4: "10.73.0.1"
  server_ipv6: "fd73:686f:6d65::1"
  ipv6_mode: "block"
  dns_servers:
    - "9.9.9.9"
devices:
  directory: "/etc/homelink/devices.d"
  max_active_sessions: 4
  one_active_session_per_device: true
security:
  signaling_timestamp_skew_seconds: 120
  first_message_timeout_seconds: 3
  offer_timeout_seconds: 10
  initial_handshake_timeout_seconds: 25
  control_auth_timeout_seconds: 5
  ping_interval_seconds: 10
  dead_after_seconds: 30
  graceful_close_timeout_seconds: 2
  max_signaling_message_bytes: 262144
  max_signaling_payload_bytes: 194560
  max_control_message_bytes: 8192
  max_pending_ice_candidates: 128
  max_pending_packets: 256
  max_datachannel_buffered_bytes: 1048576
  datachannel_low_water_bytes: 262144
rate_limit:
  source_per_minute: 20
  source_burst: 5
  device_per_minute: 5
  device_burst: 2
  max_source_buckets: 8192
  bucket_ttl_seconds: 600
  max_pending_connections: 32
logging:
  level: "info"
  format: "json"
  salt_file: "/etc/homelink/logging.salt"
`

func TestDecodeValidConfig(t *testing.T) {
	// ARRANGE
	validate := NewValidator()

	// ACT
	config, err := Decode(context.Background(), []byte(validYAML), validate)

	// ASSERT
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if config.Listen.HTTP != "127.0.0.1:8787" || config.Network.MTU != 1280 ||
		config.Public.BootstrapBypassIPv6 == nil {
		t.Fatalf("Decode() = %+v", config)
	}
}

func TestDecodeRejectsYAMLShapeAttacks(t *testing.T) {
	testCases := []struct {
		name string
		data string
	}{
		{name: "unknown", data: strings.Replace(validYAML, "version: 1", "version: 1\nunknown: true", 1)},
		{name: "duplicate", data: strings.Replace(validYAML, "version: 1", "version: 1\nversion: 1", 1)},
		{name: "missing boolean", data: strings.Replace(validYAML, "  enable_udp6: false\n", "", 1)},
		{name: "alias", data: strings.Replace(validYAML, "  allowed_origins: []", "  allowed_origins: &origins []", 1) + "extra: *origins\n"},
		{name: "merge", data: strings.Replace(validYAML, "listen:\n", "listen:\n  <<: {}\n", 1)},
		{name: "tag", data: strings.Replace(validYAML, "version: 1", "version: !custom 1", 1)},
		{name: "key tag", data: strings.Replace(validYAML, "version: 1", "!custom version: 1", 1)},
		{name: "multiple documents", data: validYAML + "---\n{}\n"},
		{name: "wrong top kind", data: "[]\n"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE

			// ACT
			_, err := Decode(context.Background(), []byte(testCase.data), NewValidator())

			// ASSERT
			if err == nil {
				t.Fatal("Decode() error = nil")
			}
		})
	}
	if _, err := Decode(context.Background(), []byte(validYAML), nil); err == nil {
		t.Fatal("Decode(nil validator) error = nil")
	}
	canceled, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("canceled")
	cancel(cause)
	if _, err := Decode(canceled, []byte(validYAML), NewValidator()); !errors.Is(err, cause) {
		t.Fatalf("Decode(canceled) error = %v", err)
	}
}
