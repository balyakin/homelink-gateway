package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/balyakin/homelink-gateway/internal/domain/routing"
)

var (
	tunNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	wanNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,32}$`)
	documentation4 = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
	}
	documentation6 = netip.MustParsePrefix("2001:db8::/32")
	private6       = netip.MustParsePrefix("fc00::/7")
)

// ValidateSemantic aggregates every independent cross-field and security invariant.
func ValidateSemantic(config Config) error {
	var validationErrors []error
	appendError := func(path, message string) {
		validationErrors = append(validationErrors, fmt.Errorf("%s: %s", path, message))
	}
	if config.Version != 1 {
		appendError("version", fmt.Sprintf("unsupported config version %d; see docs/MIGRATION.md", config.Version))
	}
	if config.Listen.HTTP != "127.0.0.1:8787" {
		appendError("listen.http", "must be 127.0.0.1:8787")
	}
	if config.Listen.Metrics != "127.0.0.1:8788" {
		appendError("listen.metrics", "must be 127.0.0.1:8788")
	}
	if config.Listen.HTTP == config.Listen.Metrics {
		appendError("listen.metrics", "must differ from listen.http")
	}
	if config.Listen.MaxHeaderBytes != 16384 {
		appendError("listen.max_header_bytes", "must be 16384")
	}
	if err := validateSignalingURL(config.Public.SignalingURL); err != nil {
		appendError("public.signaling_url", "must be a WSS URL with exact /v1/signal path")
	}
	if err := validateUniqueAddresses(config.Public.BootstrapBypassIPs, true); err != nil {
		appendError("public.bootstrap_bypass_ips", "must contain 1..8 unique allowed global IPv4 addresses")
	}
	if len(config.Public.BootstrapBypassIPv6) > 8 ||
		validateUniqueAddresses(config.Public.BootstrapBypassIPv6, false) != nil {
		appendError("public.bootstrap_bypass_ipv6", "must contain unique global IPv6 addresses")
	}
	if err := validateOrigins(config.Signaling.AllowedOrigins); err != nil {
		appendError("signaling.allowed_origins", "must contain normalized exact HTTPS origins")
	}
	if config.WebRTC.UDPPortMin != 50000 || config.WebRTC.UDPPortMax != 50100 {
		appendError("webrtc.udp_port_min", "UDP range must be exactly 50000-50100")
	}
	if config.WebRTC.UDPPortMin > config.WebRTC.UDPPortMax ||
		int(config.WebRTC.UDPPortMax-config.WebRTC.UDPPortMin)+1 < config.Devices.MaxActiveSessions {
		appendError("webrtc.udp_port_max", "range must cover configured sessions")
	}
	if !config.WebRTC.EnableUDP4 && !config.WebRTC.EnableUDP6 {
		appendError("webrtc.enable_udp4", "at least one UDP family must be enabled")
	}
	if len(config.WebRTC.PublicIPs) > 8 || validatePublicIPs(config.WebRTC) != nil {
		appendError("webrtc.public_ips", "must match enabled global-unicast families")
	}
	if config.WebRTC.ICETransportPolicy != "all" && config.WebRTC.ICETransportPolicy != "relay" {
		appendError("webrtc.ice_transport_policy", "must be all or relay")
	}
	if err := validateICEServers(config.WebRTC); err != nil {
		appendError("webrtc.ice_servers", "contains an invalid STUN/TURN record")
	}
	if config.Network.TUNName != "hlink0" || !tunNamePattern.MatchString(config.Network.TUNName) {
		appendError("network.tun_name", "must be hlink0")
	}
	if !wanNamePattern.MatchString(config.Network.WAN) {
		appendError("network.wan_interface", "contains invalid characters")
	}
	if config.Network.MTU != 1280 {
		appendError("network.mtu", "must be 1280")
	}
	if config.Network.ServerIPv4 != "10.73.0.1" || config.Network.ServerIPv6 != "fd73:686f:6d65::1" {
		appendError("network.server_ipv4", "fixed server address pair does not match HomeLink/1")
	}
	if config.Network.IPv6Mode != "block" {
		appendError("network.ipv6_mode", "must be block")
	}
	if len(config.Network.DNSServers) < 1 || len(config.Network.DNSServers) > 4 ||
		validateUniqueAddresses(config.Network.DNSServers, true) != nil {
		appendError("network.dns_servers", "must contain 1..4 unique public IPv4 addresses")
	}
	if config.Devices.Directory != "/etc/homelink/devices.d" {
		appendError("devices.directory", "must be /etc/homelink/devices.d")
	}
	if config.Devices.MaxActiveSessions < 1 || config.Devices.MaxActiveSessions > 4 {
		appendError("devices.max_active_sessions", "must be in 1..4")
	}
	if !config.Devices.OneActiveSessionPerDevice {
		appendError("devices.one_active_session_per_device", "must be true")
	}
	validateExactSecurity(config.Security, appendError)
	validateExactRateLimit(config.RateLimit, appendError)
	if config.Security.MaxDataChannelBuffered <= config.Security.DataChannelLowWater {
		appendError("security.max_datachannel_buffered_bytes", "must exceed low-water value")
	}
	if base64.RawURLEncoding.EncodedLen(config.Security.MaxSignalingPayloadBytes)+1024 >
		config.Security.MaxSignalingMessageBytes {
		appendError("security.max_signaling_payload_bytes", "does not fit the fixed envelope limit")
	}
	if config.Logging.SaltFile != "/etc/homelink/logging.salt" {
		appendError("logging.salt_file", "must be /etc/homelink/logging.salt")
	}
	if !slices.Contains([]string{"debug", "info", "warn", "error"}, config.Logging.Level) {
		appendError("logging.level", "must be debug, info, warn or error")
	}
	if config.Logging.Format != "json" && config.Logging.Format != "text" {
		appendError("logging.format", "must be json or text")
	}
	return errors.Join(validationErrors...)
}

func validateSignalingURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "wss" || parsed.Host == "" || parsed.Path != "/v1/signal" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return errors.New("invalid signaling URL")
	}
	return nil
}

func validateOrigins(origins []string) error {
	if len(origins) > 8 {
		return errors.New("too many origins")
	}
	seen := make(map[string]struct{}, len(origins))
	for _, raw := range origins {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
			(parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" ||
			raw == "*" || parsed.String() != raw {
			return errors.New("invalid origin")
		}
		normalizedHost := strings.ToLower(parsed.Hostname())
		port := parsed.Port()
		if port != "" && port != "443" {
			normalizedHost = net.JoinHostPort(normalizedHost, port)
		}
		normalized := "https://" + normalizedHost
		if raw != normalized && raw != normalized+"/" {
			return errors.New("origin is not normalized")
		}
		if _, duplicate := seen[normalized]; duplicate {
			return errors.New("duplicate origin")
		}
		seen[normalized] = struct{}{}
	}
	return nil
}

func validateUniqueAddresses(values []string, ipv4 bool) error {
	if ipv4 && (len(values) < 1 || len(values) > 8) {
		return errors.New("invalid address count")
	}
	seen := make(map[netip.Addr]struct{}, len(values))
	for _, raw := range values {
		address, err := netip.ParseAddr(raw)
		if err != nil || !allowedPublicAddress(address, ipv4) {
			return errors.New("invalid global-unicast address")
		}
		if _, duplicate := seen[address]; duplicate {
			return errors.New("duplicate address")
		}
		seen[address] = struct{}{}
	}
	return nil
}

func validatePublicIPs(config WebRTCConfig) error {
	seen := make(map[netip.Addr]struct{}, len(config.PublicIPs))
	for _, raw := range config.PublicIPs {
		address, err := netip.ParseAddr(raw)
		if err != nil || !allowedPublicAddress(address, address.Is4()) ||
			(address.Is4() && !config.EnableUDP4) || (!address.Is4() && !config.EnableUDP6) {
			return errors.New("invalid public IP")
		}
		if _, duplicate := seen[address]; duplicate {
			return errors.New("duplicate public IP")
		}
		seen[address] = struct{}{}
	}
	return nil
}

func allowedPublicAddress(address netip.Addr, ipv4 bool) bool {
	if !address.IsValid() || address.Is4() != ipv4 || address.Is4In6() ||
		!address.IsGlobalUnicast() || isDocumentation(address) {
		return false
	}
	if ipv4 {
		return routing.IPv4DestinationAllowed(address)
	}
	return !private6.Contains(address)
}

func isDocumentation(address netip.Addr) bool {
	if address.Is6() {
		return documentation6.Contains(address)
	}
	for _, prefix := range documentation4 {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func validateICEServers(config WebRTCConfig) error {
	if len(config.ICEServers) > 8 {
		return errors.New("too many ICE servers")
	}
	hasTURN := false
	for _, server := range config.ICEServers {
		if len(server.URLs) < 1 || len(server.URLs) > 4 {
			return errors.New("invalid URL count")
		}
		entryTURN := false
		for index, raw := range server.URLs {
			parsed, err := url.Parse(raw)
			if err != nil || parsed.User != nil || parsed.Fragment != "" ||
				parsed.Opaque == "" || strings.ContainsAny(parsed.Opaque, " /\\\t\r\n") {
				return errors.New("invalid ICE URL")
			}
			authorityText, unescapeErr := url.PathUnescape(parsed.Opaque)
			authority, authorityErr := url.Parse("//" + authorityText)
			if unescapeErr != nil || authorityErr != nil || authority.User != nil || authority.Host == "" ||
				authority.Hostname() == "" || authority.Path != "" || authority.RawQuery != "" || authority.Fragment != "" {
				return errors.New("invalid ICE URL authority")
			}
			if port := authority.Port(); port != "" {
				number, portErr := strconv.ParseUint(port, 10, 16)
				if portErr != nil || number == 0 {
					return errors.New("invalid ICE URL port")
				}
			}
			turn := parsed.Scheme == "turn" || parsed.Scheme == "turns"
			stun := parsed.Scheme == "stun" || parsed.Scheme == "stuns"
			if !turn && !stun || index > 0 && turn != entryTURN {
				return errors.New("mixed ICE schemes")
			}
			entryTURN = turn
			query, queryErr := url.ParseQuery(parsed.RawQuery)
			if queryErr != nil || len(query) > 1 {
				return errors.New("invalid ICE query")
			}
			if !turn && len(query) != 0 {
				return errors.New("STUN URL cannot have a query")
			}
			if transport, ok := query["transport"]; ok &&
				(len(transport) != 1 || transport[0] != "udp" && transport[0] != "tcp") {
				return errors.New("invalid TURN transport")
			}
			for key := range query {
				if key != "transport" {
					return errors.New("unknown ICE query")
				}
			}
		}
		if entryTURN {
			hasTURN = true
			if server.Username == "" || server.CredentialFile == "" || !validSecretText(server.Username) ||
				filepath.Dir(server.CredentialFile) != "/etc/homelink/secrets" {
				return errors.New("TURN credentials are required")
			}
		} else if server.Username != "" || server.CredentialFile != "" {
			return errors.New("STUN entry cannot have credentials")
		}
	}
	if config.ICETransportPolicy == "relay" && !hasTURN {
		return errors.New("relay policy requires TURN")
	}
	return nil
}

func validSecretText(value string) bool {
	if !utf8.ValidString(value) || value == "" {
		return false
	}
	for _, character := range value {
		if character == 0 || unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validateExactSecurity(value SecurityConfig, appendError func(string, string)) {
	exact := []struct {
		path string
		got  int
		want int
	}{
		{"signaling_timestamp_skew_seconds", value.SignalingTimestampSkewSec, 120},
		{"first_message_timeout_seconds", value.FirstMessageTimeoutSec, 3},
		{"offer_timeout_seconds", value.OfferTimeoutSec, 10},
		{"initial_handshake_timeout_seconds", value.InitialHandshakeTimeoutSec, 25},
		{"control_auth_timeout_seconds", value.ControlAuthTimeoutSec, 5},
		{"ping_interval_seconds", value.PingIntervalSec, 10}, {"dead_after_seconds", value.DeadAfterSec, 30},
		{"graceful_close_timeout_seconds", value.GracefulCloseTimeoutSec, 2},
		{"max_signaling_message_bytes", value.MaxSignalingMessageBytes, 262144},
		{"max_signaling_payload_bytes", value.MaxSignalingPayloadBytes, 194560},
		{"max_control_message_bytes", value.MaxControlMessageBytes, 8192},
		{"max_pending_ice_candidates", value.MaxPendingICECandidates, 128},
		{"max_pending_packets", value.MaxPendingPackets, 256},
		{"max_datachannel_buffered_bytes", value.MaxDataChannelBuffered, 1048576},
		{"datachannel_low_water_bytes", value.DataChannelLowWater, 262144},
	}
	for _, field := range exact {
		if field.got != field.want {
			appendError("security."+field.path, fmt.Sprintf("must be %d", field.want))
		}
	}
}

func validateExactRateLimit(value RateLimitConfig, appendError func(string, string)) {
	exact := []struct {
		path string
		got  int
		want int
	}{
		{"source_per_minute", value.SourcePerMinute, 20}, {"source_burst", value.SourceBurst, 5},
		{"device_per_minute", value.DevicePerMinute, 5}, {"device_burst", value.DeviceBurst, 2},
		{"max_source_buckets", value.MaxSourceBuckets, 8192}, {"bucket_ttl_seconds", value.BucketTTLSeconds, 600},
		{"max_pending_connections", value.MaxPendingConnections, 32},
	}
	for _, field := range exact {
		if field.got != field.want {
			appendError("rate_limit."+field.path, fmt.Sprintf("must be %d", field.want))
		}
	}
}
