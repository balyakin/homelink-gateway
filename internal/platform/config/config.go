package config

// Config is the exact schema-1 configuration document.
type Config struct {
	Version   int             `yaml:"version" validate:"required,eq=1"`
	Listen    ListenConfig    `yaml:"listen" validate:"required"`
	Public    PublicConfig    `yaml:"public" validate:"required"`
	Signaling SignalingConfig `yaml:"signaling" validate:"required"`
	WebRTC    WebRTCConfig    `yaml:"webrtc" validate:"required"`
	Network   NetworkConfig   `yaml:"network" validate:"required"`
	Devices   DevicesConfig   `yaml:"devices" validate:"required"`
	Security  SecurityConfig  `yaml:"security" validate:"required"`
	RateLimit RateLimitConfig `yaml:"rate_limit" validate:"required"`
	Logging   LoggingConfig   `yaml:"logging" validate:"required"`
}

// ListenConfig contains fixed loopback listeners.
type ListenConfig struct {
	HTTP           string `yaml:"http" validate:"required,hostname_port"`
	Metrics        string `yaml:"metrics" validate:"required,hostname_port"`
	MaxHeaderBytes int    `yaml:"max_header_bytes" validate:"required,eq=16384"`
}

// PublicConfig contains the public signaling URL and bootstrap bypass addresses.
type PublicConfig struct {
	SignalingURL        string   `yaml:"signaling_url" validate:"required,url"`
	BootstrapBypassIPs  []string `yaml:"bootstrap_bypass_ips" validate:"required,min=1,max=8,dive,ip4_addr"`
	BootstrapBypassIPv6 []string `yaml:"bootstrap_bypass_ipv6" validate:"max=8,dive,ip6_addr"`
}

// SignalingConfig contains the explicit browser Origin allowlist.
type SignalingConfig struct {
	AllowedOrigins []string `yaml:"allowed_origins" validate:"max=8,dive,url"`
}

// ICEServerConfig references one STUN or TURN entry; credentials never appear inline.
type ICEServerConfig struct {
	URLs           []string `yaml:"urls" validate:"required,min=1,max=4,dive,required"`
	Username       string   `yaml:"username" validate:"max=128"`
	CredentialFile string   `yaml:"credential_file" validate:"omitempty,filepath"`
}

// WebRTCConfig contains fixed UDP and ICE settings.
type WebRTCConfig struct {
	UDPPortMin         uint16            `yaml:"udp_port_min" validate:"required,gte=1024"`
	UDPPortMax         uint16            `yaml:"udp_port_max" validate:"required,gte=1024"`
	PublicIPs          []string          `yaml:"public_ips" validate:"max=8,dive,ip_addr"`
	EnableUDP4         bool              `yaml:"enable_udp4"`
	EnableUDP6         bool              `yaml:"enable_udp6"`
	ICETransportPolicy string            `yaml:"ice_transport_policy" validate:"required,oneof=all relay"`
	ICEServers         []ICEServerConfig `yaml:"ice_servers" validate:"max=8,dive"`
}

// NetworkConfig contains fixed TUN addressing and installation-selected WAN/DNS values.
type NetworkConfig struct {
	TUNName    string   `yaml:"tun_name" validate:"required,max=15"`
	WAN        string   `yaml:"wan_interface" validate:"required,max=32"`
	MTU        int      `yaml:"mtu" validate:"required,eq=1280"`
	ServerIPv4 string   `yaml:"server_ipv4" validate:"required,ip4_addr"`
	ServerIPv6 string   `yaml:"server_ipv6" validate:"required,ip6_addr"`
	IPv6Mode   string   `yaml:"ipv6_mode" validate:"required,eq=block"`
	DNSServers []string `yaml:"dns_servers" validate:"required,min=1,max=4,dive,ip4_addr"`
}

// DevicesConfig contains the fixed repository and bounded admission count.
type DevicesConfig struct {
	Directory                 string `yaml:"directory" validate:"required,dirpath"`
	MaxActiveSessions         int    `yaml:"max_active_sessions" validate:"required,min=1,max=4"`
	OneActiveSessionPerDevice bool   `yaml:"one_active_session_per_device" validate:"required"`
}

// LoggingConfig selects safe output and the fixed salt location.
type LoggingConfig struct {
	Level    string `yaml:"level" validate:"required,oneof=debug info warn error"`
	Format   string `yaml:"format" validate:"required,oneof=json text"`
	SaltFile string `yaml:"salt_file" validate:"required,filepath"`
}

// SecurityConfig contains exact non-tunable HomeLink/1 limits.
type SecurityConfig struct {
	SignalingTimestampSkewSec  int `yaml:"signaling_timestamp_skew_seconds" validate:"required,eq=120"`
	FirstMessageTimeoutSec     int `yaml:"first_message_timeout_seconds" validate:"required,eq=3"`
	OfferTimeoutSec            int `yaml:"offer_timeout_seconds" validate:"required,eq=10"`
	InitialHandshakeTimeoutSec int `yaml:"initial_handshake_timeout_seconds" validate:"required,eq=25"`
	ControlAuthTimeoutSec      int `yaml:"control_auth_timeout_seconds" validate:"required,eq=5"`
	PingIntervalSec            int `yaml:"ping_interval_seconds" validate:"required,eq=10"`
	DeadAfterSec               int `yaml:"dead_after_seconds" validate:"required,eq=30"`
	GracefulCloseTimeoutSec    int `yaml:"graceful_close_timeout_seconds" validate:"required,eq=2"`
	MaxSignalingMessageBytes   int `yaml:"max_signaling_message_bytes" validate:"required,eq=262144"`
	MaxSignalingPayloadBytes   int `yaml:"max_signaling_payload_bytes" validate:"required,eq=194560"`
	MaxControlMessageBytes     int `yaml:"max_control_message_bytes" validate:"required,eq=8192"`
	MaxPendingICECandidates    int `yaml:"max_pending_ice_candidates" validate:"required,eq=128"`
	MaxPendingPackets          int `yaml:"max_pending_packets" validate:"required,eq=256"`
	MaxDataChannelBuffered     int `yaml:"max_datachannel_buffered_bytes" validate:"required,eq=1048576"`
	DataChannelLowWater        int `yaml:"datachannel_low_water_bytes" validate:"required,eq=262144"`
}

// RateLimitConfig contains exact bounded token-bucket settings.
type RateLimitConfig struct {
	SourcePerMinute       int `yaml:"source_per_minute" validate:"required,eq=20"`
	SourceBurst           int `yaml:"source_burst" validate:"required,eq=5"`
	DevicePerMinute       int `yaml:"device_per_minute" validate:"required,eq=5"`
	DeviceBurst           int `yaml:"device_burst" validate:"required,eq=2"`
	MaxSourceBuckets      int `yaml:"max_source_buckets" validate:"required,eq=8192"`
	BucketTTLSeconds      int `yaml:"bucket_ttl_seconds" validate:"required,eq=600"`
	MaxPendingConnections int `yaml:"max_pending_connections" validate:"required,eq=32"`
}

// RuntimeICEServer contains one immutable loaded credential generation.
type RuntimeICEServer struct {
	URLs       []string
	Username   string
	Credential string
}

// Secrets contains immutable startup/reload secret values without serialization tags.
type Secrets struct {
	LogSalt    [32]byte
	ICEServers []RuntimeICEServer
}
