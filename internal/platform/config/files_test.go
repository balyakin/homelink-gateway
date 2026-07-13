package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOwnedFileGuardsAndSuccess(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.yaml")
	if err := os.WriteFile(path, []byte(validYAML), 0o640); err != nil {
		t.Fatal(err)
	}
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	loaded, err := loadOwned(context.Background(), path, uid, gid, NewValidator())
	if err != nil || loaded.Version != 1 {
		t.Fatalf("loadOwned=%+v, %v", loaded, err)
	}
	if err := os.Chmod(path, 0o640|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOwned(context.Background(), path, uid, gid, NewValidator()); err == nil {
		t.Fatal("setuid config mode accepted")
	}
	if _, err := loadOwned(context.Background(), path, uid, gid, NewValidator(), NewValidator()); err == nil {
		t.Fatal("two validators accepted")
	}
	if _, err := loadOwned(context.Background(), path, uid, gid, nil); err == nil {
		t.Fatal("nil validator accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOwned(context.Background(), path, uid, gid, NewValidator()); err == nil {
		t.Fatal("bad mode accepted")
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOwned(context.Background(), link, uid, gid, NewValidator()); err == nil {
		t.Fatal("symlink accepted")
	}
	oversize := filepath.Join(directory, "large")
	if err := os.WriteFile(oversize, make([]byte, maxConfigBytes+1), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOwned(context.Background(), oversize, uid, gid, NewValidator()); err == nil {
		t.Fatal("oversize accepted")
	}
	canceled, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("stop")
	cancel(cause)
	if _, err := loadOwned(canceled, path, uid, gid); !errors.Is(err, cause) {
		t.Fatalf("canceled=%v", err)
	}
	if _, err := Load(canceled, path); !errors.Is(err, cause) {
		t.Fatalf("Load(canceled)=%v", err)
	}
	if _, err := loadOwned(context.Background(), filepath.Join(directory, "missing"), uid, gid); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestVerifyNetworkEnvironmentOwned(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "network.env")
	value := Config{Network: NetworkConfig{TUNName: "hlink0", WAN: "eth0"}}
	if err := os.WriteFile(path, []byte("TUN_NAME=hlink0\nWAN_IF=eth0\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := verifyNetworkEnvironmentOwned(
		context.Background(), value, path, uint32(os.Getuid()), uint32(os.Getgid()),
	); err != nil {
		t.Fatalf("verifyNetworkEnvironmentOwned() error = %v", err)
	}
	if err := os.WriteFile(path, []byte("TUN_NAME=hlink0\nWAN_IF=wrong\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := verifyNetworkEnvironmentOwned(
		context.Background(), value, path, uint32(os.Getuid()), uint32(os.Getgid()),
	); err == nil {
		t.Fatal("mismatched network environment accepted")
	}
}

func TestSecretLoadingAndCredentialText(t *testing.T) {
	directory := t.TempDir()
	saltPath := filepath.Join(directory, "salt")
	salt := []byte("0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(saltPath, salt, 0o640); err != nil {
		t.Fatal(err)
	}
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	value, err := readSecureFileOwned(context.Background(), saltPath, uid, gid, 32, 32)
	if err != nil || string(value) != string(salt) {
		t.Fatalf("readSecureFileOwned=%q %v", value, err)
	}
	loaded, err := loadSecretsOwned(context.Background(), Config{Logging: LoggingConfig{SaltFile: saltPath}}, uid, gid)
	if err != nil || loaded.LogSalt == [32]byte{} || loaded.ICEServers == nil {
		t.Fatalf("loadSecretsOwned=%+v %v", loaded, err)
	}
	bad := Config{Logging: LoggingConfig{SaltFile: saltPath}, WebRTC: WebRTCConfig{ICEServers: []ICEServerConfig{{URLs: []string{"turn:x"}, CredentialFile: filepath.Join(directory, "credential")}}}}
	if _, err := loadSecretsOwned(context.Background(), bad, uid, gid); err == nil {
		t.Fatal("credential outside fixed directory accepted")
	}
	if err := os.Chmod(saltPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecureFileOwned(context.Background(), saltPath, uid, gid, 32, 32); err == nil {
		t.Fatal("bad secret mode accepted")
	}
	canceled, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("stop"))
	if _, err := readSecureFileOwned(canceled, saltPath, uid, gid, 1, 32); err == nil {
		t.Fatal("canceled secret read accepted")
	}
	if _, err := LoadSecrets(canceled, Config{}, gid); err == nil {
		t.Fatal("LoadSecrets canceled accepted")
	}
	if _, err := readSecureFile(canceled, saltPath, gid, 1, 32); err == nil {
		t.Fatal("readSecureFile canceled accepted")
	}
	for input, want := range map[string]string{"secret": "secret", "secret\n": "secret", "secret\r\n": "secret"} {
		got, err := trimCredential([]byte(input))
		if err != nil || got != want {
			t.Fatalf("trimCredential(%q)=%q,%v", input, got, err)
		}
	}
	for _, input := range []string{"", " secret", "secret ", "\n", "secret\n\n", "secret\x00"} {
		if value, err := trimCredential([]byte(input)); err == nil {
			t.Fatalf("trimCredential(%q)=%q", input, value)
		}
	}
}

func TestSemanticHelpersAndAllRestartGroups(t *testing.T) {
	for _, origin := range [][]string{{"https://example.com"}, {"https://example.com:8443"}} {
		if err := validateOrigins(origin); err != nil {
			t.Fatalf("validateOrigins(%v)=%v", origin, err)
		}
	}
	for _, origin := range [][]string{{"https://example.com", "https://example.com/"}, {"http://example.com"}, {"https://u@example.com"}, {"https://example.com/path"}} {
		if err := validateOrigins(origin); err == nil {
			t.Fatalf("validateOrigins(%v)=nil", origin)
		}
	}
	turn := WebRTCConfig{ICETransportPolicy: "relay", ICEServers: []ICEServerConfig{{URLs: []string{"turn:turn.example.com:3478?transport=udp", "turns:turn.example.com:5349?transport=tcp"}, Username: "homelink", CredentialFile: "/etc/homelink/secrets/turn"}}}
	if err := validateICEServers(turn); err != nil {
		t.Fatalf("valid TURN=%v", err)
	}
	turn.ICEServers[0].Username = "bad\n"
	if err := validateICEServers(turn); err == nil {
		t.Fatal("control username accepted")
	}
	turn.ICEServers[0].Username = "homelink"
	turn.ICEServers[0].URLs = []string{"turn:user%40turn.example.com:3478"}
	if err := validateICEServers(turn); err == nil {
		t.Fatal("percent-encoded ICE userinfo accepted")
	}
	stun := WebRTCConfig{ICETransportPolicy: "all", ICEServers: []ICEServerConfig{{
		URLs: []string{"stun:stun.example.com:3478?transport=udp"},
	}}}
	if err := validateICEServers(stun); err == nil {
		t.Fatal("STUN query accepted")
	}
	current := decodedValidConfig(t)
	mutations := []func(*Config){func(v *Config) { v.Public.SignalingURL = "wss://other.example/v1/signal" }, func(v *Config) { v.Signaling.AllowedOrigins = []string{"https://example.com"} }, func(v *Config) { v.WebRTC.EnableUDP6 = true }, func(v *Config) { v.Devices.MaxActiveSessions = 3 }, func(v *Config) { v.Security.DeadAfterSec = 31 }, func(v *Config) { v.RateLimit.SourceBurst = 4 }, func(v *Config) { v.Logging.Format = "text" }}
	for _, mutate := range mutations {
		candidate := current
		mutate(&candidate)
		if len(RestartOnlyDiff(current, candidate)) == 0 {
			t.Fatal("restart-only mutation missed")
		}
	}
	if got := RestartOnlyDiff(current, current); got != nil {
		t.Fatalf("identical diff=%v", got)
	}
	if !validSecretText("value") || validSecretText("") || validSecretText("bad\n") {
		t.Fatal("validSecretText classification")
	}
	if strings.Contains(strings.Join(current.Public.BootstrapBypassIPs, ","), "secret") {
		t.Fatal("impossible")
	}
}
