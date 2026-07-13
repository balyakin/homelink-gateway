package main

import (
	"encoding/json"
	"testing"
)

func TestValidateSLOReport(t *testing.T) {
	value := report{
		SchemaVersion: 1, Kind: "n100-slo", Commit: "0123456789abcdef0123456789abcdef01234567", Status: "passed",
		StartedAt: "2026-07-13T00:00:00Z", FinishedAt: "2026-07-13T01:00:00Z",
		Environment: map[string]string{
			"hardware": "Intel N100", "kernel": "6.8", "go_version": "go1.26.5",
			"network_path": "wired", "topology": "lab", "cpu_governor": "performance",
		},
		Measurements: map[string]float64{
			"direct_one_mbps": 80, "direct_four_aggregate_mbps": 160, "turn_one_mbps": 30,
			"rtt_overhead_p95_ms": 30, "hello_active_direct_p95_s": 8, "hello_active_turn_p95_s": 12,
			"rss_four_sessions_mib": 256, "rss_growth_percent": 10, "valid_load_drops": 0,
			"cross_delivery_packets": 0, "owned_worker_leaks": 0, "deadlocks": 0,
		},
		Evidence: []string{"artifacts/raw-samples.json"},
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateReport(encoded, value.Kind, value.Commit); err != nil {
		t.Fatalf("validateReport() error = %v", err)
	}
	value.Measurements["turn_one_mbps"] = 29.9
	encoded, _ = json.Marshal(value)
	if err := validateReport(encoded, value.Kind, value.Commit); err == nil {
		t.Fatal("below-threshold report accepted")
	}
}

func TestValidatePhysicalReportAndMetadata(t *testing.T) {
	value := report{
		SchemaVersion: 1, Kind: "physical-iphone", Commit: "0123456789abcdef0123456789abcdef01234567",
		Status: "passed", StartedAt: "2026-07-13T00:00:00Z", FinishedAt: "2026-07-13T00:30:00Z",
		Environment: map[string]string{
			"iphone_model": "test", "ios_version": "test", "network": "wifi/cellular", "turn_version": "test",
		},
		Checks: map[string]bool{
			"pion_smoke": true, "direct_host": true, "direct_srflx": true, "turn_udp": true,
			"turn_tls_tcp": true, "exact_channel_properties": true, "unreliable_no_retransmit": true,
			"malformed_channel_rejected": true, "extra_channel_rejected": true, "fifth_capacity": true,
			"duplicate_device": true, "wifi_clean_reconnect": true, "wifi_unclean_reconnect": true,
			"cellular_clean_reconnect": true, "cellular_unclean_reconnect": true,
			"mixed_traffic_30m": true, "no_plaintext_fallback": true,
		},
		Measurements: map[string]float64{
			"unreliable_messages_sent": 1000, "unreliable_retransmissions": 0,
			"unreliable_induced_loss_percent": 1, "simultaneous_devices": 4,
			"mixed_traffic_minutes": 30, "cross_delivery_packets": 0,
		},
		Evidence: []string{"artifacts/physical/raw.json"},
	}
	encoded, _ := json.Marshal(value)
	if err := validateReport(encoded, value.Kind, value.Commit); err != nil {
		t.Fatalf("validateReport() error = %v", err)
	}
	if err := validateReport(append(encoded, []byte("{}")...), value.Kind, value.Commit); err == nil {
		t.Fatal("trailing report document accepted")
	}
}
