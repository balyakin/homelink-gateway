// Command reportcheck validates same-commit laboratory gate reports.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"
)

var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

type report struct {
	SchemaVersion int                `json:"schema_version"`
	Kind          string             `json:"kind"`
	Commit        string             `json:"commit"`
	Status        string             `json:"status"`
	StartedAt     string             `json:"started_at"`
	FinishedAt    string             `json:"finished_at"`
	Environment   map[string]string  `json:"environment"`
	Checks        map[string]bool    `json:"checks"`
	Measurements  map[string]float64 `json:"measurements"`
	Evidence      []string           `json:"evidence"`
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: reportcheck <physical-iphone|n100-slo> <commit> <report.json>")
		os.Exit(2)
	}
	// The CI/lab harness supplies the report artifact path.
	//nolint:gosec // G304: this read-only path is an explicit command argument
	data, err := os.ReadFile(os.Args[3])
	if err == nil {
		err = validateReport(data, os.Args[1], os.Args[2])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "reportcheck: report is missing or invalid")
		os.Exit(1)
	}
}

func validateReport(data []byte, kind, commit string) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var value report
	if err := decoder.Decode(&value); err != nil {
		return errors.New("decode report")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("report has trailing data")
	}
	started, startErr := time.Parse(time.RFC3339, value.StartedAt)
	finished, finishErr := time.Parse(time.RFC3339, value.FinishedAt)
	if value.SchemaVersion != 1 || kind != "physical-iphone" && kind != "n100-slo" ||
		value.Kind != kind || value.Commit != commit || !commitPattern.MatchString(value.Commit) ||
		value.Status != "passed" || startErr != nil || finishErr != nil || !finished.After(started) ||
		len(value.Environment) == 0 || len(value.Evidence) == 0 {
		return errors.New("invalid report metadata")
	}
	for _, path := range value.Evidence {
		if path == "" {
			return errors.New("empty evidence path")
		}
	}
	if kind == "physical-iphone" {
		return validatePhysical(value)
	}
	return validateSLO(value)
}

func validatePhysical(value report) error {
	requiredEnvironment := []string{"iphone_model", "ios_version", "network", "turn_version"}
	requiredChecks := []string{
		"pion_smoke", "direct_host", "direct_srflx", "turn_udp", "turn_tls_tcp",
		"exact_channel_properties", "unreliable_no_retransmit", "malformed_channel_rejected",
		"extra_channel_rejected", "fifth_capacity", "duplicate_device", "wifi_clean_reconnect",
		"wifi_unclean_reconnect", "cellular_clean_reconnect", "cellular_unclean_reconnect",
		"mixed_traffic_30m", "no_plaintext_fallback",
	}
	for _, key := range requiredEnvironment {
		if value.Environment[key] == "" {
			return errors.New("missing physical environment")
		}
	}
	for _, key := range requiredChecks {
		if !value.Checks[key] {
			return errors.New("physical check failed")
		}
	}
	requiredMeasurements := []string{
		"unreliable_messages_sent", "unreliable_retransmissions", "unreliable_induced_loss_percent",
		"simultaneous_devices", "mixed_traffic_minutes", "cross_delivery_packets",
	}
	for _, key := range requiredMeasurements {
		if _, exists := value.Measurements[key]; !exists {
			return errors.New("missing physical measurement")
		}
	}
	if value.Measurements["unreliable_messages_sent"] < 1000 ||
		value.Measurements["unreliable_retransmissions"] != 0 ||
		value.Measurements["unreliable_induced_loss_percent"] < 1 ||
		value.Measurements["simultaneous_devices"] != 4 || value.Measurements["mixed_traffic_minutes"] < 30 ||
		value.Measurements["cross_delivery_packets"] != 0 {
		return errors.New("physical measurement failed")
	}
	return nil
}

func validateSLO(value report) error {
	requiredEnvironment := []string{
		"hardware", "kernel", "go_version", "network_path", "topology", "cpu_governor",
	}
	for _, key := range requiredEnvironment {
		if value.Environment[key] == "" {
			return errors.New("missing SLO environment")
		}
	}
	minimums := map[string]float64{
		"direct_one_mbps": 80, "direct_four_aggregate_mbps": 160, "turn_one_mbps": 30,
	}
	maximums := map[string]float64{
		"rtt_overhead_p95_ms": 30, "hello_active_direct_p95_s": 8, "hello_active_turn_p95_s": 12,
		"rss_four_sessions_mib": 256, "rss_growth_percent": 10,
		"valid_load_drops": 0, "cross_delivery_packets": 0, "owned_worker_leaks": 0,
		"deadlocks": 0,
	}
	for key, minimum := range minimums {
		if value.Measurements[key] < minimum {
			return errors.New("SLO minimum failed")
		}
	}
	for key, maximum := range maximums {
		measurement, exists := value.Measurements[key]
		if !exists || measurement < 0 || measurement > maximum {
			return errors.New("SLO maximum failed")
		}
	}
	return nil
}
