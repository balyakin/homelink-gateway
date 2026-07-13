package config

import (
	"slices"
	"testing"
)

func TestRestartOnlyDiff(t *testing.T) {
	// ARRANGE
	current := decodedValidConfig(t)
	candidate := current
	candidate.Logging.Level = "debug"

	// ACT
	diff := RestartOnlyDiff(current, candidate)

	// ASSERT
	if len(diff) != 0 {
		t.Fatalf("RestartOnlyDiff(log level) = %v", diff)
	}
	candidate = current
	candidate.Network.WAN = "eth0"
	candidate.Listen.MaxHeaderBytes = 1
	diff = RestartOnlyDiff(current, candidate)
	if !slices.Equal(diff, []string{"listen", "network"}) {
		t.Fatalf("RestartOnlyDiff() = %v", diff)
	}
	candidate = current
	candidate.Version = 2
	if diff := RestartOnlyDiff(current, candidate); !slices.Equal(diff, []string{"version"}) {
		t.Fatalf("RestartOnlyDiff(version) = %v", diff)
	}
}
