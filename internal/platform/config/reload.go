package config

import (
	"reflect"
	"slices"
)

// RestartOnlyDiff returns sorted YAML paths that cannot change on SIGHUP.
func RestartOnlyDiff(current, candidate Config) []string {
	currentLevel, candidateLevel := current.Logging.Level, candidate.Logging.Level
	current.Logging.Level, candidate.Logging.Level = "", ""
	if reflect.DeepEqual(current, candidate) {
		return nil
	}
	current.Logging.Level, candidate.Logging.Level = currentLevel, candidateLevel
	var differences []string
	if current.Version != candidate.Version {
		differences = append(differences, "version")
	}
	if !reflect.DeepEqual(current.Listen, candidate.Listen) {
		differences = append(differences, "listen")
	}
	if !reflect.DeepEqual(current.Public, candidate.Public) {
		differences = append(differences, "public")
	}
	if !reflect.DeepEqual(current.Signaling, candidate.Signaling) {
		differences = append(differences, "signaling")
	}
	if !reflect.DeepEqual(current.WebRTC, candidate.WebRTC) {
		differences = append(differences, "webrtc")
	}
	if !reflect.DeepEqual(current.Network, candidate.Network) {
		differences = append(differences, "network")
	}
	if !reflect.DeepEqual(current.Devices, candidate.Devices) {
		differences = append(differences, "devices")
	}
	if !reflect.DeepEqual(current.Security, candidate.Security) {
		differences = append(differences, "security")
	}
	if !reflect.DeepEqual(current.RateLimit, candidate.RateLimit) {
		differences = append(differences, "rate_limit")
	}
	currentLogging, candidateLogging := current.Logging, candidate.Logging
	currentLogging.Level, candidateLogging.Level = "", ""
	if !reflect.DeepEqual(currentLogging, candidateLogging) {
		differences = append(differences, "logging")
	}
	slices.Sort(differences)
	return differences
}
