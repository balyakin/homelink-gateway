package pion

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/pion/ice/v4"
	"github.com/pion/sdp/v3"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

// ErrBadSDP is the payload-free session-description rejection.
var ErrBadSDP = errors.New("unsupported session description")

// ErrBadCandidate is the payload-free ICE candidate rejection.
var ErrBadCandidate = errors.New("invalid ICE candidate")

// ErrCandidateQueueFull reports a bounded local ICE callback overflow.
var ErrCandidateQueueFull = errors.New("local ICE candidate queue full")

type validatedSDP struct {
	mid                string
	embeddedCandidates int
}

func validateOfferSDP(raw string) (validatedSDP, error) {
	if len(raw) < 1 || len(raw) > 163840 {
		return validatedSDP{}, ErrBadSDP
	}
	var description sdp.SessionDescription
	if err := description.Unmarshal([]byte(raw)); err != nil || len(description.MediaDescriptions) != 1 {
		return validatedSDP{}, ErrBadSDP
	}
	media := description.MediaDescriptions[0]
	if media.MediaName.Media != "application" ||
		!equalStrings(media.MediaName.Protos, []string{"UDP", "DTLS", "SCTP"}) ||
		!equalStrings(media.MediaName.Formats, []string{"webrtc-datachannel"}) {
		return validatedSDP{}, ErrBadSDP
	}
	for _, attribute := range description.Attributes {
		if attribute.IsICECandidate() {
			return validatedSDP{}, ErrBadSDP
		}
	}
	attributes := append(append([]sdp.Attribute(nil), description.Attributes...), media.Attributes...)
	forbidden := map[string]struct{}{"rid": {}, "simulcast": {}, "ssrc": {}, "ssrc-group": {}, "rtpmap": {}, "extmap": {}}
	for _, attribute := range attributes {
		if _, found := forbidden[attribute.Key]; found {
			return validatedSDP{}, ErrBadSDP
		}
	}
	fingerprint, fingerprintCount := exactAttribute(attributes, "fingerprint")
	fingerprintFields := strings.Fields(fingerprint)
	if fingerprintCount != 1 || len(fingerprintFields) != 2 ||
		fingerprintFields[0] != "sha-256" || fingerprintFields[1] == "" {
		return validatedSDP{}, ErrBadSDP
	}
	setup, setupCount := exactAttribute(attributes, "setup")
	if setupCount != 1 || setup != "actpass" {
		return validatedSDP{}, ErrBadSDP
	}
	ufrag, ufragCount := exactAttribute(attributes, "ice-ufrag")
	pwd, pwdCount := exactAttribute(attributes, "ice-pwd")
	if ufragCount != 1 || pwdCount != 1 || ufrag == "" || pwd == "" {
		return validatedSDP{}, ErrBadSDP
	}
	sctpPort, sctpCount := exactAttribute(attributes, "sctp-port")
	port, portErr := strconv.ParseUint(sctpPort, 10, 16)
	if sctpCount != 1 || portErr != nil || port == 0 {
		return validatedSDP{}, ErrBadSDP
	}
	mid, midCount := exactAttribute(media.Attributes, "mid")
	if midCount != 1 || mid == "" {
		return validatedSDP{}, ErrBadSDP
	}
	iceOptions, iceOptionCount := exactAttribute(attributes, "ice-options")
	if iceOptionCount != 1 || !containsToken(iceOptions, "trickle") {
		return validatedSDP{}, ErrBadSDP
	}
	if _, completionCount := exactAttribute(attributes, "end-of-candidates"); completionCount != 0 {
		return validatedSDP{}, ErrBadSDP
	}
	embedded := 0
	for _, attribute := range media.Attributes {
		if !attribute.IsICECandidate() {
			continue
		}
		embedded++
		if embedded > 128 || len(attribute.Value) > 8192 {
			return validatedSDP{}, ErrBadSDP
		}
		if _, err := ice.UnmarshalCandidate(attribute.Value); err != nil {
			return validatedSDP{}, ErrBadSDP
		}
	}
	return validatedSDP{mid: mid, embeddedCandidates: embedded}, nil
}

func validateRemoteCandidate(candidate homelinkv1.ICECandidate, mid string) error {
	missingTarget := candidate.SDPMid == nil && candidate.SDPMLineIndex == nil
	if candidate.Candidate == "" || len(candidate.Candidate) > 8192 || missingTarget {
		return ErrBadCandidate
	}
	if candidate.SDPMid != nil && *candidate.SDPMid != mid {
		return ErrBadCandidate
	}
	if candidate.SDPMLineIndex != nil && *candidate.SDPMLineIndex != 0 {
		return ErrBadCandidate
	}
	if _, err := ice.UnmarshalCandidate(candidate.Candidate); err != nil {
		return ErrBadCandidate
	}
	return nil
}

func exactAttribute(attributes []sdp.Attribute, key string) (string, int) {
	value, count := "", 0
	for _, attribute := range attributes {
		if attribute.Key == key {
			value, count = attribute.Value, count+1
		}
	}
	return value, count
}
func equalStrings(left, right []string) bool {
	return slices.Equal(left, right)
}
func containsToken(value, token string) bool {
	for _, current := range strings.Fields(value) {
		if current == token {
			return true
		}
	}
	return false
}
