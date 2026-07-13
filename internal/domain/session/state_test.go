package session

import (
	"errors"
	"testing"
)

func TestTransitionHappyPathAndMatrix(t *testing.T) {
	path := []struct {
		state State
		event Event
		want  State
	}{
		{StateAccepted, EventValidHello, StateSignalAuthenticated},
		{StateSignalAuthenticated, EventReservationAcquired, StateAdmissionReserved},
		{StateAdmissionReserved, EventConfigSent, StateConfigured},
		{StateConfigured, EventValidOffer, StateOfferReceived},
		{StateOfferReceived, EventPeerStarted, StateNegotiating},
		{StateNegotiating, EventChannelsOpen, StateChannelsOpen},
		{StateChannelsOpen, EventChallengeSent, StateControlAuthenticating},
		{StateControlAuthenticating, EventMutualAuthComplete, StateActive},
		{StateActive, EventClose, StateClosing},
		{StateClosing, EventTeardownComplete, StateClosed},
	}
	for _, testCase := range path {
		// ARRANGE

		// ACT
		got, err := Transition(testCase.state, testCase.event)

		// ASSERT
		if err != nil || got != testCase.want {
			t.Fatalf("Transition(%d, %d) = %d, %v", testCase.state, testCase.event, got, err)
		}
	}
	for state := StateAccepted; state <= StateClosed; state++ {
		for event := EventValidHello; event <= EventTeardownComplete; event++ {
			_, _ = Transition(state, event)
		}
	}
	for _, state := range []State{StateClosing, StateClosed} {
		got, err := Transition(state, EventClose)
		if err != nil || got != state {
			t.Fatalf("Transition(idempotent close) = %d, %v", got, err)
		}
	}
	if _, err := Transition(StateAccepted, EventConfigSent); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("Transition() error = %v", err)
	}
}

func TestICEState(t *testing.T) {
	// ARRANGE
	var state ICEState

	// ACT
	err := state.AcceptCandidate(StateOfferReceived)

	// ASSERT
	if err != nil {
		t.Fatalf("AcceptCandidate() error = %v", err)
	}
	if err := state.Complete(StateActive); err != nil || !state.CompleteValue() {
		t.Fatalf("Complete() error = %v", err)
	}
	if err := state.AcceptCandidate(StateActive); !errors.Is(err, ErrICEAfterCompletion) {
		t.Fatalf("AcceptCandidate() error = %v", err)
	}
	if err := state.Complete(StateActive); !errors.Is(err, ErrDuplicateICECompletion) {
		t.Fatalf("Complete() error = %v", err)
	}
	var early ICEState
	if err := early.AcceptCandidate(StateConfigured); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("AcceptCandidate() error = %v", err)
	}
	if err := early.Complete(StateConfigured); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("Complete() error = %v", err)
	}
}

func TestStateString(t *testing.T) {
	want := []string{"unknown", "accepted", "signal_authenticated", "admission_reserved", "configured", "offer_received", "negotiating", "channels_open", "control_authenticating", "active", "closing", "closed"}
	for value, expected := range want {
		if got := State(value).String(); got != expected {
			t.Fatalf("State(%d).String()=%q want %q", value, got, expected)
		}
	}
	if got := State(255).String(); got != "unknown" {
		t.Fatalf("unknown String=%q", got)
	}
}
