package session

import "fmt"

// State is a coarse single-owner session state.
type State uint8

const (
	// StateAccepted is a newly accepted signaling transport.
	StateAccepted State = iota + 1
	// StateSignalAuthenticated has a valid committed hello.
	StateSignalAuthenticated
	// StateAdmissionReserved holds a bounded inactive generation.
	StateAdmissionReserved
	// StateConfigured has sent immutable negotiation policy.
	StateConfigured
	// StateOfferReceived has accepted an authenticated offer.
	StateOfferReceived
	// StateNegotiating owns a PeerConnection.
	StateNegotiating
	// StateChannelsOpen has both exact DataChannels.
	StateChannelsOpen
	// StateControlAuthenticating is verifying mutual proofs.
	StateControlAuthenticating
	// StateActive is promoted into exact address routes.
	StateActive
	// StateClosing is performing idempotent bounded teardown.
	StateClosing
	// StateClosed has released all owned resources.
	StateClosed
)

// String returns the fixed public-safe state name used by observability.
func (state State) String() string {
	switch state {
	case StateAccepted:
		return "accepted"
	case StateSignalAuthenticated:
		return "signal_authenticated"
	case StateAdmissionReserved:
		return "admission_reserved"
	case StateConfigured:
		return "configured"
	case StateOfferReceived:
		return "offer_received"
	case StateNegotiating:
		return "negotiating"
	case StateChannelsOpen:
		return "channels_open"
	case StateControlAuthenticating:
		return "control_authenticating"
	case StateActive:
		return "active"
	case StateClosing:
		return "closing"
	case StateClosed:
		return "closed"
	default:
		return "unknown"
	}
}

// Transition applies the exhaustive pure state transition table.
func Transition(current State, event Event) (State, error) {
	if event == EventClose {
		if current == StateClosed || current == StateClosing {
			return current, nil
		}
		if current >= StateAccepted && current < StateClosed {
			return StateClosing, nil
		}
	}
	switch {
	case current == StateAccepted && event == EventValidHello:
		return StateSignalAuthenticated, nil
	case current == StateSignalAuthenticated && event == EventReservationAcquired:
		return StateAdmissionReserved, nil
	case current == StateAdmissionReserved && event == EventConfigSent:
		return StateConfigured, nil
	case current == StateConfigured && event == EventValidOffer:
		return StateOfferReceived, nil
	case current == StateOfferReceived && event == EventPeerStarted:
		return StateNegotiating, nil
	case current == StateNegotiating && event == EventChannelsOpen:
		return StateChannelsOpen, nil
	case current == StateChannelsOpen && event == EventChallengeSent:
		return StateControlAuthenticating, nil
	case current == StateControlAuthenticating && event == EventMutualAuthComplete:
		return StateActive, nil
	case current == StateClosing && event == EventTeardownComplete:
		return StateClosed, nil
	default:
		return current, fmt.Errorf("%w: state %d event %d", ErrInvalidTransition, current, event)
	}
}

// ICEState tracks the orthogonal remote trickle completion flag.
type ICEState struct{ complete bool }

// AcceptCandidate accepts one remote candidate only in post-offer states.
func (state *ICEState) AcceptCandidate(current State) error {
	if state.complete {
		return ErrICEAfterCompletion
	}
	if current < StateOfferReceived || current > StateActive {
		return ErrInvalidTransition
	}
	return nil
}

// Complete accepts remote ICE completion exactly once in post-offer states.
func (state *ICEState) Complete(current State) error {
	if state.complete {
		return ErrDuplicateICECompletion
	}
	if current < StateOfferReceived || current > StateActive {
		return ErrInvalidTransition
	}
	state.complete = true
	return nil
}

// CompleteValue reports whether completion was accepted.
func (state ICEState) CompleteValue() bool { return state.complete }
