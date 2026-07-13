package session

import "errors"

var (
	// ErrInvalidTransition reports an event not allowed by the current state.
	ErrInvalidTransition = errors.New("invalid session transition")
	// ErrDuplicateICECompletion reports a repeated completion event.
	ErrDuplicateICECompletion = errors.New("duplicate ICE completion")
	// ErrICEAfterCompletion reports a candidate after completion.
	ErrICEAfterCompletion = errors.New("ICE candidate after completion")
	// ErrDeviceAlreadyConnected is the cross-layer admission duplicate classification.
	ErrDeviceAlreadyConnected = errors.New("device session already exists")
	// ErrSessionCapacity is the cross-layer bounded admission classification.
	ErrSessionCapacity = errors.New("gateway session capacity reached")
)
