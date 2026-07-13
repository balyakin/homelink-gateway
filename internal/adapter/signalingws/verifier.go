package signalingws

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

var (
	// ErrReplay reports a duplicate, zero, or decreasing sequence.
	ErrReplay = errors.New("signaling sequence replay")
	// ErrCommitAlreadyCalled reports repeated commit of one verified envelope.
	ErrCommitAlreadyCalled = errors.New("verified envelope commit already called")
	// ErrStaleCommit reports commit after a newer verification was committed.
	ErrStaleCommit = errors.New("verified envelope commit is stale")
	// ErrTimestampWindow reports a signed envelope outside the inclusive time window.
	ErrTimestampWindow = errors.New("signaling timestamp outside allowed window")
)

// VerifiedEnvelope exposes type-specific decode followed by one replay commit.
type VerifiedEnvelope interface {
	DecodePayload(target any) error
	Commit() error
}

// Verifier owns the replay state of exactly one WebSocket connection.
type Verifier struct {
	mutex        sync.Mutex
	sessionID    string
	lastSequence uint64
}

// NewVerifier constructs connection-local replay state.
func NewVerifier() *Verifier { return &Verifier{} }

// Verify authenticates an envelope without mutating replay state.
func (verifier *Verifier) Verify(
	ctx context.Context,
	envelope homelinkv1.Envelope,
	psk [32]byte,
	now time.Time,
) (VerifiedEnvelope, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	if err := envelope.ValidateBasic(); err != nil {
		return nil, err
	}
	// HMAC deliberately precedes timestamp, sequence, type and UUID classification.
	if err := homelinkv1.VerifyEnvelopeMAC(envelope, psk); err != nil {
		return nil, err
	}
	if !homelinkv1.IsCanonicalUUIDv4(envelope.SessionID) {
		return nil, homelinkv1.ErrInvalidEnvelope
	}
	minMS, maxMS := now.Add(-120*time.Second).UnixMilli(), now.Add(120*time.Second).UnixMilli()
	if envelope.TimestampMS < minMS || envelope.TimestampMS > maxMS {
		return nil, ErrTimestampWindow
	}
	payload, err := envelope.DecodePayload()
	if err != nil {
		return nil, err
	}
	verifier.mutex.Lock()
	last, sessionID := verifier.lastSequence, verifier.sessionID
	verifier.mutex.Unlock()
	if sessionID != "" && envelope.SessionID != sessionID {
		return nil, homelinkv1.ErrInvalidEnvelope
	}
	if last == 0 && envelope.Sequence != 1 || last != 0 && (envelope.Sequence == 0 || envelope.Sequence <= last) {
		return nil, ErrReplay
	}
	return &verifiedEnvelope{owner: verifier, envelope: envelope, payload: payload, expectedLast: last}, nil
}

type verifiedEnvelope struct {
	owner        *Verifier
	envelope     homelinkv1.Envelope
	payload      []byte
	expectedLast uint64
	mutex        sync.Mutex
	committed    bool
}

func (verified *verifiedEnvelope) DecodePayload(target any) error {
	if target == nil {
		return errors.New("payload target is required")
	}
	shape, ok := incomingShape(homelinkv1.SignalType(verified.envelope.Type))
	if !ok {
		return fmt.Errorf("%w: unknown incoming signal type", homelinkv1.ErrInvalidPayload)
	}
	return homelinkv1.StrictDecode(verified.payload, shape, target)
}

func (verified *verifiedEnvelope) Commit() error {
	verified.mutex.Lock()
	defer verified.mutex.Unlock()
	if verified.committed {
		return ErrCommitAlreadyCalled
	}
	verified.owner.mutex.Lock()
	defer verified.owner.mutex.Unlock()
	if verified.owner.lastSequence != verified.expectedLast ||
		verified.owner.sessionID != "" && verified.owner.sessionID != verified.envelope.SessionID {
		return ErrStaleCommit
	}
	verified.owner.lastSequence = verified.envelope.Sequence
	if verified.owner.sessionID == "" {
		verified.owner.sessionID = verified.envelope.SessionID
	}
	verified.committed = true
	return nil
}

func incomingShape(messageType homelinkv1.SignalType) (homelinkv1.JSONShape, bool) {
	switch messageType {
	case homelinkv1.SignalClientHello:
		return homelinkv1.HelloShape, true
	case homelinkv1.SignalClientOffer:
		return homelinkv1.SessionDescriptionShape, true
	case homelinkv1.SignalClientICE:
		return homelinkv1.ICECandidateShape, true
	case homelinkv1.SignalClientICEComplete, homelinkv1.SignalClientClose:
		return homelinkv1.EmptyPayloadShape, true
	default:
		return homelinkv1.JSONShape{}, false
	}
}
