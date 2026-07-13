package signalingws

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

var (
	// ErrSequenceExhausted reports completed use of the uint64 sequence space.
	ErrSequenceExhausted = errors.New("outgoing signaling sequence exhausted")
	// ErrSignalingMessageTooLarge reports a payload or envelope beyond fixed limits.
	ErrSignalingMessageTooLarge = errors.New("signaling message too large")
)

// Clock supplies the timestamp for serialized outgoing envelopes.
type Clock interface{ Now() time.Time }
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// Writer serializes all signed outgoing writes for one connection.
type Writer struct {
	connection *websocket.Conn
	psk        [32]byte
	sessionID  string
	nextSeq    uint64
	mutex      sync.Mutex
	clock      Clock
}

// NewWriter validates and owns one connection-local signing sequence.
func NewWriter(connection *websocket.Conn, psk [32]byte, sessionID string, clock Clock) (*Writer, error) {
	if connection == nil || psk == [32]byte{} || !homelinkv1.IsCanonicalUUIDv4(sessionID) || clock == nil {
		return nil, errors.New("invalid signaling writer dependencies")
	}
	return &Writer{connection: connection, psk: psk, sessionID: sessionID, nextSeq: 1, clock: clock}, nil
}

// Send validates, signs, and serializes one outgoing payload.
func (writer *Writer) Send(
	ctx context.Context,
	messageType homelinkv1.SignalType,
	payload homelinkv1.OutgoingPayload,
) error {
	if err := homelinkv1.ValidateOutgoing(messageType, payload); err != nil {
		return fmt.Errorf("validate outgoing signaling payload: %w", err)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode signaling payload: %w", err)
	}
	writer.mutex.Lock()
	defer writer.mutex.Unlock()
	if writer.nextSeq == 0 {
		return ErrSequenceExhausted
	}
	sequence := writer.nextSeq
	envelope := makeEnvelope(messageType, writer.sessionID, body, sequence, writer.clock.Now())
	envelope.MACB64U, err = homelinkv1.SignEnvelope(envelope, writer.psk)
	if err != nil {
		return fmt.Errorf("sign signaling envelope: %w", err)
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("encode signaling envelope: %w", err)
	}
	if len(body) > homelinkv1.MaxSignalingPayloadLen || len(encoded) > homelinkv1.MaxSignalingMessageLen {
		return ErrSignalingMessageTooLarge
	}
	if err := writer.connection.Write(ctx, websocket.MessageText, encoded); err != nil {
		return fmt.Errorf("write signaling envelope: %w", err)
	}
	if sequence == math.MaxUint64 {
		writer.nextSeq = 0
	} else {
		writer.nextSeq++
	}
	return nil
}

func makeEnvelope(
	messageType homelinkv1.SignalType,
	sessionID string,
	payload []byte,
	sequence uint64,
	now time.Time,
) homelinkv1.Envelope {
	return homelinkv1.Envelope{
		Version: 1, Type: string(messageType), SessionID: sessionID,
		Sequence: sequence, TimestampMS: now.UnixMilli(),
		PayloadB64U: base64.RawURLEncoding.EncodeToString(payload),
	}
}

func (writer *Writer) clearKey() { writer.mutex.Lock(); writer.psk = [32]byte{}; writer.mutex.Unlock() }
