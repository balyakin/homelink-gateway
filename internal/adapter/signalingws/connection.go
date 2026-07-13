package signalingws

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/coder/websocket"

	"github.com/balyakin/homelink-gateway/internal/application/session"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

var (
	// ErrConnectionAlreadyBound reports a repeated or post-close authentication bind.
	ErrConnectionAlreadyBound = errors.New("signaling connection already authenticated")
	// ErrConnectionNotBound reports an outgoing write before authentication.
	ErrConnectionNotBound = errors.New("signaling connection is not authenticated")
)

// Connection owns one upgraded WebSocket and its optional authenticated writer.
type Connection struct {
	connection     *websocket.Conn
	mutex          sync.Mutex
	writer         *Writer
	closed         bool
	releasePending func()
}

// NewConnection takes ownership of one upgraded WebSocket and pending-slot release.
func NewConnection(connection *websocket.Conn, releasePending func()) (*Connection, error) {
	if connection == nil {
		return nil, errors.New("WebSocket connection is required")
	}
	connection.SetReadLimit(homelinkv1.MaxSignalingMessageLen)
	return &Connection{connection: connection, releasePending: releasePending}, nil
}

// ReceiveEnvelope reads and strictly decodes one text signaling envelope.
func (connection *Connection) ReceiveEnvelope(ctx context.Context) (homelinkv1.Envelope, error) {
	messageType, data, err := connection.connection.Read(ctx)
	if err != nil {
		return homelinkv1.Envelope{}, fmt.Errorf("read signaling envelope: %w", err)
	}
	if messageType != websocket.MessageText || len(data) > homelinkv1.MaxSignalingMessageLen {
		return homelinkv1.Envelope{}, homelinkv1.ErrInvalidEnvelope
	}
	var envelope homelinkv1.Envelope
	if err := homelinkv1.StrictDecode(data, homelinkv1.EnvelopeShape, &envelope); err != nil {
		return homelinkv1.Envelope{}, err
	}
	if err := envelope.ValidateBasic(); err != nil {
		return homelinkv1.Envelope{}, err
	}
	return envelope, nil
}

// BindAuthenticated installs the sole signed writer and releases the pending slot.
func (connection *Connection) BindAuthenticated(_ context.Context, sessionID string, psk [32]byte) error {
	writer, err := NewWriter(connection.connection, psk, sessionID, systemClock{})
	if err != nil {
		return err
	}
	connection.mutex.Lock()
	if connection.closed || connection.writer != nil {
		connection.mutex.Unlock()
		writer.clearKey()
		return ErrConnectionAlreadyBound
	}
	connection.writer = writer
	release := connection.releasePending
	connection.releasePending = nil
	connection.mutex.Unlock()
	if release != nil {
		release()
	}
	return nil
}

// Send serializes one authenticated server signaling payload.
func (connection *Connection) Send(
	ctx context.Context,
	messageType homelinkv1.SignalType,
	payload homelinkv1.OutgoingPayload,
) error {
	connection.mutex.Lock()
	writer := connection.writer
	closed := connection.closed
	connection.mutex.Unlock()
	if writer == nil || closed {
		return ErrConnectionNotBound
	}
	return writer.Send(ctx, messageType, payload)
}

// Close performs a WebSocket close handshake without a reason string.
func (connection *Connection) Close(_ context.Context, code session.CloseCode) error {
	connection.markClosed()
	defer connection.releasePendingSlot()
	return connection.connection.Close(websocket.StatusCode(code), "")
}

// CloseNow immediately terminates the transport and clears secret state.
func (connection *Connection) CloseNow(context.Context) error {
	connection.markClosed()
	defer connection.releasePendingSlot()
	return connection.connection.CloseNow()
}
func (connection *Connection) markClosed() {
	connection.mutex.Lock()
	if connection.closed {
		connection.mutex.Unlock()
		return
	}
	connection.closed = true
	writer := connection.writer
	connection.mutex.Unlock()
	if writer != nil {
		writer.clearKey()
	}
}

func (connection *Connection) releasePendingSlot() {
	connection.mutex.Lock()
	release := connection.releasePending
	connection.releasePending = nil
	connection.mutex.Unlock()
	if release != nil {
		release()
	}
}

var _ session.SignalingConnection = (*Connection)(nil)
