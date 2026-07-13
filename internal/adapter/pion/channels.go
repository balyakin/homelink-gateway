package pion

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/pion/webrtc/v4"

	"github.com/balyakin/homelink-gateway/internal/application/session"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

var (
	// ErrBadDataChannel reports a property, message-type, or size violation.
	ErrBadDataChannel = errors.New("invalid HomeLink DataChannel")
	// ErrUnexpectedDataChannel reports an unknown, duplicate, or third channel.
	ErrUnexpectedDataChannel = errors.New("unexpected HomeLink DataChannel")
	// ErrControlQueueFull reports exhaustion of the reliable control inbox.
	ErrControlQueueFull = errors.New("control DataChannel queue full")
	// ErrPeerEventQueueFull reports exhaustion of the peer lifecycle inbox.
	ErrPeerEventQueueFull = errors.New("peer lifecycle queue full")
	// ErrPionCallbackPanic is the payload-free recovered callback classification.
	ErrPionCallbackPanic = errors.New("pion callback panic")
)

func validateDataChannel(channel *webrtc.DataChannel) error {
	if channel == nil || channel.Protocol() != homelinkv1.ControlProtocol || channel.Negotiated() {
		return ErrBadDataChannel
	}
	switch channel.Label() {
	case homelinkv1.ControlChannelLabel:
		if !channel.Ordered() || channel.MaxRetransmits() != nil || channel.MaxPacketLifeTime() != nil {
			return ErrBadDataChannel
		}
	case homelinkv1.IPChannelLabel:
		maximum := channel.MaxRetransmits()
		if channel.Ordered() || maximum == nil || *maximum != 0 || channel.MaxPacketLifeTime() != nil {
			return ErrBadDataChannel
		}
	default:
		return ErrUnexpectedDataChannel
	}
	return nil
}

type controlChannel struct {
	channel      *webrtc.DataChannel
	inbound      chan []byte
	sendMutex    sync.Mutex
	failure      <-chan struct{}
	failureCause func(error) error
}

func (channel *controlChannel) ReceiveText(ctx context.Context) ([]byte, error) {
	select {
	case data := <-channel.inbound:
		return data, nil
	case <-channel.failure:
		return nil, channel.failureCause(ErrBadDataChannel)
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}
func (channel *controlChannel) SendText(ctx context.Context, payload []byte) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if len(payload) > homelinkv1.MaxControlMessageLen {
		return homelinkv1.ErrInvalidPayload
	}
	channel.sendMutex.Lock()
	defer channel.sendMutex.Unlock()
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if err := channel.channel.SendText(string(payload)); err != nil {
		return errors.New("send control DataChannel message")
	}
	return nil
}
func (channel *controlChannel) Close(context.Context) error { return channel.channel.Close() }

type ipChannel struct {
	channel          *webrtc.DataChannel
	inbound          chan []byte
	low              chan struct{}
	failure          <-chan struct{}
	failureCause     func(error) error
	clientProofValid atomic.Bool
}

func (channel *ipChannel) ReceiveBinary(ctx context.Context) ([]byte, error) {
	select {
	case data := <-channel.inbound:
		return data, nil
	case <-channel.failure:
		return nil, channel.failureCause(ErrBadDataChannel)
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}
func (channel *ipChannel) SendBinary(ctx context.Context, payload []byte) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if len(payload) > homelinkv1.MaxFrameLen {
		return homelinkv1.ErrBadFrame
	}
	if err := channel.channel.Send(payload); err != nil {
		return errors.New("send IP DataChannel message")
	}
	return nil
}
func (channel *ipChannel) BufferedAmount() uint64 { return channel.channel.BufferedAmount() }
func (channel *ipChannel) WaitBufferedLow(ctx context.Context) error {
	select {
	case <-channel.low:
		return nil
	case <-channel.failure:
		return channel.failureCause(ErrBadDataChannel)
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}
func (channel *ipChannel) Close(context.Context) error { return channel.channel.Close() }
func (channel *ipChannel) MarkClientProofValid()       { channel.clientProofValid.Store(true) }

var _ session.ControlChannel = (*controlChannel)(nil)
var _ session.IPChannel = (*ipChannel)(nil)
