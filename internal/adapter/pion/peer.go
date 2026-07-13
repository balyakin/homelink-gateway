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

type peer struct {
	ctx                 context.Context
	connection          *webrtc.PeerConnection
	localICE            chan session.ICEEvent
	lifecycle           chan session.PeerEvent
	failure             chan struct{}
	failOnce            sync.Once
	failureErr          error
	mutex               sync.Mutex
	control             *controlChannel
	ip                  *ipChannel
	controlOpen, ipOpen bool
	channelsReady       chan struct{}
	readyOnce           sync.Once
	remoteMID           string
	remoteTotal         uint32
	remoteComplete      bool
	localTotal          atomic.Uint32
	localComplete       atomic.Bool
	metrics             Metrics
	closeOnce           sync.Once
	closeErr            error
}

func newPeer(ctx context.Context, connection *webrtc.PeerConnection, metrics Metrics) *peer {
	return &peer{
		ctx: ctx, connection: connection,
		localICE:  make(chan session.ICEEvent, localICEQueueCapacity),
		lifecycle: make(chan session.PeerEvent, 16), failure: make(chan struct{}),
		channelsReady: make(chan struct{}),
		metrics:       metrics,
	}
}

func (peer *peer) registerCallbacks() {
	peer.connection.OnICECandidate(func(candidate *webrtc.ICECandidate) {
		peer.callback(func() {
			if candidate == nil {
				if peer.localComplete.Swap(true) {
					peer.fail(ErrBadCandidate)
					return
				}
				peer.enqueueICE(session.ICEEvent{Kind: session.ICEEventComplete})
				return
			}
			if peer.localComplete.Load() || peer.localTotal.Add(1) > 128 {
				peer.fail(ErrBadCandidate)
				return
			}
			value := candidate.ToJSON()
			switch candidate.Typ {
			case webrtc.ICECandidateTypeHost:
				peer.metrics.ICECandidateHost()
			case webrtc.ICECandidateTypeSrflx:
				peer.metrics.ICECandidateSrflx()
			case webrtc.ICECandidateTypeRelay:
				peer.metrics.ICECandidateRelay()
			}
			peer.enqueueICE(session.ICEEvent{
				Kind: session.ICEEventCandidate,
				Candidate: homelinkv1.ICECandidate{
					Candidate: value.Candidate, SDPMid: value.SDPMid,
					SDPMLineIndex: value.SDPMLineIndex,
				},
			})
		})
	})
	peer.connection.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		peer.callback(func() {
			var event session.PeerEvent
			switch state {
			case webrtc.PeerConnectionStateConnected:
				event.Kind = session.PeerConnected
			case webrtc.PeerConnectionStateDisconnected:
				event.Kind = session.PeerDisconnected
			case webrtc.PeerConnectionStateFailed:
				event.Kind = session.PeerFailed
			case webrtc.PeerConnectionStateClosed:
				event.Kind = session.PeerClosed
			default:
				return
			}
			peer.enqueueLifecycle(event)
		})
	})
	peer.connection.OnDataChannel(func(channel *webrtc.DataChannel) {
		peer.callback(func() { peer.acceptDataChannel(channel) })
	})
}

func (peer *peer) callback(run func()) {
	defer func() {
		if recover() != nil {
			peer.fail(ErrPionCallbackPanic)
		}
	}()
	run()
}
func (peer *peer) fail(failure error) {
	peer.failOnce.Do(func() {
		peer.failureErr = failure
		close(peer.failure)
	})
}
func (peer *peer) failureCause(fallback error) error {
	if peer.failureErr != nil {
		return peer.failureErr
	}
	return fallback
}
func (peer *peer) enqueueICE(event session.ICEEvent) {
	select {
	case peer.localICE <- event:
	default:
		peer.fail(ErrCandidateQueueFull)
	}
}
func (peer *peer) enqueueLifecycle(event session.PeerEvent) {
	select {
	case peer.lifecycle <- event:
	default:
		peer.fail(ErrPeerEventQueueFull)
	}
}

func (peer *peer) acceptDataChannel(channel *webrtc.DataChannel) {
	if err := validateDataChannel(channel); err != nil {
		peer.fail(err)
		return
	}
	peer.mutex.Lock()
	switch channel.Label() {
	case homelinkv1.ControlChannelLabel:
		if peer.control != nil {
			peer.mutex.Unlock()
			peer.fail(ErrUnexpectedDataChannel)
			return
		}
		wrapped := &controlChannel{
			channel: channel, inbound: make(chan []byte, 8),
			failure: peer.failure, failureCause: peer.failureCause,
		}
		peer.control = wrapped
		channel.OnMessage(func(message webrtc.DataChannelMessage) {
			peer.callback(func() {
				if !message.IsString || len(message.Data) > homelinkv1.MaxControlMessageLen {
					peer.fail(ErrBadDataChannel)
					return
				}
				owned := append([]byte(nil), message.Data...)
				select {
				case wrapped.inbound <- owned:
				default:
					peer.fail(ErrControlQueueFull)
				}
			})
		})
		channel.OnOpen(func() { peer.callback(func() { peer.markOpen(true) }) })
		channel.OnClose(func() {
			peer.callback(func() { peer.enqueueLifecycle(session.PeerEvent{Kind: session.ControlChannelClosed}) })
		})
		channel.OnError(func(error) {
			peer.callback(func() { peer.enqueueLifecycle(session.PeerEvent{Kind: session.PeerFailed}) })
		})
	case homelinkv1.IPChannelLabel:
		if peer.ip != nil {
			peer.mutex.Unlock()
			peer.fail(ErrUnexpectedDataChannel)
			return
		}
		wrapped := &ipChannel{
			channel: channel, inbound: make(chan []byte, 256),
			low: make(chan struct{}, 1), failure: peer.failure, failureCause: peer.failureCause,
		}
		peer.ip = wrapped
		channel.SetBufferedAmountLowThreshold(262144)
		channel.OnBufferedAmountLow(func() {
			peer.callback(func() {
				select {
				case wrapped.low <- struct{}{}:
				default:
				}
			})
		})
		channel.OnMessage(func(message webrtc.DataChannelMessage) {
			peer.callback(func() {
				if message.IsString || len(message.Data) > homelinkv1.MaxFrameLen {
					peer.fail(ErrBadDataChannel)
					return
				}
				if !wrapped.clientProofValid.Load() {
					peer.fail(homelinkv1.ErrInvalidPayload)
					return
				}
				peer.enqueueIP(wrapped.inbound, message.Data)
			})
		})
		channel.OnOpen(func() { peer.callback(func() { peer.markOpen(false) }) })
		channel.OnClose(func() {
			peer.callback(func() { peer.enqueueLifecycle(session.PeerEvent{Kind: session.IPChannelClosed}) })
		})
		channel.OnError(func(error) {
			peer.callback(func() { peer.enqueueLifecycle(session.PeerEvent{Kind: session.PeerFailed}) })
		})
	}
	peer.mutex.Unlock()
	if channel.ReadyState() == webrtc.DataChannelStateOpen {
		peer.markOpen(channel.Label() == homelinkv1.ControlChannelLabel)
	}
}

func (peer *peer) enqueueIP(inbound chan<- []byte, data []byte) {
	owned := append([]byte(nil), data...)
	select {
	case inbound <- owned:
	default:
		peer.metrics.DropToTUNQueue()
	}
}

func (peer *peer) markOpen(control bool) {
	peer.mutex.Lock()
	if control {
		peer.controlOpen = true
	} else {
		peer.ipOpen = true
	}
	ready := peer.controlOpen && peer.ipOpen && peer.control != nil && peer.ip != nil
	peer.mutex.Unlock()
	if ready {
		peer.readyOnce.Do(func() { close(peer.channelsReady) })
	}
}

func (peer *peer) ApplyOffer(
	ctx context.Context,
	offer homelinkv1.SessionDescription,
) (homelinkv1.SessionDescription, error) {
	if err := context.Cause(ctx); err != nil {
		return homelinkv1.SessionDescription{}, err
	}
	validated, err := validateOfferSDP(offer.SDP)
	if err != nil {
		return homelinkv1.SessionDescription{}, &homelinkv1.PublicError{Code: homelinkv1.ErrorBadSDP, Cause: err}
	}
	peer.mutex.Lock()
	// SDP validation bounds embeddedCandidates at 128.
	//nolint:gosec // G115: validateOfferSDP enforces the uint32 bound
	peer.remoteMID, peer.remoteTotal = validated.mid, uint32(validated.embeddedCandidates)
	peer.mutex.Unlock()
	remote := webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offer.SDP}
	if err := peer.connection.SetRemoteDescription(remote); err != nil {
		return homelinkv1.SessionDescription{}, &homelinkv1.PublicError{Code: homelinkv1.ErrorBadSDP, Cause: ErrBadSDP}
	}
	answer, err := peer.connection.CreateAnswer(nil)
	if err != nil {
		return homelinkv1.SessionDescription{}, errors.New("create WebRTC answer")
	}
	if err := peer.connection.SetLocalDescription(answer); err != nil {
		return homelinkv1.SessionDescription{}, errors.New("set local WebRTC description")
	}
	return homelinkv1.SessionDescription{Type: "answer", SDP: answer.SDP}, nil
}

func (peer *peer) AddRemoteCandidate(ctx context.Context, candidate homelinkv1.ICECandidate) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	peer.mutex.Lock()
	defer peer.mutex.Unlock()
	if peer.remoteComplete || peer.remoteTotal >= 128 || validateRemoteCandidate(candidate, peer.remoteMID) != nil {
		return ErrBadCandidate
	}
	peer.remoteTotal++
	value := webrtc.ICECandidateInit{
		Candidate:     candidate.Candidate,
		SDPMid:        candidate.SDPMid,
		SDPMLineIndex: candidate.SDPMLineIndex,
	}
	if err := peer.connection.AddICECandidate(value); err != nil {
		return ErrBadCandidate
	}
	return nil
}
func (peer *peer) CompleteRemoteICE(ctx context.Context) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	peer.mutex.Lock()
	defer peer.mutex.Unlock()
	if peer.remoteComplete {
		return ErrBadCandidate
	}
	if err := peer.connection.AddICECandidate(webrtc.ICECandidateInit{}); err != nil {
		return ErrBadCandidate
	}
	peer.remoteComplete = true
	return nil
}
func (peer *peer) NextLocalICE(ctx context.Context) (session.ICEEvent, error) {
	select {
	case event := <-peer.localICE:
		return event, nil
	case <-peer.failure:
		return session.ICEEvent{}, peer.failureCause(ErrBadCandidate)
	case <-ctx.Done():
		return session.ICEEvent{}, context.Cause(ctx)
	}
}
func (peer *peer) NextLifecycleEvent(ctx context.Context) (session.PeerEvent, error) {
	select {
	case event := <-peer.lifecycle:
		return event, nil
	case <-peer.failure:
		return session.PeerEvent{}, peer.failureCause(ErrBadDataChannel)
	case <-ctx.Done():
		return session.PeerEvent{}, context.Cause(ctx)
	}
}
func (peer *peer) WaitChannels(ctx context.Context) (session.Channels, error) {
	select {
	case <-peer.channelsReady:
		peer.mutex.Lock()
		result := session.Channels{Control: peer.control, IP: peer.ip}
		peer.mutex.Unlock()
		return result, nil
	case <-peer.failure:
		return session.Channels{}, peer.failureCause(ErrBadDataChannel)
	case <-ctx.Done():
		return session.Channels{}, context.Cause(ctx)
	}
}
func (peer *peer) Close(context.Context) error {
	peer.closeOnce.Do(func() { peer.closeErr = peer.connection.Close() })
	return peer.closeErr
}

var _ session.Peer = (*peer)(nil)
