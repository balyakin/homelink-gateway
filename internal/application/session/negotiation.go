package session

import (
	"context"
	"errors"
	"time"

	sessiondomain "github.com/balyakin/homelink-gateway/internal/domain/session"
	"github.com/balyakin/homelink-gateway/internal/worker"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

var (
	errClientRequest  = errors.New("client requested disconnect")
	errRemoteICELimit = errors.New("remote ICE candidate limit exceeded")
)

func (run *sessionRun) negotiateAndServe(ctx context.Context) error {
	serverConfig := makeServerConfig(run.runtime.peer)
	if err := run.request.Connection.Send(ctx, homelinkv1.SignalServerConfig, serverConfig); err != nil {
		return err
	}
	if err := run.transition(sessiondomain.EventConfigSent); err != nil {
		return err
	}
	offerCtx, cancel := context.WithTimeout(ctx, run.service.limits.OfferTimeout)
	envelope, err := run.request.Connection.ReceiveEnvelope(offerCtx)
	cancel()
	if err != nil {
		return err
	}
	if err := run.verifyFollowing(envelope); err != nil {
		return err
	}
	if homelinkv1.SignalType(envelope.Type) != homelinkv1.SignalClientOffer {
		return homelinkv1.ErrInvalidPayload
	}
	payload, err := envelope.DecodePayload()
	if err != nil {
		return err
	}
	var offer homelinkv1.SessionDescription
	if err := homelinkv1.StrictDecode(payload, homelinkv1.SessionDescriptionShape, &offer); err != nil {
		return err
	}
	if offer.Type != "offer" || offer.SDP == "" || len(offer.SDP) > 163840 {
		return &homelinkv1.PublicError{Code: homelinkv1.ErrorBadSDP, Cause: homelinkv1.ErrInvalidPayload}
	}
	run.lastSequence = envelope.Sequence
	if err := run.transition(sessiondomain.EventValidOffer); err != nil {
		return err
	}
	peer, err := run.service.peerFactory.Create(ctx, run.runtime.peer)
	if err != nil {
		return err
	}
	run.peer = peer
	if err := run.transition(sessiondomain.EventPeerStarted); err != nil {
		return err
	}
	answer, err := peer.ApplyOffer(ctx, offer)
	if err != nil {
		return err
	}
	if answer.Type != "answer" {
		return errors.New("peer returned invalid answer")
	}
	// The session-owned context intentionally outlives the nested initial-handshake budget.
	//nolint:contextcheck // workers belong to the session root and must not inherit the offer timeout
	workers, err := worker.NewGroup(run.ctx, run.cancel)
	if err != nil {
		return err
	}
	run.workers = workers
	answerSent := make(chan struct{})
	if err := workers.Go("local-ice", func() error {
		return run.sendLocalICEAfterAnswer(run.ctx, answerSent)
	}); err != nil {
		return err
	}
	if err := run.request.Connection.Send(ctx, homelinkv1.SignalServerAnswer, answer); err != nil {
		return err
	}
	close(answerSent)
	if err := workers.Go("remote-signaling", func() error { return run.receiveRemoteSignals(run.ctx) }); err != nil {
		return err
	}
	if err := workers.Go("peer-lifecycle", func() error { return run.runPeerLifecycle(run.ctx) }); err != nil {
		return err
	}
	channels, err := peer.WaitChannels(ctx)
	if err != nil {
		return err
	}
	if channels.Control == nil || channels.IP == nil {
		return errors.New("peer returned incomplete channels")
	}
	run.channels = channels
	if err := run.transition(sessiondomain.EventChannelsOpen); err != nil {
		return err
	}
	run.activeGate = make(chan struct{})
	run.outbound = make(chan []byte, 256)
	if err := run.authenticateControl(ctx); err != nil {
		return err
	}
	// Post-authentication control ownership returns to the session root, beyond the handshake budget.
	//nolint:contextcheck // active liveness must not inherit the completed initial-handshake deadline
	return run.controlLoop(run.ctx)
}

func (run *sessionRun) sendLocalICEAfterAnswer(ctx context.Context, answerSent <-chan struct{}) error {
	select {
	case <-answerSent:
		return run.sendLocalICE(ctx)
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func makeServerConfig(config PeerConfig) homelinkv1.ServerConfig {
	servers := make([]homelinkv1.ICEServer, 0, len(config.ICEServers))
	for _, server := range config.ICEServers {
		wire := homelinkv1.ICEServer{URLs: append([]string{}, server.URLs...)}
		if server.Username != "" || server.Credential != "" {
			username, credential := server.Username, server.Credential
			wire.Username, wire.Credential = &username, &credential
		}
		servers = append(servers, wire)
	}
	return homelinkv1.ServerConfig{
		ProtocolVersion: 1, ICETransportPolicy: config.ICETransportPolicy,
		ICEServers: servers, OfferTimeoutSec: 10,
	}
}

func (run *sessionRun) verifyFollowing(envelope homelinkv1.Envelope) error {
	if err := homelinkv1.VerifyEnvelopeMAC(envelope, run.psk); err != nil {
		return err
	}
	return validateEnvelopeAfterMAC(envelope, run.sessionID, run.lastSequence, time.Now())
}

func (run *sessionRun) sendLocalICE(ctx context.Context) error {
	var total uint32
	complete := false
	for {
		event, err := run.peer.NextLocalICE(ctx)
		if err != nil {
			return err
		}
		if complete {
			return errors.New("local ICE event after completion")
		}
		switch event.Kind {
		case ICEEventCandidate:
			total++
			if total > run.service.limits.MaxRemoteICE || event.Candidate.Candidate == "" {
				return errors.New("local ICE candidate limit exceeded")
			}
			if err := run.request.Connection.Send(ctx, homelinkv1.SignalServerICE, event.Candidate); err != nil {
				return err
			}
		case ICEEventComplete:
			if event.Candidate != (homelinkv1.ICECandidate{}) {
				return errors.New("invalid local ICE completion")
			}
			if err := run.request.Connection.Send(
				ctx, homelinkv1.SignalServerICEComplete, homelinkv1.EmptyPayload{},
			); err != nil {
				return err
			}
			return nil
		default:
			return errors.New("invalid local ICE event")
		}
	}
}

func (run *sessionRun) receiveRemoteSignals(ctx context.Context) error {
	var remoteTotal uint32
	complete := false
	for {
		envelope, err := run.request.Connection.ReceiveEnvelope(ctx)
		if err != nil {
			return err
		}
		if err := run.verifyFollowing(envelope); err != nil {
			return err
		}
		payload, err := envelope.DecodePayload()
		if err != nil {
			return err
		}
		switch homelinkv1.SignalType(envelope.Type) {
		case homelinkv1.SignalClientICE:
			if complete {
				return &homelinkv1.PublicError{
					Code: homelinkv1.ErrorProtocolViolation, Cause: sessiondomain.ErrICEAfterCompletion,
				}
			}
			var candidate homelinkv1.ICECandidate
			if err := homelinkv1.StrictDecode(payload, homelinkv1.ICECandidateShape, &candidate); err != nil {
				return err
			}
			remoteTotal++
			if remoteTotal > run.service.limits.MaxRemoteICE {
				return &homelinkv1.PublicError{
					Code: homelinkv1.ErrorProtocolViolation, Cause: errRemoteICELimit,
				}
			}
			if err := run.peer.AddRemoteCandidate(ctx, candidate); err != nil {
				return &homelinkv1.PublicError{Code: homelinkv1.ErrorProtocolViolation, Cause: err}
			}
		case homelinkv1.SignalClientICEComplete:
			if complete {
				return &homelinkv1.PublicError{
					Code: homelinkv1.ErrorProtocolViolation, Cause: sessiondomain.ErrDuplicateICECompletion,
				}
			}
			var empty homelinkv1.EmptyPayload
			if err := homelinkv1.StrictDecode(payload, homelinkv1.EmptyPayloadShape, &empty); err != nil {
				return err
			}
			if err := run.peer.CompleteRemoteICE(ctx); err != nil {
				return &homelinkv1.PublicError{Code: homelinkv1.ErrorProtocolViolation, Cause: err}
			}
			complete = true
		case homelinkv1.SignalClientClose:
			var empty homelinkv1.EmptyPayload
			if err := homelinkv1.StrictDecode(payload, homelinkv1.EmptyPayloadShape, &empty); err != nil {
				return err
			}
			if run.controlAuthenticated.Load() {
				return homelinkv1.ErrInvalidPayload
			}
			return errClientRequest
		default:
			return homelinkv1.ErrInvalidPayload
		}
		run.lastSequence = envelope.Sequence
	}
}
