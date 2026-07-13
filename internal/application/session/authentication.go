package session

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	sessiondomain "github.com/balyakin/homelink-gateway/internal/domain/session"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

func (run *sessionRun) authenticateControl(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, run.service.limits.ControlAuth)
	defer cancel()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errors.New("generate control nonce")
	}
	var tagBytes [8]byte
	for run.sessionTag == 0 {
		if _, err := rand.Read(tagBytes[:]); err != nil {
			return errors.New("generate session tag")
		}
		run.sessionTag = binary.BigEndian.Uint64(tagBytes[:])
	}
	if dataPlane, ok := run.service.registry.(interface {
		RunDataPlane(context.Context, Reservation, IPChannel, uint64, <-chan struct{}, <-chan []byte) error
	}); ok {
		if err := run.workers.Go("data-plane", func() error {
			return dataPlane.RunDataPlane(
				run.ctx, run.reservation, run.channels.IP, run.sessionTag, run.activeGate, run.outbound,
			)
		}); err != nil {
			return err
		}
	}
	challenge := homelinkv1.ControlChallenge{
		Version: 1, Type: "challenge", SessionID: run.sessionID,
		ServerNonceB64U: base64.RawURLEncoding.EncodeToString(nonce[:]), SessionTagHex: hex.EncodeToString(tagBytes[:]),
		MTU: 1280, ClientIPv4: run.reservation.ClientIPv4.String(), ServerIPv4: "10.73.0.1",
		ClientIPv6: run.reservation.ClientIPv6.String(), ServerIPv6: "fd73:686f:6d65::1", IPv6Mode: "block",
		DNSServers: append([]string{}, run.runtime.dns...),
		BypassIPv4: append([]string{}, run.runtime.bypass4...),
		BypassIPv6: append([]string{}, run.runtime.bypass6...),
	}
	if err := homelinkv1.ValidateControlChallenge(challenge); err != nil {
		return err
	}
	encoded, err := json.Marshal(challenge)
	if err != nil {
		return errors.New("encode control challenge")
	}
	if err := run.channels.Control.SendText(ctx, encoded); err != nil {
		return err
	}
	if err := run.transition(sessiondomain.EventChallengeSent); err != nil {
		return err
	}
	message, err := run.channels.Control.ReceiveText(ctx)
	if err != nil {
		return err
	}
	if len(message) > run.service.limits.MaxControlBytes {
		return homelinkv1.ErrInvalidPayload
	}
	var authenticate homelinkv1.ControlAuthenticate
	if err := homelinkv1.StrictDecode(message, homelinkv1.ControlAuthenticateShape, &authenticate); err != nil {
		return err
	}
	if err := homelinkv1.ValidateControlAuthenticate(authenticate, run.sessionID); err != nil {
		return err
	}
	if err := homelinkv1.VerifyControlProof(
		authenticate.ProofB64U, "client", run.sessionID, challenge.ServerNonceB64U,
		authenticate.ClientNonceB64U, challenge.SessionTagHex, run.psk,
	); err != nil {
		return err
	}
	if gate, ok := run.channels.IP.(interface{ MarkClientProofValid() }); ok {
		gate.MarkClientProofValid()
	}
	serverProof, err := homelinkv1.MakeControlProof(
		"server", run.sessionID, challenge.ServerNonceB64U,
		authenticate.ClientNonceB64U, challenge.SessionTagHex, run.psk,
	)
	if err != nil {
		return err
	}
	authenticated := homelinkv1.ControlAuthenticated{
		Version: 1, Type: "authenticated", SessionID: run.sessionID, ProofB64U: serverProof,
	}
	encoded, err = json.Marshal(authenticated)
	if err != nil {
		return errors.New("encode server proof")
	}
	if err := run.channels.Control.SendText(ctx, encoded); err != nil {
		return err
	}
	run.controlAuthenticated.Store(true)
	if err := run.service.registry.Promote(ctx, run.reservation, run.outbound); err != nil {
		return err
	}
	close(run.activeGate)
	run.active.Store(true)
	if err := run.transition(sessiondomain.EventMutualAuthComplete); err != nil {
		return err
	}
	return nil
}

func (run *sessionRun) controlLoop(ctx context.Context) error {
	deadline := time.Now().Add(run.service.limits.ControlIdle)
	for {
		readCtx, cancel := context.WithDeadline(ctx, deadline)
		data, err := run.channels.Control.ReceiveText(readCtx)
		cancel()
		if err != nil {
			if context.Cause(ctx) != nil {
				return context.Cause(ctx)
			}
			if !time.Now().Before(deadline) || errors.Is(err, context.DeadlineExceeded) {
				run.closeReason = sessiondomain.CloseIdleTimeout
				return errIdleTimeout
			}
			return err
		}
		if len(data) > run.service.limits.MaxControlBytes {
			return homelinkv1.ErrInvalidPayload
		}
		var header struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(data, &header); err != nil {
			return homelinkv1.ErrInvalidJSON
		}
		switch header.Type {
		case "ping":
			var ping homelinkv1.ControlPing
			if err := homelinkv1.StrictDecode(data, homelinkv1.ControlPingShape, &ping); err != nil {
				return err
			}
			if err := homelinkv1.ValidateControlPing(ping); err != nil {
				return err
			}
			pong := homelinkv1.ControlPong{Version: 1, Type: "pong", ID: ping.ID, SentAtMS: ping.SentAtMS}
			encoded, err := json.Marshal(pong)
			if err != nil {
				return errors.New("encode pong")
			}
			if err := run.channels.Control.SendText(ctx, encoded); err != nil {
				return err
			}
			deadline = time.Now().Add(run.service.limits.ControlIdle)
		case "disconnect":
			var disconnect homelinkv1.ControlClientDisconnect
			if err := homelinkv1.StrictDecode(data, homelinkv1.ControlClientDisconnectShape, &disconnect); err != nil {
				return err
			}
			if disconnect.Version != 1 || disconnect.Type != "disconnect" || disconnect.Code != "CLIENT_REQUEST" {
				return homelinkv1.ErrInvalidPayload
			}
			run.closeReason = sessiondomain.CloseClientRequest
			return errClientRequest
		default:
			return homelinkv1.ErrInvalidPayload
		}
	}
}

var errIdleTimeout = errors.New("control idle timeout")
