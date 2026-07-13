package session

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	sessiondomain "github.com/balyakin/homelink-gateway/internal/domain/session"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

var errPeerDisconnected = errors.New("peer disconnected beyond recovery window")

func (run *sessionRun) runPeerLifecycle(ctx context.Context) error {
	var disconnectDeadline time.Time
	for {
		readCtx := ctx
		var cancel context.CancelFunc
		if !disconnectDeadline.IsZero() {
			readCtx, cancel = context.WithDeadline(ctx, disconnectDeadline)
		}
		event, err := run.peer.NextLifecycleEvent(readCtx)
		if cancel != nil {
			cancel()
		}
		if err != nil {
			if context.Cause(ctx) != nil {
				return context.Cause(ctx)
			}
			if !disconnectDeadline.IsZero() && !time.Now().Before(disconnectDeadline) {
				return errPeerDisconnected
			}
			return err
		}
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		switch event.Kind {
		case PeerConnected:
			disconnectDeadline = time.Time{}
		case PeerDisconnected:
			if !run.active.Load() {
				return errors.New("peer disconnected during negotiation")
			}
			if disconnectDeadline.IsZero() {
				disconnectDeadline = time.Now().Add(run.service.limits.ControlIdle)
			}
		case ControlChannelClosed:
			run.controlClosed.Store(true)
			return errors.New("peer control channel closed")
		case PeerFailed, PeerClosed, IPChannelClosed:
			return errors.New("peer transport closed")
		default:
			return errors.New("unknown peer lifecycle event")
		}
	}
}

func (run *sessionRun) teardown(ctx context.Context, cause error) error {
	run.teardownOnce.Do(func() { run.teardownErr = run.teardownOwned(ctx, cause) })
	return run.teardownErr
}

func (run *sessionRun) teardownOwned(ctx context.Context, cause error) error {
	cause = run.recordCloseCause(cause)
	var teardownErrors []error
	if run.state != sessiondomain.StateClosed && run.state != sessiondomain.StateClosing {
		teardownErrors = append(teardownErrors, run.transition(sessiondomain.EventClose))
	}
	cleanupTimeout := run.service.limits.Cleanup
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < cleanupTimeout {
			cleanupTimeout = remaining
		}
	}
	if cleanupTimeout < 0 {
		cleanupTimeout = 0
	}
	cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cleanupCancel()
	ownerCause := context.Cause(ctx)
	if !run.wireSent {
		if run.controlAuthenticated.Load() && run.channels.Control != nil && !run.controlClosed.Load() {
			code := "SERVER_SHUTDOWN"
			if errors.Is(cause, errClientRequest) {
				code = "CLIENT_REQUEST"
			}
			if errors.Is(cause, errIdleTimeout) {
				code = "IDLE_TIMEOUT"
			}
			if errors.Is(cause, ErrDeviceRevoked) || errors.Is(ownerCause, ErrDeviceRevoked) {
				code = "DEVICE_REVOKED"
			}
			disconnect, err := homelinkv1.MakeControlServerDisconnect(code)
			if err == nil {
				var encoded []byte
				encoded, err = json.Marshal(disconnect)
				if err == nil {
					err = run.channels.Control.SendText(cleanupCtx, encoded)
				}
			}
			teardownErrors = append(teardownErrors, err)
			run.wireSent = true
		} else if run.signalAuthenticated && !run.closed {
			code := "SERVER_SHUTDOWN"
			if errors.Is(cause, errClientRequest) {
				code = "CLIENT_REQUEST"
			}
			if errors.Is(cause, ErrDeviceRevoked) || errors.Is(ownerCause, ErrDeviceRevoked) {
				code = "DEVICE_REVOKED"
			}
			retryable := code == "SERVER_SHUTDOWN"
			teardownErrors = append(teardownErrors, run.request.Connection.Send(
				cleanupCtx,
				homelinkv1.SignalServerClose,
				homelinkv1.ServerClose{Code: code, Retryable: retryable},
			))
			run.wireSent = true
		} else if !run.closed {
			closeCode := CloseInternalError
			if _, rejected := rejectionReason(cause); rejected || errors.Is(cause, context.DeadlineExceeded) {
				closeCode = ClosePolicyViolation
			}
			teardownErrors = append(
				teardownErrors,
				run.request.Connection.Close(cleanupCtx, closeCode),
			)
			run.closed = true
		}
	}
	if run.reserved {
		teardownErrors = append(teardownErrors, run.service.registry.Detach(cleanupCtx, run.reservation))
		run.reserved = false
	}
	run.cancel(cause)
	if run.channels.Control != nil {
		teardownErrors = append(teardownErrors, run.channels.Control.Close(cleanupCtx))
	}
	if run.channels.IP != nil {
		teardownErrors = append(teardownErrors, run.channels.IP.Close(cleanupCtx))
	}
	if run.peer != nil {
		teardownErrors = append(teardownErrors, run.peer.Close(cleanupCtx))
	}
	if !run.closed {
		teardownErrors = append(teardownErrors, run.request.Connection.CloseNow(cleanupCtx))
		run.closed = true
	}
	if run.workers != nil {
		teardownErrors = append(teardownErrors, run.workers.Wait(cleanupCtx))
	}
	if run.state == sessiondomain.StateClosing {
		teardownErrors = append(teardownErrors, run.transition(sessiondomain.EventTeardownComplete))
	}
	return errors.Join(teardownErrors...)
}
