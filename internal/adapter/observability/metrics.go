package observability

import (
	"errors"

	"github.com/balyakin/homelink-gateway/internal/application/router"
	"github.com/balyakin/homelink-gateway/internal/application/session"
	sessiondomain "github.com/balyakin/homelink-gateway/internal/domain/session"
	platformmetrics "github.com/balyakin/homelink-gateway/internal/platform/metrics"
)

// Metrics maps application events to the fixed label-free process counters.
type Metrics struct{ target *platformmetrics.Counters }

// NewMetrics binds application metric ports to the fixed atomic counter set.
func NewMetrics(target *platformmetrics.Counters) (*Metrics, error) {
	if target == nil {
		return nil, errors.New("platform counters are required")
	}
	return &Metrics{target: target}, nil
}

// SessionStarted records one accepted session attempt.
func (m *Metrics) SessionStarted() { m.target.SessionStarted() }

// SessionClosed records one completed session attempt.
func (m *Metrics) SessionClosed(sessiondomain.CloseReason) { m.target.SessionClosed() }

// PacketToTUN records one accepted client packet.
func (m *Metrics) PacketToTUN() { m.target.PacketToTUN() }

// PacketToClient records one packet delivered to its exact owner.
func (m *Metrics) PacketToClient() { m.target.PacketToClient() }

// DropToTUNQueue records one full inbound IP inbox drop.
func (m *Metrics) DropToTUNQueue() { m.target.DropToTUNQueue() }

// SetSessionCounts publishes the registry's bounded reserved/active gauges.
func (m *Metrics) SetSessionCounts(reserved, active int) { m.target.SetSessionCounts(reserved, active) }

// DropBadFrame records one malformed client frame.
func (m *Metrics) DropBadFrame() { m.target.DropBadFrame() }

// DropPolicy records one anti-spoof or destination-policy rejection.
func (m *Metrics) DropPolicy() { m.target.DropPolicy() }

// DropIPv6Block records one valid packet rejected by MVP IPv6 blocking.
func (m *Metrics) DropIPv6Block() { m.target.DropIPv6Block() }

// DropBackpressure records one continuous high-water stall.
func (m *Metrics) DropBackpressure() { m.target.DropBackpressure() }

// ICECandidateHost records one gathered host candidate.
func (m *Metrics) ICECandidateHost() { m.target.ICECandidateHost() }

// ICECandidateSrflx records one gathered server-reflexive candidate.
func (m *Metrics) ICECandidateSrflx() { m.target.ICECandidateSrflx() }

// ICECandidateRelay records one gathered relay candidate.
func (m *Metrics) ICECandidateRelay() { m.target.ICECandidateRelay() }

// ProtocolRejected maps a closed rejection classification to fixed counters.
func (m *Metrics) ProtocolRejected(reason sessiondomain.RejectReason) {
	switch reason {
	case sessiondomain.RejectAuth:
		m.target.SignalingAuthFailure()
	case sessiondomain.RejectProtocol:
		m.target.SignalingProtocolError()
	case sessiondomain.RejectPolicy:
		m.target.DropPolicy()
	}
}

// DropNoRoute records a TUN packet without an active destination owner.
func (m *Metrics) DropNoRoute() { m.target.DropNoRoute() }

// DropToClientQueue records one full session outbound queue drop.
func (m *Metrics) DropToClientQueue() { m.target.DropToClientQueue() }

// TUNFailure records a fatal shared TUN read failure.
func (m *Metrics) TUNFailure() { m.target.TUNReadError() }

// TUNWriteFailure records a fatal shared TUN write failure.
func (m *Metrics) TUNWriteFailure() { m.target.TUNWriteError() }

var _ session.SessionMetrics = (*Metrics)(nil)
var _ router.Metrics = (*Metrics)(nil)
