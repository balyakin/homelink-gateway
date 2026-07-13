package metrics

import "sync/atomic"

// Snapshot is the exact JSON representation exposed by the local metrics endpoint.
type Snapshot struct {
	SessionsReservedCurrent      int64  `json:"sessions_reserved_current"`
	SessionsActiveCurrent        int64  `json:"sessions_active_current"`
	SessionsStartedTotal         uint64 `json:"sessions_started_total"`
	SessionsClosedTotal          uint64 `json:"sessions_closed_total"`
	SignalingAuthFailuresTotal   uint64 `json:"signaling_auth_failures_total"`
	SignalingRateLimitedTotal    uint64 `json:"signaling_rate_limited_total"`
	SignalingProtocolErrorsTotal uint64 `json:"signaling_protocol_errors_total"`
	ICECandidatesHostTotal       uint64 `json:"ice_candidates_host_total"`
	ICECandidatesSrflxTotal      uint64 `json:"ice_candidates_srflx_total"`
	ICECandidatesRelayTotal      uint64 `json:"ice_candidates_relay_total"`
	PacketsToTUNTotal            uint64 `json:"packets_to_tun_total"`
	PacketsToClientTotal         uint64 `json:"packets_to_client_total"`
	DropsToTUNQueueTotal         uint64 `json:"drops_to_tun_queue_total"`
	DropsToClientQueueTotal      uint64 `json:"drops_to_client_queue_total"`
	DropsBadFrameTotal           uint64 `json:"drops_bad_frame_total"`
	DropsPolicyTotal             uint64 `json:"drops_policy_total"`
	DropsIPv6BlockTotal          uint64 `json:"drops_ipv6_block_total"`
	DropsBackpressureTotal       uint64 `json:"drops_backpressure_total"`
	DropsNoRouteTotal            uint64 `json:"drops_no_route_total"`
	TUNReadErrorsTotal           uint64 `json:"tun_read_errors_total"`
	TUNWriteErrorsTotal          uint64 `json:"tun_write_errors_total"`
	ReloadFailuresTotal          uint64 `json:"reload_failures_total"`
	WorkerPanicsTotal            uint64 `json:"worker_panics_total"`
	RateLimitTableFullTotal      uint64 `json:"rate_limit_table_full_total"`
	ClockUnsynchronized          int64  `json:"clock_unsynchronized"`
}

// Counters contains only bounded atomic values and is safe for concurrent use.
type Counters struct {
	sessionsReservedCurrent      atomic.Int64
	sessionsActiveCurrent        atomic.Int64
	sessionsStartedTotal         atomic.Uint64
	sessionsClosedTotal          atomic.Uint64
	signalingAuthFailuresTotal   atomic.Uint64
	signalingRateLimitedTotal    atomic.Uint64
	signalingProtocolErrorsTotal atomic.Uint64
	iceCandidatesHostTotal       atomic.Uint64
	iceCandidatesSrflxTotal      atomic.Uint64
	iceCandidatesRelayTotal      atomic.Uint64
	packetsToTUNTotal            atomic.Uint64
	packetsToClientTotal         atomic.Uint64
	dropsToTUNQueueTotal         atomic.Uint64
	dropsToClientQueueTotal      atomic.Uint64
	dropsBadFrameTotal           atomic.Uint64
	dropsPolicyTotal             atomic.Uint64
	dropsIPv6BlockTotal          atomic.Uint64
	dropsBackpressureTotal       atomic.Uint64
	dropsNoRouteTotal            atomic.Uint64
	tunReadErrorsTotal           atomic.Uint64
	tunWriteErrorsTotal          atomic.Uint64
	reloadFailuresTotal          atomic.Uint64
	workerPanicsTotal            atomic.Uint64
	rateLimitTableFullTotal      atomic.Uint64
	clockUnsynchronized          atomic.Int64
}

// SetSessionCounts replaces the bounded reserved and active gauges.
func (c *Counters) SetSessionCounts(reserved, active int) {
	if reserved < 0 || active < 0 {
		return
	}
	c.sessionsReservedCurrent.Store(int64(reserved))
	c.sessionsActiveCurrent.Store(int64(active))
}

// SessionStarted increments accepted session attempts.
func (c *Counters) SessionStarted() { c.sessionsStartedTotal.Add(1) }

// SessionClosed increments completed session attempts.
func (c *Counters) SessionClosed() { c.sessionsClosedTotal.Add(1) }

// SignalingAuthFailure increments pre-admission authentication failures.
func (c *Counters) SignalingAuthFailure() { c.signalingAuthFailuresTotal.Add(1) }

// SignalingRateLimited increments source or pending admission throttles.
func (c *Counters) SignalingRateLimited() { c.signalingRateLimitedTotal.Add(1) }

// SignalingProtocolError increments authenticated signaling violations.
func (c *Counters) SignalingProtocolError() { c.signalingProtocolErrorsTotal.Add(1) }

// ICECandidateHost increments gathered host candidates.
func (c *Counters) ICECandidateHost() { c.iceCandidatesHostTotal.Add(1) }

// ICECandidateSrflx increments gathered server-reflexive candidates.
func (c *Counters) ICECandidateSrflx() { c.iceCandidatesSrflxTotal.Add(1) }

// ICECandidateRelay increments gathered relay candidates.
func (c *Counters) ICECandidateRelay() { c.iceCandidatesRelayTotal.Add(1) }

// PacketToTUN increments packets written into the Linux TUN.
func (c *Counters) PacketToTUN() { c.packetsToTUNTotal.Add(1) }

// PacketToClient increments packets delivered to an owning client.
func (c *Counters) PacketToClient() { c.packetsToClientTotal.Add(1) }

// DropToTUNQueue increments full inbound IP inbox drops.
func (c *Counters) DropToTUNQueue() { c.dropsToTUNQueueTotal.Add(1) }

// DropToClientQueue increments full per-session outbound queue drops.
func (c *Counters) DropToClientQueue() { c.dropsToClientQueueTotal.Add(1) }

// DropBadFrame increments malformed HomeLink frame drops.
func (c *Counters) DropBadFrame() { c.dropsBadFrameTotal.Add(1) }

// DropPolicy increments packet anti-spoof or destination-policy drops.
func (c *Counters) DropPolicy() { c.dropsPolicyTotal.Add(1) }

// DropIPv6Block increments mandatory MVP IPv6 drops.
func (c *Counters) DropIPv6Block() { c.dropsIPv6BlockTotal.Add(1) }

// DropBackpressure increments DataChannel high-water drops.
func (c *Counters) DropBackpressure() { c.dropsBackpressureTotal.Add(1) }

// DropNoRoute increments TUN packets without an exact active owner.
func (c *Counters) DropNoRoute() { c.dropsNoRouteTotal.Add(1) }

// TUNReadError increments fatal TUN read failures.
func (c *Counters) TUNReadError() { c.tunReadErrorsTotal.Add(1) }

// TUNWriteError increments fatal TUN write failures.
func (c *Counters) TUNWriteError() { c.tunWriteErrorsTotal.Add(1) }

// ReloadFailure increments rejected reload generations.
func (c *Counters) ReloadFailure() { c.reloadFailuresTotal.Add(1) }

// WorkerPanic increments recovered owned-worker panics.
func (c *Counters) WorkerPanic() { c.workerPanicsTotal.Add(1) }

// RateLimitTableFull increments fail-closed bucket-table exhaustion.
func (c *Counters) RateLimitTableFull() { c.rateLimitTableFullTotal.Add(1) }

// SetClockUnsynchronized replaces the binary clock-health gauge.
func (c *Counters) SetClockUnsynchronized(value bool) { c.clockUnsynchronized.Store(boolInt(value)) }
func boolInt(value bool) int64 {
	if value {
		return 1
	}
	return 0
}

// Snapshot loads one internally consistent-enough aggregate view without locks.
func (c *Counters) Snapshot() Snapshot {
	return Snapshot{
		SessionsReservedCurrent: c.sessionsReservedCurrent.Load(), SessionsActiveCurrent: c.sessionsActiveCurrent.Load(),
		SessionsStartedTotal: c.sessionsStartedTotal.Load(), SessionsClosedTotal: c.sessionsClosedTotal.Load(),
		SignalingAuthFailuresTotal:   c.signalingAuthFailuresTotal.Load(),
		SignalingRateLimitedTotal:    c.signalingRateLimitedTotal.Load(),
		SignalingProtocolErrorsTotal: c.signalingProtocolErrorsTotal.Load(),
		ICECandidatesHostTotal:       c.iceCandidatesHostTotal.Load(),
		ICECandidatesSrflxTotal:      c.iceCandidatesSrflxTotal.Load(),
		ICECandidatesRelayTotal:      c.iceCandidatesRelayTotal.Load(),
		PacketsToTUNTotal:            c.packetsToTUNTotal.Load(), PacketsToClientTotal: c.packetsToClientTotal.Load(),
		DropsToTUNQueueTotal: c.dropsToTUNQueueTotal.Load(), DropsToClientQueueTotal: c.dropsToClientQueueTotal.Load(),
		DropsBadFrameTotal: c.dropsBadFrameTotal.Load(), DropsPolicyTotal: c.dropsPolicyTotal.Load(),
		DropsIPv6BlockTotal: c.dropsIPv6BlockTotal.Load(), DropsBackpressureTotal: c.dropsBackpressureTotal.Load(),
		DropsNoRouteTotal: c.dropsNoRouteTotal.Load(), TUNReadErrorsTotal: c.tunReadErrorsTotal.Load(),
		TUNWriteErrorsTotal: c.tunWriteErrorsTotal.Load(), ReloadFailuresTotal: c.reloadFailuresTotal.Load(),
		WorkerPanicsTotal: c.workerPanicsTotal.Load(), RateLimitTableFullTotal: c.rateLimitTableFullTotal.Load(),
		ClockUnsynchronized: c.clockUnsynchronized.Load(),
	}
}
