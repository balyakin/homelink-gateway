package router

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"sync"
	"time"

	"github.com/balyakin/homelink-gateway/internal/application/devices"
	"github.com/balyakin/homelink-gateway/internal/application/session"
	"github.com/balyakin/homelink-gateway/internal/domain/routing"
	sessiondomain "github.com/balyakin/homelink-gateway/internal/domain/session"
	"github.com/balyakin/homelink-gateway/internal/worker"
)

var (
	// ErrDeviceAlreadyConnected reports one reserved/active generation for a device.
	ErrDeviceAlreadyConnected = sessiondomain.ErrDeviceAlreadyConnected
	// ErrSessionCapacity reports the configured reserved+active bound.
	ErrSessionCapacity = sessiondomain.ErrSessionCapacity
	// ErrStaleReservation reports a nonmatching or detached token.
	ErrStaleReservation = errors.New("stale session reservation")
	// ErrGenerationExhausted reports impossible uint64 token wrap.
	ErrGenerationExhausted = errors.New("session generation exhausted")
)

const dataPlaneCleanupTimeout = 2 * time.Second

type entry struct {
	reservation session.Reservation
	cancel      context.CancelCauseFunc
	active      bool
	outbound    chan<- []byte
}

type routeResult uint8

const (
	routeMissing routeResult = iota
	routeQueued
	routeQueueFull
)

// Registry owns bounded admission and exact active address indexes.
type Registry struct {
	mutex        sync.RWMutex
	byDeviceID   map[string]*entry
	byAddress    map[netip.Addr]*entry
	nextToken    uint64
	maxSessions  int
	packetWriter PacketWriter
	fatalSink    FatalSink
	metrics      Metrics
	highWater    uint64
	stallTimeout time.Duration
}

// NewRegistry validates the configured hard maximum.
func NewRegistry(maxSessions int) (*Registry, error) {
	if maxSessions < 1 || maxSessions > 4 {
		return nil, errors.New("registry max sessions must be in 1..4")
	}
	return &Registry{
		byDeviceID: make(map[string]*entry, maxSessions), byAddress: make(map[netip.Addr]*entry, maxSessions*2),
		maxSessions: maxSessions,
	}, nil
}

// ConfigureDataPlane installs daemon-wide packet dependencies before admission starts.
func (registry *Registry) ConfigureDataPlane(
	writer PacketWriter,
	fatal FatalSink,
	metrics Metrics,
	highWater uint64,
	stallTimeout time.Duration,
) error {
	if writer == nil || fatal == nil || metrics == nil || highWater == 0 || stallTimeout != 30*time.Second {
		return errors.New("data-plane dependencies are required")
	}
	registry.mutex.Lock()
	defer registry.mutex.Unlock()
	if len(registry.byDeviceID) != 0 || registry.packetWriter != nil {
		return errors.New("data plane is already configured or active")
	}
	registry.packetWriter, registry.fatalSink, registry.metrics = writer, fatal, metrics
	registry.highWater, registry.stallTimeout = highWater, stallTimeout
	registry.metrics.SetSessionCounts(0, 0)
	return nil
}

// RunDataPlane owns both packet workers for one session generation.
func (registry *Registry) RunDataPlane(
	ctx context.Context,
	reservation session.Reservation,
	channel session.IPChannel,
	tag uint64,
	activeGate <-chan struct{},
	outbound <-chan []byte,
) error {
	registry.mutex.RLock()
	writer, fatal, metrics := registry.packetWriter, registry.fatalSink, registry.metrics
	highWater, stallTimeout := registry.highWater, registry.stallTimeout
	registry.mutex.RUnlock()
	if writer == nil || fatal == nil || metrics == nil {
		return errors.New("registry data plane is not configured")
	}
	policy, err := routing.NewPolicy(reservation.ClientIPv4, reservation.ClientIPv6)
	if err != nil {
		return err
	}
	dataCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	group, err := worker.NewGroup(dataCtx, cancel)
	if err != nil {
		return err
	}
	toTUN := func() error {
		return RunToTUN(dataCtx, channel, activeGate, tag, policy, writer, fatal, metrics)
	}
	if err := group.Go("client-to-tun", toTUN); err != nil {
		return err
	}
	toClient := func() error {
		return RunToClient(dataCtx, channel, outbound, tag, highWater, stallTimeout, metrics)
	}
	if err := group.Go("tun-to-client", toClient); err != nil {
		return err
	}
	waitErr := group.Wait(dataCtx)
	if context.Cause(dataCtx) == nil {
		return waitErr
	}
	cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(dataCtx), dataPlaneCleanupTimeout)
	defer cleanupCancel()
	return errors.Join(waitErr, group.Wait(cleanupCtx))
}

// Reserve atomically admits one device generation without adding route indexes.
func (registry *Registry) Reserve(
	ctx context.Context,
	request session.ReservationRequest,
) (session.Reservation, error) {
	if err := context.Cause(ctx); err != nil {
		return session.Reservation{}, err
	}
	if request.Cancel == nil || request.DeviceID == "" || !request.ClientIPv4.Is4() || !request.ClientIPv6.Is6() {
		return session.Reservation{}, errors.New("invalid reservation request")
	}
	registry.mutex.Lock()
	defer registry.mutex.Unlock()
	if _, exists := registry.byDeviceID[request.DeviceID]; exists {
		return session.Reservation{}, ErrDeviceAlreadyConnected
	}
	if len(registry.byDeviceID) >= registry.maxSessions {
		return session.Reservation{}, ErrSessionCapacity
	}
	if _, exists := registry.byAddress[request.ClientIPv4]; exists {
		return session.Reservation{}, ErrDeviceAlreadyConnected
	}
	if _, exists := registry.byAddress[request.ClientIPv6]; exists {
		return session.Reservation{}, ErrDeviceAlreadyConnected
	}
	if registry.nextToken == math.MaxUint64 {
		return session.Reservation{}, ErrGenerationExhausted
	}
	registry.nextToken++
	reservation := session.Reservation{
		Token: registry.nextToken, DeviceID: request.DeviceID,
		ClientIPv4: request.ClientIPv4, ClientIPv6: request.ClientIPv6,
	}
	registry.byDeviceID[request.DeviceID] = &entry{reservation: reservation, cancel: request.Cancel}
	registry.updateCountsLocked()
	return reservation, nil
}

// Promote atomically activates exact IPv4/IPv6 route indexes.
func (registry *Registry) Promote(
	ctx context.Context,
	reservation session.Reservation,
	outbound chan<- []byte,
) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if outbound == nil {
		return errors.New("authenticated outbound queue is required")
	}
	registry.mutex.Lock()
	defer registry.mutex.Unlock()
	current, ok := registry.byDeviceID[reservation.DeviceID]
	if !ok || current.reservation != reservation || current.active {
		return ErrStaleReservation
	}
	if _, exists := registry.byAddress[reservation.ClientIPv4]; exists {
		return ErrDeviceAlreadyConnected
	}
	if _, exists := registry.byAddress[reservation.ClientIPv6]; exists {
		return ErrDeviceAlreadyConnected
	}
	current.active = true
	current.outbound = outbound
	registry.byAddress[reservation.ClientIPv4] = current
	registry.byAddress[reservation.ClientIPv6] = current
	registry.updateCountsLocked()
	return nil
}

// Detach token-guards removal so stale cleanup is a no-op.
func (registry *Registry) Detach(_ context.Context, reservation session.Reservation) error {
	registry.mutex.Lock()
	current, ok := registry.byDeviceID[reservation.DeviceID]
	if !ok || current.reservation.Token != reservation.Token {
		registry.mutex.Unlock()
		return nil
	}
	registry.removeLocked(current)
	registry.updateCountsLocked()
	registry.mutex.Unlock()
	return nil
}

// Route copies and nonblockingly enqueues only the exact active destination.
func (registry *Registry) Route(destination netip.Addr, packet []byte) bool {
	return registry.route(destination, packet) == routeQueued
}

func (registry *Registry) route(destination netip.Addr, packet []byte) routeResult {
	registry.mutex.RLock()
	current, ok := registry.byAddress[destination]
	if !ok || !current.active || current.outbound == nil ||
		(destination != current.reservation.ClientIPv4 && destination != current.reservation.ClientIPv6) {
		registry.mutex.RUnlock()
		return routeMissing
	}
	owned := append([]byte(nil), packet...)
	select {
	case current.outbound <- owned:
		registry.mutex.RUnlock()
		return routeQueued
	default:
		registry.mutex.RUnlock()
		return routeQueueFull
	}
}

// CancelDevices removes and then cancels matching reserved/active entries.
func (registry *Registry) CancelDevices(ctx context.Context, deviceIDs []string, cause error) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	registry.CancelDevicesDeferred(deviceIDs, cause)()
	return nil
}

// CancelDevicesDeferred removes matching routes immediately and returns the
// cancellation phase for invocation after an outer device-store lock is released.
func (registry *Registry) CancelDevicesDeferred(deviceIDs []string, cause error) func() {
	set := make(map[string]struct{}, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		set[deviceID] = struct{}{}
	}
	registry.mutex.Lock()
	cancellations := make([]context.CancelCauseFunc, 0, len(set))
	for deviceID, current := range registry.byDeviceID {
		if _, selected := set[deviceID]; selected {
			registry.removeLocked(current)
			cancellations = append(cancellations, current.cancel)
		}
	}
	registry.updateCountsLocked()
	registry.mutex.Unlock()
	return func() {
		for _, cancel := range cancellations {
			cancel(cause)
		}
	}
}

// CancelAll removes and then cancels every generation.
func (registry *Registry) CancelAll(ctx context.Context, cause error) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	registry.CancelAllDeferred(cause)()
	return nil
}

// CancelAllDeferred is the lock-order-safe two-phase form used by reload.
func (registry *Registry) CancelAllDeferred(cause error) func() {
	registry.mutex.Lock()
	cancellations := make([]context.CancelCauseFunc, 0, len(registry.byDeviceID))
	for _, current := range registry.byDeviceID {
		registry.removeLocked(current)
		cancellations = append(cancellations, current.cancel)
	}
	registry.updateCountsLocked()
	registry.mutex.Unlock()
	return func() {
		for _, cancel := range cancellations {
			cancel(cause)
		}
	}
}

// Counts returns aggregate reserved and active values for fixed metrics/health tests.
func (registry *Registry) Counts() (reserved, active int) {
	registry.mutex.RLock()
	defer registry.mutex.RUnlock()
	for _, current := range registry.byDeviceID {
		if current.active {
			active++
		} else {
			reserved++
		}
	}
	return reserved, active
}

func (registry *Registry) removeLocked(current *entry) {
	delete(registry.byDeviceID, current.reservation.DeviceID)
	if current.active {
		if registry.byAddress[current.reservation.ClientIPv4] == current {
			delete(registry.byAddress, current.reservation.ClientIPv4)
		}
		if registry.byAddress[current.reservation.ClientIPv6] == current {
			delete(registry.byAddress, current.reservation.ClientIPv6)
		}
	}
}

func (registry *Registry) updateCountsLocked() {
	if registry.metrics == nil {
		return
	}
	reserved, active := 0, 0
	for _, current := range registry.byDeviceID {
		if current.active {
			active++
		} else {
			reserved++
		}
	}
	registry.metrics.SetSessionCounts(reserved, active)
}

var _ session.Registry = (*Registry)(nil)
var _ devices.SessionRegistry = (*Registry)(nil)
