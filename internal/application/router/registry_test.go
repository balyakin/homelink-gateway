package router

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/balyakin/homelink-gateway/internal/application/session"
)

func reservationRequest(host byte, cancel context.CancelCauseFunc) sessionReservationRequest {
	v6 := netip.MustParseAddr("fd73:686f:6d65::").As16()
	v6[15] = host
	return sessionReservationRequest{
		deviceID: "c8886cc5-6f32-493e-88f4-6649ead8c0de",
		ipv4:     netip.AddrFrom4([4]byte{10, 73, 0, host}), ipv6: netip.AddrFrom16(v6), cancel: cancel,
	}
}

type sessionReservationRequest struct {
	deviceID string
	ipv4     netip.Addr
	ipv6     netip.Addr
	cancel   context.CancelCauseFunc
}

func (value sessionReservationRequest) port() session.ReservationRequest {
	return session.ReservationRequest{
		DeviceID: value.deviceID, ClientIPv4: value.ipv4, ClientIPv6: value.ipv6, Cancel: value.cancel,
	}
}

func TestRegistryLifecycleRoutingAndStaleDetach(t *testing.T) {
	// ARRANGE
	registry, err := NewRegistry(4)
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	request := reservationRequest(2, cancel)

	// ACT
	reservation, err := registry.Reserve(ctx, request.port())

	// ASSERT
	if err != nil || reservation.Token == 0 {
		t.Fatalf("Reserve() = %+v, %v", reservation, err)
	}
	reserved, active := registry.Counts()
	if reserved != 1 || active != 0 {
		t.Fatalf("Counts() = %d, %d", reserved, active)
	}
	queue := NewToClientQueue(1)
	if err := registry.Promote(ctx, reservation, queue); err != nil {
		t.Fatalf("Promote() error = %v", err)
	}
	packet := []byte{1, 2, 3}
	if !registry.Route(request.ipv4, packet) {
		t.Fatal("Route() = false")
	}
	packet[0] = 9
	if got := <-queue; got[0] != 1 {
		t.Fatal("Route() did not copy the packet")
	}
	if registry.Route(netip.MustParseAddr("10.73.0.254"), packet) {
		t.Fatal("Route(unknown) = true")
	}
	stale := reservation
	stale.Token++
	if err := registry.Detach(ctx, stale); err != nil {
		t.Fatalf("Detach(stale) error = %v", err)
	}
	_, active = registry.Counts()
	if active != 1 {
		t.Fatal("stale detach removed current generation")
	}
	if err := registry.Detach(ctx, reservation); err != nil {
		t.Fatalf("Detach() error = %v", err)
	}
	if reserved, active := registry.Counts(); reserved != 0 || active != 0 {
		t.Fatalf("Counts() = %d, %d", reserved, active)
	}
}

func TestRegistryCapacityDuplicateCancelAndGuards(t *testing.T) {
	if _, err := NewRegistry(0); err == nil {
		t.Fatal("NewRegistry(0) error = nil")
	}
	registry, _ := NewRegistry(1)
	ctx, cancel := context.WithCancelCause(context.Background())
	request := reservationRequest(2, cancel)
	reservation, err := registry.Reserve(ctx, request.port())
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}
	if _, err := registry.Reserve(ctx, request.port()); !errors.Is(err, ErrDeviceAlreadyConnected) {
		t.Fatalf("Reserve(duplicate) error = %v", err)
	}
	second := reservationRequest(3, cancel)
	second.deviceID = "550e8400-e29b-41d4-a716-446655440000"
	if _, err := registry.Reserve(ctx, second.port()); !errors.Is(err, ErrSessionCapacity) {
		t.Fatalf("Reserve(capacity) error = %v", err)
	}
	if err := registry.Promote(ctx, reservation, nil); err == nil {
		t.Fatal("Promote(nil queue) error = nil")
	}
	queue := NewToClientQueue(1)
	if err := registry.Promote(ctx, reservation, queue); err != nil {
		t.Fatalf("Promote() error = %v", err)
	}
	queue <- []byte{1}
	if registry.Route(request.ipv4, []byte{2}) {
		t.Fatal("Route(full queue) = true")
	}
	if result := registry.route(request.ipv4, []byte{2}); result != routeQueueFull {
		t.Fatalf("route(full queue)=%v", result)
	}
	cause := errors.New("revoke")
	if err := registry.CancelDevices(ctx, []string{reservation.DeviceID}, cause); err != nil {
		t.Fatalf("CancelDevices() error = %v", err)
	}
	if !errors.Is(context.Cause(ctx), cause) {
		t.Fatalf("context cause = %v", context.Cause(ctx))
	}
	if err := registry.CancelAll(context.Background(), cause); err != nil {
		t.Fatalf("CancelAll() error = %v", err)
	}
}

func TestRegistryInvalidAndStaleOperations(t *testing.T) {
	registry, _ := NewRegistry(4)
	canceled, cancelCanceled := context.WithCancelCause(context.Background())
	cause := errors.New("already canceled")
	cancelCanceled(cause)
	if _, err := registry.Reserve(canceled, session.ReservationRequest{}); !errors.Is(err, cause) {
		t.Fatalf("Reserve(canceled) error = %v", err)
	}
	if _, err := registry.Reserve(context.Background(), session.ReservationRequest{}); err == nil {
		t.Fatal("Reserve(invalid) error = nil")
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	request := reservationRequest(2, cancel)
	reservation, err := registry.Reserve(ctx, request.port())
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}
	stale := reservation
	stale.Token++
	if err := registry.Promote(ctx, stale, NewToClientQueue(1)); !errors.Is(err, ErrStaleReservation) {
		t.Fatalf("Promote(stale) error = %v", err)
	}
	stale = reservation
	stale.ClientIPv4 = netip.MustParseAddr("10.73.0.99")
	if err := registry.Promote(ctx, stale, NewToClientQueue(1)); !errors.Is(err, ErrStaleReservation) {
		t.Fatalf("Promote(mutated reservation) error = %v", err)
	}
	if err := registry.Promote(ctx, reservation, NewToClientQueue(1)); err != nil {
		t.Fatalf("Promote() error = %v", err)
	}
	if err := registry.Promote(ctx, reservation, NewToClientQueue(1)); !errors.Is(err, ErrStaleReservation) {
		t.Fatalf("Promote(active) error = %v", err)
	}
	if err := registry.CancelAll(ctx, errors.New("shutdown")); err != nil {
		t.Fatalf("CancelAll() error = %v", err)
	}
}

func TestRegistryDeferredCancellationPhases(t *testing.T) {
	registry, err := NewRegistry(2)
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	firstCtx, firstCancel := context.WithCancelCause(context.Background())
	secondCtx, secondCancel := context.WithCancelCause(context.Background())
	first := reservationRequest(2, firstCancel)
	second := reservationRequest(3, secondCancel)
	second.deviceID = "550e8400-e29b-41d4-a716-446655440000"
	if _, err := registry.Reserve(firstCtx, first.port()); err != nil {
		t.Fatalf("Reserve(first) error = %v", err)
	}
	if _, err := registry.Reserve(secondCtx, second.port()); err != nil {
		t.Fatalf("Reserve(second) error = %v", err)
	}

	cause := errors.New("configuration changed")
	complete := registry.CancelAllDeferred(cause)
	if reserved, active := registry.Counts(); reserved != 0 || active != 0 {
		t.Fatalf("Counts() before completion = %d, %d", reserved, active)
	}
	if context.Cause(firstCtx) != nil || context.Cause(secondCtx) != nil {
		t.Fatal("deferred cancellation ran while registry mutation was in progress")
	}
	complete()
	if !errors.Is(context.Cause(firstCtx), cause) || !errors.Is(context.Cause(secondCtx), cause) {
		t.Fatalf("cancellation causes = %v, %v", context.Cause(firstCtx), context.Cause(secondCtx))
	}

	canceledCtx, cancel := context.WithCancelCause(context.Background())
	cancel(cause)
	if err := registry.CancelDevices(canceledCtx, nil, cause); !errors.Is(err, cause) {
		t.Fatalf("CancelDevices(canceled) error = %v", err)
	}
}
