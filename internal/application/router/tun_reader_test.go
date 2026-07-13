package router

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/balyakin/homelink-gateway/internal/application/session"
	"github.com/balyakin/homelink-gateway/internal/testutil/packets"
)

type sequenceReader struct {
	packets [][]byte
	index   int
}

type temporaryError struct{ timeout, temporary bool }

func (value temporaryError) Error() string   { return "temporary read" }
func (value temporaryError) Timeout() bool   { return value.timeout }
func (value temporaryError) Temporary() bool { return value.temporary }

type errorReader struct{ errors []error }

func (reader *errorReader) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	if len(reader.errors) == 0 {
		<-ctx.Done()
		return 0, os.ErrClosed
	}
	err := reader.errors[0]
	reader.errors = reader.errors[1:]
	return 0, err
}

func (reader *sequenceReader) ReadPacket(ctx context.Context, buffer []byte) (int, error) {
	if reader.index < len(reader.packets) {
		packet := reader.packets[reader.index]
		reader.index++
		copy(buffer, packet)
		return len(packet), nil
	}
	<-ctx.Done()
	return 0, os.ErrClosed
}

type routerMetrics struct {
	reserved, active, toTUN, routed, badFrame, policy, ipv6, backpressure, noRoute, queueFull, failures int
}

func (metrics *routerMetrics) SetSessionCounts(reserved, active int) {
	metrics.reserved, metrics.active = reserved, active
}
func (metrics *routerMetrics) PacketToTUN()       { metrics.toTUN++ }
func (metrics *routerMetrics) PacketToClient()    { metrics.routed++ }
func (metrics *routerMetrics) DropBadFrame()      { metrics.badFrame++ }
func (metrics *routerMetrics) DropPolicy()        { metrics.policy++ }
func (metrics *routerMetrics) DropIPv6Block()     { metrics.ipv6++ }
func (metrics *routerMetrics) DropBackpressure()  { metrics.backpressure++ }
func (metrics *routerMetrics) DropNoRoute()       { metrics.noRoute++ }
func (metrics *routerMetrics) DropToClientQueue() { metrics.queueFull++ }
func (metrics *routerMetrics) TUNFailure()        { metrics.failures++ }
func (metrics *routerMetrics) TUNWriteFailure()   { metrics.failures++ }

func TestRunFromTUNRoutesAndStops(t *testing.T) {
	registry, _ := NewRegistry(1)
	ctx, cancel := context.WithCancelCause(context.Background())
	request := reservationRequest(2, cancel)
	reservation, _ := registry.Reserve(ctx, request.port())
	queue := NewToClientQueue(2)
	_ = registry.Promote(ctx, reservation, queue)
	packet := packets.IPv4(netip.MustParseAddr("8.8.8.8"), request.ipv4, nil)
	ipv6 := make([]byte, 41)
	ipv6[0], ipv6[5], ipv6[6], ipv6[7] = 0x60, 1, 59, 64
	reader := &sequenceReader{packets: [][]byte{{}, {0x60}, make([]byte, 1281), ipv6, packet}}
	metrics := &routerMetrics{}
	fatal := &fakeFatal{}
	heartbeats := 0
	done := make(chan error, 1)
	go func() {
		done <- RunFromTUN(ctx, reader, registry, metrics, fatal, func(time.Time) {
			heartbeats++
			if heartbeats == 5 {
				cancel(context.Canceled)
			}
		})
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunFromTUN=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("RunFromTUN did not stop")
	}
	if len(queue) != 1 || metrics.routed != 0 || metrics.badFrame != 3 || metrics.ipv6 != 1 || fatal.err != nil {
		t.Fatalf("queue=%d metrics=%+v fatal=%v", len(queue), metrics, fatal.err)
	}
}

type blockingIPChannel struct{}

func (*blockingIPChannel) ReceiveBinary(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, context.Cause(ctx)
}
func (*blockingIPChannel) SendBinary(ctx context.Context, _ []byte) error { return context.Cause(ctx) }
func (*blockingIPChannel) BufferedAmount() uint64                         { return 0 }
func (*blockingIPChannel) WaitBufferedLow(ctx context.Context) error {
	<-ctx.Done()
	return context.Cause(ctx)
}
func (*blockingIPChannel) Close(context.Context) error { return nil }

type delayedCancelIPChannel struct {
	started  chan struct{}
	release  chan struct{}
	startOne sync.Once
}

func (channel *delayedCancelIPChannel) ReceiveBinary(ctx context.Context) ([]byte, error) {
	channel.startOne.Do(func() { close(channel.started) })
	<-ctx.Done()
	<-channel.release
	return nil, context.Cause(ctx)
}
func (*delayedCancelIPChannel) SendBinary(ctx context.Context, _ []byte) error {
	return context.Cause(ctx)
}
func (*delayedCancelIPChannel) BufferedAmount() uint64 { return 0 }
func (*delayedCancelIPChannel) WaitBufferedLow(ctx context.Context) error {
	<-ctx.Done()
	return context.Cause(ctx)
}
func (*delayedCancelIPChannel) Close(context.Context) error { return nil }

func TestRegistryDataPlaneConfiguration(t *testing.T) {
	registry, _ := NewRegistry(1)
	metrics := &routerMetrics{}
	if err := registry.ConfigureDataPlane(nil, &fakeFatal{}, metrics, 1048576, 30*time.Second); err == nil {
		t.Fatal("nil writer accepted")
	}
	writer := &fakeWriter{cancel: func(error) {}}
	if err := registry.ConfigureDataPlane(writer, &fakeFatal{}, metrics, 1048576, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureDataPlane(writer, &fakeFatal{}, metrics, 1048576, 30*time.Second); err == nil {
		t.Fatal("duplicate configuration accepted")
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	request := reservationRequest(2, cancel)
	reservation, _ := registry.Reserve(ctx, request.port())
	if metrics.reserved != 1 || metrics.active != 0 {
		t.Fatalf("reserved gauges=%+v", metrics)
	}
	if err := registry.Promote(ctx, reservation, make(chan []byte, 1)); err != nil {
		t.Fatal(err)
	}
	if metrics.reserved != 0 || metrics.active != 1 {
		t.Fatalf("active gauges=%+v", metrics)
	}
	cancel(context.Canceled)
	gate := make(chan struct{})
	close(gate)
	if err := registry.RunDataPlane(ctx, reservation, &blockingIPChannel{}, 1, gate, make(chan []byte)); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunDataPlane=%v", err)
	}
	unconfigured, _ := NewRegistry(1)
	if err := unconfigured.RunDataPlane(context.Background(), session.Reservation{}, &blockingIPChannel{}, 1, gate, make(chan []byte)); err == nil {
		t.Fatal("unconfigured data plane accepted")
	}
}

func TestRegistryDataPlaneLivesUntilOwnerCancellation(t *testing.T) {
	registry, _ := NewRegistry(1)
	if err := registry.ConfigureDataPlane(&fakeWriter{cancel: func(error) {}}, &fakeFatal{}, &routerMetrics{}, 1048576, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	reservation, err := registry.Reserve(ctx, reservationRequest(2, cancel).port())
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	close(gate)
	done := make(chan error, 1)
	go func() {
		done <- registry.RunDataPlane(ctx, reservation, &blockingIPChannel{}, 1, gate, make(chan []byte))
	}()
	select {
	case err := <-done:
		t.Fatalf("data plane stopped before owner cancellation: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	cancel(context.Canceled)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunDataPlane() error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("data plane did not stop after owner cancellation")
	}
}

func TestRegistryDataPlaneWaitsForOwnedWorkers(t *testing.T) {
	registry, _ := NewRegistry(1)
	if err := registry.ConfigureDataPlane(
		&fakeWriter{cancel: func(error) {}}, &fakeFatal{}, &routerMetrics{}, 1048576, 30*time.Second,
	); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	reservation, err := registry.Reserve(ctx, reservationRequest(2, cancel).port())
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	close(gate)
	channel := &delayedCancelIPChannel{started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- registry.RunDataPlane(ctx, reservation, channel, 1, gate, make(chan []byte))
	}()
	<-channel.started
	cancel(context.Canceled)
	select {
	case err := <-done:
		t.Fatalf("RunDataPlane returned before its worker settled: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(channel.release)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunDataPlane() error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("RunDataPlane did not return after worker settled")
	}
}

func TestRunFromTUNErrorBranches(t *testing.T) {
	registry, _ := NewRegistry(1)
	metrics := &routerMetrics{}
	fatal := &fakeFatal{}
	if err := RunFromTUN(context.Background(), nil, registry, metrics, fatal, func(time.Time) {}); err == nil {
		t.Fatal("nil reader accepted")
	}
	if err := RunFromTUN(context.Background(), &errorReader{errors: []error{errors.New("permanent")}}, registry, metrics, fatal, func(time.Time) {}); err == nil || metrics.failures != 1 || fatal.err == nil {
		t.Fatalf("permanent error=%v metrics=%+v fatal=%v", err, metrics, fatal.err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	heartbeats := 0
	reader := &errorReader{errors: []error{temporaryError{timeout: true}, os.ErrClosed}}
	err := RunFromTUN(ctx, reader, registry, &routerMetrics{}, &fakeFatal{}, func(time.Time) { heartbeats++; cancel(context.Canceled) })
	if !errors.Is(err, context.Canceled) || heartbeats != 1 {
		t.Fatalf("timeout path=%v heartbeats=%d", err, heartbeats)
	}
	ctx, cancel = context.WithCancelCause(context.Background())
	reader = &errorReader{errors: []error{syscall.EINTR, temporaryError{temporary: true}}}
	go func() { time.Sleep(5 * time.Millisecond); cancel(context.Canceled) }()
	if err := RunFromTUN(ctx, reader, registry, &routerMetrics{}, &fakeFatal{}, func(time.Time) {}); !errors.Is(err, context.Canceled) {
		t.Fatalf("retry path=%v", err)
	}
}

type writableSender struct {
	amount  uint64
	waitErr error
	lower   bool
}

func (*writableSender) SendBinary(context.Context, []byte) error { return nil }
func (sender *writableSender) BufferedAmount() uint64            { return sender.amount }
func (sender *writableSender) WaitBufferedLow(context.Context) error {
	if sender.lower {
		sender.amount = 0
	}
	return sender.waitErr
}

func TestWaitWritableBranches(t *testing.T) {
	if err := waitWritable(context.Background(), &writableSender{amount: 2, lower: true}, 1, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := waitWritable(context.Background(), &writableSender{amount: 2, waitErr: context.DeadlineExceeded}, 1, 30*time.Second); !errors.Is(err, ErrDataChannelStalled) {
		t.Fatalf("deadline=%v", err)
	}
	want := errors.New("wake failure")
	if err := waitWritable(context.Background(), &writableSender{amount: 2, waitErr: want}, 1, 30*time.Second); !errors.Is(err, want) {
		t.Fatalf("failure=%v", err)
	}
}
