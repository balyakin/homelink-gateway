package router

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/balyakin/homelink-gateway/internal/domain/routing"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

type fakeIPChannel struct {
	frames [][]byte
	index  int
	endErr error
}

func (channel *fakeIPChannel) ReceiveBinary(ctx context.Context) ([]byte, error) {
	if channel.index < len(channel.frames) {
		frame := channel.frames[channel.index]
		channel.index++
		return frame, nil
	}
	if channel.endErr != nil {
		return nil, channel.endErr
	}
	return nil, context.Cause(ctx)
}
func (*fakeIPChannel) SendBinary(context.Context, []byte) error { return nil }
func (*fakeIPChannel) BufferedAmount() uint64                   { return 0 }
func (*fakeIPChannel) WaitBufferedLow(context.Context) error    { return nil }
func (*fakeIPChannel) Close(context.Context) error              { return nil }

type fakeWriter struct {
	packet []byte
	cancel context.CancelCauseFunc
	err    error
}

func (writer *fakeWriter) WritePacket(context.Context, []byte) error {
	if writer.err != nil {
		return writer.err
	}
	writer.packet = []byte{1}
	writer.cancel(context.Canceled)
	return nil
}

type fakeFatal struct{ err error }

func (fatal *fakeFatal) Fail(err error) { fatal.err = err }

func TestRunToTUNAuthenticatesPolicyAndEscalates(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	packet := []byte{0x45, 0, 0, 20, 0, 1, 0x40, 0, 64, 1, 0, 0, 10, 73, 0, 2, 1, 1, 1, 1}
	frame, err := homelinkv1.EncodeFrame(homelinkv1.FrameIPv4, 1, 1, packet)
	if err != nil {
		t.Fatalf("EncodeFrame() error = %v", err)
	}
	channel := &fakeIPChannel{frames: [][]byte{{1}, frame}}
	policy, _ := routing.NewPolicy(netip.MustParseAddr("10.73.0.2"), netip.MustParseAddr("fd73:686f:6d65::2"))
	writer := &fakeWriter{cancel: cancel}
	fatal := &fakeFatal{}
	metrics := &routerMetrics{}
	gate := make(chan struct{})
	close(gate)
	err = RunToTUN(ctx, channel, gate, 1, policy, writer, fatal, metrics)
	if !errors.Is(err, context.Canceled) || len(writer.packet) == 0 || fatal.err != nil {
		t.Fatalf("RunToTUN() = packet %v, fatal %v, error %v", writer.packet, fatal.err, err)
	}
	if metrics.badFrame != 1 || metrics.toTUN != 1 {
		t.Fatalf("packet metrics=%+v", metrics)
	}

	ctx, cancel = context.WithCancelCause(context.Background())
	channel = &fakeIPChannel{frames: [][]byte{frame}}
	tunErr := errors.Join(ErrTUNUnavailable, errors.New("write failed"))
	writer = &fakeWriter{cancel: cancel, err: tunErr}
	fatal = &fakeFatal{}
	err = RunToTUN(ctx, channel, gate, 1, policy, writer, fatal, metrics)
	if !errors.Is(err, ErrTUNUnavailable) || fatal.err == nil {
		t.Fatalf("RunToTUN(TUN failure) = fatal %v, error %v", fatal.err, err)
	}
}

func TestRunToTUNPolicyAndIPv6Metrics(t *testing.T) {
	policy, _ := routing.NewPolicy(netip.MustParseAddr("10.73.0.2"), netip.MustParseAddr("fd73:686f:6d65::2"))
	gate := make(chan struct{})
	close(gate)
	stop := errors.New("stop")
	metrics := &routerMetrics{}

	spoofed := []byte{0x45, 0, 0, 20, 0, 1, 0x40, 0, 64, 1, 0, 0, 10, 73, 0, 3, 1, 1, 1, 1}
	frame, _ := homelinkv1.EncodeFrame(homelinkv1.FrameIPv4, 1, 1, spoofed)
	err := RunToTUN(
		context.Background(), &fakeIPChannel{frames: [][]byte{frame}, endErr: stop}, gate, 1,
		policy, &fakeWriter{}, &fakeFatal{}, metrics,
	)
	if !errors.Is(err, stop) || metrics.policy != 1 {
		t.Fatalf("spoof outcome err=%v metrics=%+v", err, metrics)
	}

	ipv6 := make([]byte, 41)
	ipv6[0], ipv6[5], ipv6[6], ipv6[7] = 0x60, 1, 59, 64
	source, destination := netip.MustParseAddr("fd73:686f:6d65::2").As16(), netip.MustParseAddr("2606:4700:4700::1111").As16()
	copy(ipv6[8:24], source[:])
	copy(ipv6[24:40], destination[:])
	frame, _ = homelinkv1.EncodeFrame(homelinkv1.FrameIPv6, 1, 2, ipv6)
	err = RunToTUN(
		context.Background(), &fakeIPChannel{frames: [][]byte{frame}, endErr: stop}, gate, 1,
		policy, &fakeWriter{}, &fakeFatal{}, metrics,
	)
	if !errors.Is(err, stop) || metrics.ipv6 != 1 {
		t.Fatalf("IPv6 outcome err=%v metrics=%+v", err, metrics)
	}
}

type fakeSender struct {
	mutex  sync.Mutex
	amount uint64
	sent   [][]byte
	cancel context.CancelCauseFunc
}

func (sender *fakeSender) SendBinary(_ context.Context, payload []byte) error {
	sender.mutex.Lock()
	sender.sent = append(sender.sent, append([]byte(nil), payload...))
	sender.mutex.Unlock()
	sender.cancel(context.Canceled)
	return nil
}
func (sender *fakeSender) BufferedAmount() uint64 { return sender.amount }
func (sender *fakeSender) WaitBufferedLow(ctx context.Context) error {
	<-ctx.Done()
	return context.Cause(ctx)
}

func TestRunToClientAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	sender := &fakeSender{cancel: cancel}
	metrics := &routerMetrics{}
	queue := NewToClientQueue(1)
	queue <- []byte{0x45, 0, 0, 20, 0, 1, 0x40, 0, 64, 1, 0, 0, 1, 1, 1, 1, 10, 73, 0, 2}
	err := RunToClient(ctx, sender, queue, 1, 1048576, 30*time.Second, metrics)
	if !errors.Is(err, context.Canceled) || len(sender.sent) != 1 || metrics.routed != 1 {
		t.Fatalf("RunToClient() sent = %d, error = %v", len(sender.sent), err)
	}

	ctx, cancel = context.WithCancelCause(context.Background())
	sender = &fakeSender{amount: 1048577, cancel: cancel}
	cause := errors.New("stop")
	cancel(cause)
	err = RunToClient(ctx, sender, queue, 1, 1048576, 30*time.Second, metrics)
	if !errors.Is(err, cause) {
		t.Fatalf("RunToClient(canceled) error = %v", err)
	}
	if err := RunToClient(context.Background(), nil, queue, 1, 1, 30*time.Second, metrics); err == nil {
		t.Fatal("RunToClient(nil) error = nil")
	}
	stallSender := &writableSender{amount: 2, waitErr: context.DeadlineExceeded}
	if err := RunToClient(
		context.Background(), stallSender, queue, 1, 1, 30*time.Second, metrics,
	); !errors.Is(err, ErrDataChannelStalled) || metrics.backpressure != 1 {
		t.Fatalf("stall outcome err=%v metrics=%+v", err, metrics)
	}
}
