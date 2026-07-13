package router

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/balyakin/homelink-gateway/internal/application/session"
	"github.com/balyakin/homelink-gateway/internal/domain/routing"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

// RunFromTUN owns the daemon-wide reusable read buffer and routes exact active destinations.
func RunFromTUN(
	ctx context.Context,
	reader PacketReader,
	registry *Registry,
	metrics Metrics,
	fatalSink FatalSink,
	heartbeat func(time.Time),
) error {
	if reader == nil || registry == nil || metrics == nil || fatalSink == nil || heartbeat == nil {
		return errors.New("TUN reader dependencies are invalid")
	}
	buffer := make([]byte, 2048)
	backoff := time.Millisecond
	for {
		count, err := reader.ReadPacket(ctx, buffer)
		if err != nil {
			if context.Cause(ctx) != nil && (errors.Is(err, os.ErrClosed) || errors.Is(err, context.Canceled)) {
				return context.Cause(ctx)
			}
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			var networkError interface {
				Timeout() bool
				Temporary() bool
			}
			if errors.As(err, &networkError) && networkError.Timeout() {
				heartbeat(time.Now())
				continue
			}
			if errors.As(err, &networkError) && networkError.Temporary() {
				timer := time.NewTimer(backoff)
				select {
				case <-timer.C:
				case <-ctx.Done():
					if !timer.Stop() {
						<-timer.C
					}
					return context.Cause(ctx)
				}
				backoff *= 2
				if backoff > 100*time.Millisecond {
					backoff = 100 * time.Millisecond
				}
				continue
			}
			metrics.TUNFailure()
			failure := fmt.Errorf("read TUN packet: %w", err)
			fatalSink.Fail(failure)
			return failure
		}
		heartbeat(time.Now())
		backoff = time.Millisecond
		if count <= 0 || count > homelinkv1.MaxIPPacketLen {
			metrics.DropBadFrame()
			continue
		}
		family, err := homelinkv1.FamilyFromPacket(buffer[:count])
		if err != nil {
			metrics.DropBadFrame()
			continue
		}
		packet, err := routing.Inspect(family, buffer[:count])
		if err != nil {
			metrics.DropBadFrame()
			continue
		}
		if family == homelinkv1.FrameIPv6 {
			metrics.DropIPv6Block()
			continue
		}
		switch registry.route(packet.Destination, buffer[:count]) {
		case routeMissing:
			metrics.DropNoRoute()
		case routeQueueFull:
			metrics.DropToClientQueue()
		}
	}
}

var (
	// ErrDataChannelStalled reports a continuous 30-second high-water period.
	ErrDataChannelStalled = errors.New("DataChannel stalled")
	// ErrTUNUnavailable classifies a shared packet-writer failure.
	ErrTUNUnavailable = errors.New("TUN unavailable")
	// ErrFrameSequenceExhausted reports that no further frame can be encoded without wrapping.
	ErrFrameSequenceExhausted = errors.New("server frame sequence exhausted")
)

// RunToTUN consumes the adapter-owned inbound queue after the active gate.
func RunToTUN(
	ctx context.Context,
	channel session.IPChannel,
	activeGate <-chan struct{},
	tag uint64,
	policy routing.Policy,
	writer PacketWriter,
	fatalSink FatalSink,
	metrics Metrics,
) error {
	if channel == nil || activeGate == nil || writer == nil || fatalSink == nil || metrics == nil || tag == 0 {
		return errors.New("run-to-TUN dependencies are invalid")
	}
	for {
		frameData, err := channel.ReceiveBinary(ctx)
		if err != nil {
			return err
		}
		select {
		case <-activeGate:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		frame, err := homelinkv1.DecodeFrame(frameData, tag)
		if err != nil {
			metrics.DropBadFrame()
			continue
		}
		packet, err := routing.Inspect(frame.Family, frame.Packet)
		if err != nil {
			metrics.DropBadFrame()
			continue
		}
		if err := policy.Allow(packet); err != nil {
			if errors.Is(err, routing.ErrIPv6Blocked) {
				metrics.DropIPv6Block()
			} else {
				metrics.DropPolicy()
			}
			continue
		}
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if err := writer.WritePacket(ctx, frame.Packet); err != nil {
			if errors.Is(err, ErrTUNUnavailable) {
				metrics.TUNWriteFailure()
				fatalSink.Fail(fmt.Errorf("write routed packet: %w", err))
			}
			return err
		}
		metrics.PacketToTUN()
	}
}

// RunToClient drains one bounded queue through low-water backpressure.
func RunToClient(
	ctx context.Context,
	sender IPFrameSender,
	queue <-chan []byte,
	tag uint64,
	highWater uint64,
	stallTimeout time.Duration,
	metrics Metrics,
) error {
	if sender == nil || queue == nil || metrics == nil || tag == 0 || highWater == 0 || stallTimeout != 30*time.Second {
		return errors.New("run-to-client dependencies are invalid")
	}
	sequence := uint64(1)
	for {
		if sequence == 0 {
			return ErrFrameSequenceExhausted
		}
		if err := waitWritable(ctx, sender, highWater, stallTimeout); err != nil {
			if errors.Is(err, ErrDataChannelStalled) {
				metrics.DropBackpressure()
			}
			return err
		}
		var packet []byte
		select {
		case packet = <-queue:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		family, err := homelinkv1.FamilyFromPacket(packet)
		if err != nil {
			metrics.DropBadFrame()
			continue
		}
		if _, err := routing.Inspect(family, packet); err != nil {
			metrics.DropBadFrame()
			continue
		}
		frame, err := homelinkv1.EncodeFrame(family, tag, sequence, packet)
		if err != nil {
			continue
		}
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if err := sender.SendBinary(ctx, frame); err != nil {
			return err
		}
		metrics.PacketToClient()
		if sequence == ^uint64(0) {
			sequence = 0
			continue
		}
		sequence++
	}
}

func waitWritable(ctx context.Context, sender IPFrameSender, highWater uint64, stallTimeout time.Duration) error {
	if sender.BufferedAmount() <= highWater {
		return nil
	}
	deadline := time.Now().Add(stallTimeout)
	for sender.BufferedAmount() > highWater {
		waitCtx, cancel := context.WithDeadline(ctx, deadline)
		err := sender.WaitBufferedLow(waitCtx)
		cancel()
		if err != nil {
			if context.Cause(ctx) != nil {
				return context.Cause(ctx)
			}
			if errors.Is(err, context.DeadlineExceeded) || !time.Now().Before(deadline) {
				return ErrDataChannelStalled
			}
			return err
		}
		if !time.Now().Before(deadline) && sender.BufferedAmount() > highWater {
			return ErrDataChannelStalled
		}
	}
	return nil
}
