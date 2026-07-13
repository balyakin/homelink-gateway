package tun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/balyakin/homelink-gateway/internal/application/router"
)

// Device wraps one nonblocking persistent TUN attachment.
type Device struct{ file *os.File }

// NewDevice verifies runtime deadline support before workers start.
func NewDevice(file *os.File) (*Device, error) {
	if file == nil {
		return nil, errors.New("TUN file is required")
	}
	if err := file.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
		return nil, fmt.Errorf("verify TUN read deadline: %w", err)
	}
	if err := file.SetReadDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear TUN read deadline: %w", err)
	}
	return &Device{file: file}, nil
}

// ReadPacket reads one complete raw IP packet with a five-second heartbeat deadline.
func (device *Device) ReadPacket(ctx context.Context, buffer []byte) (int, error) {
	if err := context.Cause(ctx); err != nil {
		return 0, err
	}
	if err := device.file.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return 0, fmt.Errorf("set TUN read deadline: %w", err)
	}
	return device.file.Read(buffer)
}

// Close closes the attachment and unblocks pending operations.
func (device *Device) Close() error { return device.file.Close() }

var _ router.PacketReader = (*Device)(nil)
