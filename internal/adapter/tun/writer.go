package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/balyakin/homelink-gateway/internal/application/router"
)

// Writer serializes all session writes to one TUN attachment.
type Writer struct {
	file  *os.File
	mutex sync.Mutex
}

// NewWriter validates the shared TUN file.
func NewWriter(file *os.File) (*Writer, error) {
	if file == nil {
		return nil, errors.New("TUN file is required")
	}
	return &Writer{file: file}, nil
}

// WritePacket writes exactly one packet under the normative deadline/error rules.
func (writer *Writer) WritePacket(ctx context.Context, packet []byte) error {
	writer.mutex.Lock()
	defer writer.mutex.Unlock()
	if err := context.Cause(ctx); err != nil {
		return err
	}
	writeDeadline := time.Now().Add(time.Second)
	if ctxDeadline, hasDeadline := ctx.Deadline(); hasDeadline && ctxDeadline.Before(writeDeadline) {
		writeDeadline = ctxDeadline
	}
	if err := writer.file.SetWriteDeadline(writeDeadline); err != nil {
		return errors.Join(router.ErrTUNUnavailable, fmt.Errorf("set TUN write deadline: %w", err))
	}
	written, writeErr := writer.file.Write(packet)
	clearErr := writer.file.SetWriteDeadline(time.Time{})
	if writeErr != nil {
		if ctx.Err() != nil && isTUNContextStop(writeErr) && clearErr == nil {
			return errors.Join(context.Cause(ctx), fmt.Errorf("interrupt TUN write: %w", writeErr))
		}
		return errors.Join(router.ErrTUNUnavailable, fmt.Errorf("write TUN packet: %w", writeErr), clearErr)
	}
	if clearErr != nil {
		return errors.Join(router.ErrTUNUnavailable, fmt.Errorf("clear TUN write deadline: %w", clearErr))
	}
	if written != len(packet) {
		return errors.Join(router.ErrTUNUnavailable, io.ErrShortWrite)
	}
	return nil
}

func isTUNContextStop(err error) bool {
	var networkError net.Error
	return errors.Is(err, os.ErrClosed) || errors.As(err, &networkError) && networkError.Timeout()
}

var _ router.PacketWriter = (*Writer)(nil)
