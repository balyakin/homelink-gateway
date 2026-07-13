//go:build linux

// Package systemdnotify sends bounded readiness/watchdog state to systemd without an external dependency.
package systemdnotify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Notify writes one allowlisted state datagram, or succeeds when not running under systemd.
func Notify(ctx context.Context, state string) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if err := validateState(state); err != nil {
		return err
	}
	socketPath := os.Getenv("NOTIFY_SOCKET")
	if socketPath == "" {
		return nil
	}
	if strings.HasPrefix(socketPath, "@") {
		socketPath = "\x00" + strings.TrimPrefix(socketPath, "@")
	}
	address := &net.UnixAddr{Name: socketPath, Net: "unixgram"}
	connection, err := net.DialUnix("unixgram", nil, address)
	if err != nil {
		return fmt.Errorf("dial systemd notify socket: %w", err)
	}
	writeDeadline := time.Now().Add(500 * time.Millisecond)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(writeDeadline) {
		writeDeadline = deadline
	}
	if err := connection.SetWriteDeadline(writeDeadline); err != nil {
		return errors.Join(fmt.Errorf("set systemd notify deadline: %w", err), connection.Close())
	}
	written, writeErr := connection.Write([]byte(state))
	closeErr := connection.Close()
	if writeErr != nil {
		return errors.Join(fmt.Errorf("write systemd notification: %w", writeErr), closeErr)
	}
	if written != len(state) {
		return errors.Join(io.ErrShortWrite, closeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close systemd notify socket: %w", closeErr)
	}
	return nil
}

func validateState(state string) error {
	if len(state) == 0 || len(state) > 512 || strings.ContainsAny(state, "\n\r\x00") {
		return errors.New("invalid systemd notification state")
	}
	if state == "READY=1" || state == "WATCHDOG=1" || state == "RELOADING=1" || state == "STOPPING=1" {
		return nil
	}
	if strings.HasPrefix(state, "STATUS=") && len(state) > len("STATUS=") {
		return nil
	}
	return errors.New("unsupported systemd notification state")
}
