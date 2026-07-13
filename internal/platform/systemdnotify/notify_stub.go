//go:build !linux

// Package systemdnotify is unsupported outside Linux.
package systemdnotify

import (
	"context"
	"errors"
)

func Notify(context.Context, string) error {
	return errors.New("systemd notification is supported only on Linux")
}
