//go:build !linux

package tun

import (
	"errors"
	"os"
)

// ErrUnsupportedPlatform reports a non-Linux runtime.
var ErrUnsupportedPlatform = errors.New("TUN is supported only on Linux")

// Open returns ErrUnsupportedPlatform outside Linux.
func Open(string) (*os.File, error) { return nil, ErrUnsupportedPlatform }

// VerifyInterface returns ErrUnsupportedPlatform outside Linux.
func VerifyInterface(string, int) error { return ErrUnsupportedPlatform }
