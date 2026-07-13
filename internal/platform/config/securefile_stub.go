//go:build !linux

package config

import (
	"context"
	"errors"
)

func readOwnedFile(context.Context, string, uint32, uint32, uint32, int64, int64) ([]byte, error) {
	return nil, errors.New("secure configuration files are supported only on Linux")
}
