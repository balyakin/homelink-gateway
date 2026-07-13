//go:build !linux

package main

import (
	"context"
	"errors"
	"time"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

func (*peerClient) runTunnel(context.Context, homelinkv1.ControlChallenge, string, time.Duration) error {
	return errors.New("integration TUN is supported only on Linux")
}
