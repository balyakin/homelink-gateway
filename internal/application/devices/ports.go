package devices

import (
	"context"
	"io/fs"

	"github.com/balyakin/homelink-gateway/internal/domain/device"
)

//go:generate go tool mockgen -typed -source=ports.go -destination=mock_ports_test.go -package=devices

// CommitState describes visibility and crash durability of a file publication.
type CommitState uint8

const (
	// CommitNotPublished guarantees that the target did not change.
	CommitNotPublished CommitState = iota + 1
	// CommitDurable means publication and directory synchronization succeeded.
	CommitDurable
	// CommitUncertain means publication is visible but crash durability is unknown.
	CommitUncertain
)

// Transaction is valid only inside Repository.WithExclusive.
type Transaction interface {
	Load(ctx context.Context) (device.Snapshot, error)
	Create(ctx context.Context, record device.Record) (CommitState, error)
	Replace(ctx context.Context, record device.Record) (CommitState, error)
}

// Repository loads immutable snapshots and owns exclusive mutations.
type Repository interface {
	Load(ctx context.Context) (device.Snapshot, error)
	WithExclusive(ctx context.Context, run func(context.Context, Transaction) error) error
}

// BundleWriter durably publishes or removes an exact pairing bundle.
type BundleWriter interface {
	WriteExclusive(ctx context.Context, path string, bundle PairingBundle, mode fs.FileMode) (CommitState, error)
	Remove(ctx context.Context, path string) (CommitState, error)
}

// SessionRegistry cancels reserved and active session generations after unlock.
type SessionRegistry interface {
	CancelDevices(ctx context.Context, deviceIDs []string, cause error) error
	CancelAll(ctx context.Context, cause error) error
}
