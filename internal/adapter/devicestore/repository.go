package devicestore

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/balyakin/homelink-gateway/internal/application/devices"
	"github.com/balyakin/homelink-gateway/internal/application/session"
	"github.com/balyakin/homelink-gateway/internal/domain/device"
	"github.com/balyakin/homelink-gateway/internal/platform/safeio"
)

// Repository owns the immutable current snapshot and cross-process mutation lock.
type Repository struct {
	directory string
	staging   string
	uid       uint32
	gid       uint32
	mutex     sync.RWMutex
	snapshot  atomic.Pointer[device.Snapshot]
}

// NewRepository validates narrow paths and constructs an unloaded repository.
func NewRepository(directory string, homelinkGID uint32) (*Repository, error) {
	return newRepository(directory, 0, homelinkGID)
}

func newRepository(directory string, uid, homelinkGID uint32) (*Repository, error) {
	if directory == "" || !filepath.IsAbs(directory) {
		return nil, errors.New("absolute devices directory is required")
	}
	empty, err := device.NewSnapshot(nil)
	if err != nil {
		return nil, err
	}
	repository := &Repository{
		directory: directory, staging: filepath.Join(directory, ".staging"),
		uid: uid, gid: homelinkGID,
	}
	repository.snapshot.Store(&empty)
	return repository, nil
}

// Load reads and publishes one fully validated snapshot under shared locks.
func (repository *Repository) Load(ctx context.Context) (snapshot device.Snapshot, returnErr error) {
	repository.mutex.RLock()
	defer repository.mutex.RUnlock()
	lock, err := acquireFileLock(ctx, repository.directory, repository.uid, repository.gid, false)
	if err != nil {
		return device.Snapshot{}, err
	}
	defer func() { returnErr = errors.Join(returnErr, lock.release()) }()
	snapshot, err = loadSnapshot(repository.directory, repository.uid, repository.gid, time.Now().UTC())
	if err != nil {
		return device.Snapshot{}, err
	}
	repository.snapshot.Store(&snapshot)
	return snapshot, nil
}

// Reload validates and publishes one candidate while excluding admissions and
// cross-process record writers. The returned completion runs only after the
// device lock is released, so session cancellation cannot invert lock order.
func (repository *Repository) Reload(
	ctx context.Context,
	apply func(device.Snapshot) (func(), error),
) (snapshot device.Snapshot, published bool, returnErr error) {
	if apply == nil {
		return device.Snapshot{}, false, errors.New("reload apply callback is required")
	}
	if err := context.Cause(ctx); err != nil {
		return device.Snapshot{}, false, err
	}
	repository.mutex.Lock()
	lock, err := acquireFileLock(ctx, repository.directory, repository.uid, repository.gid, false)
	if err != nil {
		repository.mutex.Unlock()
		return device.Snapshot{}, false, err
	}
	snapshot, err = loadSnapshot(repository.directory, repository.uid, repository.gid, time.Now().UTC())
	var complete func()
	if err == nil {
		complete, err = apply(snapshot)
	}
	if err == nil {
		repository.snapshot.Store(&snapshot)
		published = true
	}
	releaseErr := lock.release()
	repository.mutex.Unlock()
	if err == nil && complete != nil {
		complete()
	}
	return snapshot, published, errors.Join(err, releaseErr)
}

// Lookup returns a value copy after releasing the repository read lock.
func (repository *Repository) Lookup(ctx context.Context, deviceID string) (device.Record, bool, error) {
	if err := context.Cause(ctx); err != nil {
		return device.Record{}, false, err
	}
	repository.mutex.RLock()
	defer repository.mutex.RUnlock()
	record, ok := repository.snapshot.Load().Lookup(deviceID)
	return record, ok, nil
}

// WithCurrent invokes a bounded callback while holding the device read lock.
func (repository *Repository) WithCurrent(ctx context.Context, deviceID string, read func(device.Record) error) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if read == nil {
		return errors.New("current-record callback is required")
	}
	repository.mutex.RLock()
	defer repository.mutex.RUnlock()
	record, ok := repository.snapshot.Load().Lookup(deviceID)
	if !ok {
		return ErrDeviceNotFound
	}
	return read(record)
}

// WithExclusive owns the lock-bound transaction and refreshes the snapshot on success.
func (repository *Repository) WithExclusive(
	ctx context.Context,
	run func(context.Context, devices.Transaction) error,
) (returnErr error) {
	if run == nil {
		return errors.New("exclusive transaction callback is required")
	}
	repository.mutex.Lock()
	defer repository.mutex.Unlock()
	lock, err := acquireFileLock(ctx, repository.directory, repository.uid, repository.gid, true)
	if err != nil {
		return err
	}
	defer func() { returnErr = errors.Join(returnErr, lock.release()) }()
	transaction := &transaction{repository: repository, valid: true}
	err = run(ctx, transaction)
	transaction.valid = false
	if err != nil {
		return err
	}
	snapshot, err := loadSnapshot(repository.directory, repository.uid, repository.gid, time.Now().UTC())
	if err != nil {
		return err
	}
	repository.snapshot.Store(&snapshot)
	return nil
}

type transaction struct {
	repository *Repository
	valid      bool
}

func (transaction *transaction) Load(ctx context.Context) (device.Snapshot, error) {
	if !transaction.valid {
		return device.Snapshot{}, ErrTransactionExpired
	}
	if err := context.Cause(ctx); err != nil {
		return device.Snapshot{}, err
	}
	return loadSnapshot(
		transaction.repository.directory,
		transaction.repository.uid,
		transaction.repository.gid,
		time.Now().UTC(),
	)
}

func (transaction *transaction) Create(ctx context.Context, record device.Record) (devices.CommitState, error) {
	return transaction.write(ctx, record, true)
}

func (transaction *transaction) Replace(ctx context.Context, record device.Record) (devices.CommitState, error) {
	return transaction.write(ctx, record, false)
}

func (transaction *transaction) write(
	ctx context.Context,
	record device.Record,
	exclusive bool,
) (devices.CommitState, error) {
	if !transaction.valid {
		return devices.CommitNotPublished, ErrTransactionExpired
	}
	if err := device.ValidateRecord(record, time.Now().UTC()); err != nil {
		return devices.CommitNotPublished, err
	}
	if !exclusive {
		target := filepath.Join(transaction.repository.directory, record.DeviceID+".json")
		current, err := loadRecord(
			target,
			record.DeviceID+".json",
			transaction.repository.uid,
			transaction.repository.gid,
			time.Now().UTC(),
		)
		if err != nil || current.DeviceID != record.DeviceID {
			return devices.CommitNotPublished, errors.Join(errors.New("replace target verification failed"), err)
		}
	}
	enabled := record.Enabled
	boundary := FileRecord{
		SchemaVersion: 2, DeviceID: record.DeviceID, DisplayName: record.DisplayName,
		ClientIPv4: record.ClientIPv4.String(), ClientIPv6: record.ClientIPv6.String(),
		PSKB64U: base64.RawURLEncoding.EncodeToString(record.PSK[:]), Enabled: &enabled,
		CreatedAt: record.CreatedAt.Format("2006-01-02T15:04:05Z"),
	}
	data, err := json.MarshalIndent(boundary, "", "  ")
	if err != nil {
		return devices.CommitNotPublished, fmt.Errorf("encode device record: %w", err)
	}
	data = append(data, '\n')
	state, err := safeio.WriteFile(
		ctx, transaction.repository.staging, filepath.Join(transaction.repository.directory, record.DeviceID+".json"),
		data, 0o640, int(transaction.repository.uid), int(transaction.repository.gid), exclusive,
	)
	return mapCommitState(state), err
}

func mapCommitState(state safeio.CommitState) devices.CommitState {
	switch state {
	case safeio.CommitDurable:
		return devices.CommitDurable
	case safeio.CommitUncertain:
		return devices.CommitUncertain
	default:
		return devices.CommitNotPublished
	}
}

var (
	// ErrDeviceNotFound is returned by current lookup under lock.
	ErrDeviceNotFound = errors.New("device not found")
	// ErrTransactionExpired prevents lock-bound transaction escape.
	ErrTransactionExpired = errors.New("device transaction expired")
)

var _ devices.Repository = (*Repository)(nil)
var _ session.DeviceStore = (*Repository)(nil)
