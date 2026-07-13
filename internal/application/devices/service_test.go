package devices

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"testing"
	"time"

	"github.com/balyakin/homelink-gateway/internal/domain/device"
)

type fixedClock struct{ value time.Time }

func (clock fixedClock) Now() time.Time { return clock.value }

type fakeRepository struct {
	snapshot device.Snapshot
	create   CommitState
	replace  CommitState
	err      error
}

func (repository *fakeRepository) Load(context.Context) (device.Snapshot, error) {
	return repository.snapshot, repository.err
}
func (repository *fakeRepository) WithExclusive(
	ctx context.Context,
	run func(context.Context, Transaction) error,
) error {
	if repository.err != nil {
		return repository.err
	}
	return run(ctx, (*fakeTransaction)(repository))
}

type fakeTransaction fakeRepository

func (transaction *fakeTransaction) Load(context.Context) (device.Snapshot, error) {
	return transaction.snapshot, transaction.err
}
func (transaction *fakeTransaction) Create(_ context.Context, record device.Record) (CommitState, error) {
	if transaction.create == 0 {
		transaction.create = CommitDurable
	}
	if transaction.create == CommitDurable {
		transaction.snapshot, _ = device.NewSnapshot(append(transaction.snapshot.Records(), record))
	}
	return transaction.create, transaction.err
}
func (transaction *fakeTransaction) Replace(_ context.Context, record device.Record) (CommitState, error) {
	if transaction.replace == 0 {
		transaction.replace = CommitDurable
	}
	if transaction.replace == CommitDurable {
		records := transaction.snapshot.Records()
		for index := range records {
			if records[index].DeviceID == record.DeviceID {
				records[index] = record
			}
		}
		transaction.snapshot, _ = device.NewSnapshot(records)
	}
	return transaction.replace, transaction.err
}

type fakeBundleWriter struct {
	writeState  CommitState
	removeState CommitState
	err         error
	bundle      PairingBundle
	path        string
	removed     bool
}

func (writer *fakeBundleWriter) WriteExclusive(
	_ context.Context,
	path string,
	bundle PairingBundle,
	_ fs.FileMode,
) (CommitState, error) {
	writer.bundle, writer.path = bundle, path
	if writer.writeState == 0 {
		writer.writeState = CommitDurable
	}
	return writer.writeState, writer.err
}
func (writer *fakeBundleWriter) Remove(context.Context, string) (CommitState, error) {
	writer.removed = true
	if writer.removeState == 0 {
		writer.removeState = CommitDurable
	}
	return writer.removeState, writer.err
}

func serviceEntropy() *bytes.Reader {
	data := make([]byte, 256)
	for index := range data {
		data[index] = byte(index + 1)
	}
	return bytes.NewReader(data)
}

func newTestService(t *testing.T, repository *fakeRepository, bundle *fakeBundleWriter) *Service {
	t.Helper()
	service, err := NewService(
		repository, bundle, fixedClock{time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)}, serviceEntropy(),
		"wss://vpn.example.com/v1/signal", []string{"8.8.4.4"}, []string{},
	)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return service
}

func existingRecord() device.Record {
	var psk [32]byte
	psk[0] = 1
	return device.Record{
		DeviceID: "c8886cc5-6f32-493e-88f4-6649ead8c0de", DisplayName: "iPhone",
		ClientIPv4: netip.MustParseAddr("10.73.0.2"), ClientIPv6: netip.MustParseAddr("fd73:686f:6d65::2"),
		PSK: psk, Enabled: true, CreatedAt: time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC),
	}
}

func TestServiceListEnableRevoke(t *testing.T) {
	snapshot, _ := device.NewSnapshot([]device.Record{existingRecord()})
	repository := &fakeRepository{snapshot: snapshot}
	service := newTestService(t, repository, &fakeBundleWriter{})
	summaries, err := service.List(context.Background())
	if err != nil || len(summaries) != 1 || summaries[0].DeviceID != existingRecord().DeviceID {
		t.Fatalf("List() = %+v, %v", summaries, err)
	}
	if err := service.Revoke(context.Background(), existingRecord().DeviceID); err != nil {
		t.Fatalf("Revoke() error = %v", err)
	}
	record, _ := repository.snapshot.Lookup(existingRecord().DeviceID)
	if record.Enabled {
		t.Fatal("Revoke() left record enabled")
	}
	if err := service.Revoke(context.Background(), existingRecord().DeviceID); err != nil {
		t.Fatalf("Revoke(idempotent) error = %v", err)
	}
	if err := service.Enable(context.Background(), existingRecord().DeviceID); err != nil {
		t.Fatalf("Enable() error = %v", err)
	}
	if err := service.Enable(context.Background(), "bad"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Enable(bad) error = %v", err)
	}
	if err := service.Revoke(context.Background(), "550e8400-e29b-41d4-a716-446655440000"); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("Revoke(missing) error = %v", err)
	}
}

func TestNewServiceGuards(t *testing.T) {
	if _, err := NewService(nil, nil, nil, nil, "", nil, nil); err == nil {
		t.Fatal("NewService(nil) error = nil")
	}
	repository := &fakeRepository{}
	if _, err := NewService(repository, &fakeBundleWriter{}, fixedClock{}, serviceEntropy(), "", nil, nil); err == nil {
		t.Fatal("NewService(config) error = nil")
	}
	service := newTestService(t, &fakeRepository{err: errors.New("storage")}, &fakeBundleWriter{})
	if _, err := service.List(context.Background()); err == nil {
		t.Fatal("List(storage error) error = nil")
	}
	if (&CommitUncertainError{Operation: "test"}).Error() == "" {
		t.Fatal("CommitUncertainError.Error() is empty")
	}
	record := existingRecord()
	snapshot, _ := device.NewSnapshot([]device.Record{record})
	uncertain := newTestService(t, &fakeRepository{snapshot: snapshot, replace: CommitUncertain}, &fakeBundleWriter{})
	var commitError *CommitUncertainError
	if err := uncertain.Revoke(context.Background(), record.DeviceID); !errors.As(err, &commitError) {
		t.Fatalf("Revoke(uncertain) error = %v", err)
	}
}
