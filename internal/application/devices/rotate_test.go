package devices

import (
	"context"
	"errors"
	"testing"

	"github.com/balyakin/homelink-gateway/internal/domain/device"
)

func TestRotatePreservesRecordExceptPSK(t *testing.T) {
	record := existingRecord()
	snapshot, _ := device.NewSnapshot([]device.Record{record})
	repository := &fakeRepository{snapshot: snapshot}
	bundle := &fakeBundleWriter{}
	service := newTestService(t, repository, bundle)
	result, err := service.Rotate(context.Background(), RotateRequest{DeviceID: record.DeviceID, OutputPath: "/tmp/rotate.json"})
	if err != nil || result.DeviceID != record.DeviceID {
		t.Fatalf("Rotate() = %+v, %v", result, err)
	}
	rotated, _ := repository.snapshot.Lookup(record.DeviceID)
	if rotated.PSK == record.PSK || rotated.ClientIPv4 != record.ClientIPv4 || rotated.CreatedAt != record.CreatedAt ||
		bundle.bundle.PSKB64U == "" {
		t.Fatalf("Rotate() record = %+v", rotated)
	}
}

func TestRotateGuardsAndUncertainty(t *testing.T) {
	service := newTestService(t, &fakeRepository{}, &fakeBundleWriter{})
	if _, err := service.Rotate(context.Background(), RotateRequest{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Rotate(invalid) error = %v", err)
	}
	if _, err := service.Rotate(context.Background(), RotateRequest{
		DeviceID: "550e8400-e29b-41d4-a716-446655440000", OutputPath: "/tmp/x",
	}); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("Rotate(missing) error = %v", err)
	}
	record := existingRecord()
	snapshot, _ := device.NewSnapshot([]device.Record{record})
	uncertain := newTestService(t, &fakeRepository{snapshot: snapshot, replace: CommitUncertain}, &fakeBundleWriter{})
	_, err := uncertain.Rotate(context.Background(), RotateRequest{DeviceID: record.DeviceID, OutputPath: "/tmp/x"})
	var commitError *CommitUncertainError
	if !errors.As(err, &commitError) {
		t.Fatalf("Rotate(uncertain) error = %v", err)
	}
	bundleUncertain := newTestService(t, &fakeRepository{snapshot: snapshot}, &fakeBundleWriter{writeState: CommitUncertain})
	if _, err := bundleUncertain.Rotate(
		context.Background(), RotateRequest{DeviceID: record.DeviceID, OutputPath: "/tmp/y"},
	); !errors.As(err, &commitError) {
		t.Fatalf("Rotate(bundle uncertain) error = %v", err)
	}
	rollbackBundle := &fakeBundleWriter{writeState: CommitDurable, removeState: CommitDurable}
	rollback := newTestService(t, &fakeRepository{snapshot: snapshot, replace: CommitNotPublished}, rollbackBundle)
	if _, err := rollback.Rotate(
		context.Background(), RotateRequest{DeviceID: record.DeviceID, OutputPath: "/tmp/z"},
	); !errors.Is(err, ErrStorageUnavailable) || !rollbackBundle.removed {
		t.Fatalf("Rotate(rollback) error = %v, removed = %v", err, rollbackBundle.removed)
	}
}
