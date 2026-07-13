package devices

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"testing"

	"github.com/balyakin/homelink-gateway/internal/domain/device"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

func TestPairSuccessAndMinimumAddress(t *testing.T) {
	// ARRANGE
	record := existingRecord()
	snapshot, _ := device.NewSnapshot([]device.Record{record})
	repository := &fakeRepository{snapshot: snapshot}
	bundle := &fakeBundleWriter{}
	service := newTestService(t, repository, bundle)

	// ACT
	result, err := service.Pair(context.Background(), PairRequest{DisplayName: "New iPhone", OutputPath: "/tmp/new.json"})

	// ASSERT
	if err != nil || !homelinkv1.IsCanonicalUUIDv4(result.DeviceID) || result.OutputPath != "/tmp/new.json" {
		t.Fatalf("Pair() = %+v, %v", result, err)
	}
	created, ok := repository.snapshot.Lookup(result.DeviceID)
	if !ok || created.ClientIPv4.String() != "10.73.0.3" || bundle.bundle.PSKB64U == "" ||
		bundle.bundle.BootstrapBypassIPv6 == nil {
		t.Fatalf("Pair() record/bundle = %+v / %+v", created, bundle.bundle)
	}
}

func TestPairFailureAndRollbackStates(t *testing.T) {
	testCases := []struct {
		name        string
		create      CommitState
		bundleWrite CommitState
		remove      CommitState
		want        error
		uncertain   bool
		removed     bool
	}{
		{name: "bundle uncertain", bundleWrite: CommitUncertain, uncertain: true},
		{name: "record not published", create: CommitNotPublished, bundleWrite: CommitDurable, remove: CommitDurable, want: ErrStorageUnavailable, removed: true},
		{name: "record uncertain", create: CommitUncertain, bundleWrite: CommitDurable, uncertain: true},
		{name: "remove uncertain", create: CommitNotPublished, bundleWrite: CommitDurable, remove: CommitUncertain, uncertain: true, removed: true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE
			repository := &fakeRepository{create: testCase.create}
			bundle := &fakeBundleWriter{writeState: testCase.bundleWrite, removeState: testCase.remove}
			service := newTestService(t, repository, bundle)

			// ACT
			_, err := service.Pair(context.Background(), PairRequest{DisplayName: "iPhone", OutputPath: "/tmp/new.json"})

			// ASSERT
			if testCase.uncertain {
				var uncertain *CommitUncertainError
				if !errors.As(err, &uncertain) {
					t.Fatalf("Pair() error = %v, want CommitUncertainError", err)
				}
			} else if !errors.Is(err, testCase.want) {
				t.Fatalf("Pair() error = %v, want %v", err, testCase.want)
			}
			if bundle.removed != testCase.removed {
				t.Fatalf("bundle removed = %v", bundle.removed)
			}
		})
	}
	if _, err := newTestService(t, &fakeRepository{}, &fakeBundleWriter{}).Pair(
		context.Background(), PairRequest{DisplayName: "", OutputPath: "relative"},
	); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Pair(invalid) error = %v", err)
	}
}

func TestEntropyAndPairingPathFailures(t *testing.T) {
	if _, err := randomUUIDv4(bytes.NewReader(nil)); err == nil {
		t.Fatal("randomUUIDv4(short entropy) error = nil")
	}
	if _, _, err := randomPSK(bytes.NewReader(nil)); err == nil {
		t.Fatal("randomPSK(short entropy) error = nil")
	}
	for _, path := range []string{"relative", "/etc/homelink/bundle.json", "/tmp/../tmp/x"} {
		if err := validatePairingInput("iPhone", path); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("validatePairingInput(%q) error = %v", path, err)
		}
	}
}

func TestPairReportsExistingOutput(t *testing.T) {
	bundle := &fakeBundleWriter{writeState: CommitNotPublished, err: fs.ErrExist}
	service := newTestService(t, &fakeRepository{}, bundle)
	if _, err := service.Pair(
		context.Background(), PairRequest{DisplayName: "iPhone", OutputPath: "/tmp/existing.json"},
	); !errors.Is(err, ErrOutputAlreadyExists) {
		t.Fatalf("Pair(existing output) error = %v", err)
	}
}
