package device

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func validRecord(host byte) Record {
	var psk [32]byte
	psk[0] = host
	v6 := netip.MustParseAddr("fd73:686f:6d65::").As16()
	v6[15] = host
	return Record{
		DeviceID: "c8886cc5-6f32-493e-88f4-6649ead8c0de", DisplayName: "My iPhone",
		ClientIPv4: netip.AddrFrom4([4]byte{10, 73, 0, host}),
		ClientIPv6: netip.AddrFrom16(v6),
		PSK:        psk, Enabled: true, CreatedAt: time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC),
	}
}

func TestSnapshotValueCopiesAndIndexes(t *testing.T) {
	// ARRANGE
	record := validRecord(2)

	// ACT
	snapshot, err := NewSnapshot([]Record{record})

	// ASSERT
	if err != nil || snapshot.Len() != 1 || !snapshot.ContainsIPv4(record.ClientIPv4) ||
		!snapshot.ContainsIPv6(record.ClientIPv6) {
		t.Fatalf("NewSnapshot() = %+v, %v", snapshot, err)
	}
	got, ok := snapshot.Lookup(record.DeviceID)
	if !ok || got.DisplayName != record.DisplayName {
		t.Fatalf("Lookup() = %+v, %v", got, ok)
	}
	got.DisplayName = "mutated"
	again, _ := snapshot.Lookup(record.DeviceID)
	if again.DisplayName != record.DisplayName {
		t.Fatal("Lookup() exposed mutable state")
	}
	records := snapshot.Records()
	records[0].DisplayName = "mutated"
	if snapshot.Records()[0].DisplayName != record.DisplayName {
		t.Fatal("Records() exposed mutable state")
	}
}

func TestSnapshotRejectsDuplicatesAndLimit(t *testing.T) {
	record := validRecord(2)
	testCases := []struct {
		name    string
		records []Record
		wantErr error
	}{
		{name: "duplicate ID", records: []Record{record, record}, wantErr: ErrDuplicateDeviceID},
		{name: "too many", records: make([]Record, MaxRecords+1), wantErr: ErrTooManyRecords},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE

			// ACT
			_, err := NewSnapshot(testCase.records)

			// ASSERT
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("NewSnapshot() error = %v, want %v", err, testCase.wantErr)
			}
		})
	}

	second := validRecord(3)
	second.DeviceID = "550e8400-e29b-41d4-a716-446655440000"
	second.ClientIPv4 = record.ClientIPv4
	second.ClientIPv6 = record.ClientIPv6
	if _, err := NewSnapshot([]Record{record, second}); !errors.Is(err, ErrDuplicateIPv4) {
		t.Fatalf("NewSnapshot() error = %v", err)
	}
}
