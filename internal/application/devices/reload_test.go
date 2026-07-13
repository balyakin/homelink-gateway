package devices

import (
	"testing"

	"github.com/balyakin/homelink-gateway/internal/domain/device"
)

func TestReloadDiff(t *testing.T) {
	record := existingRecord()
	current, _ := device.NewSnapshot([]device.Record{record})
	record.Enabled = false
	candidate, _ := device.NewSnapshot([]device.Record{record})
	affected, err := ReloadDiff(current, candidate)
	if err != nil || len(affected) != 1 || affected[0] != record.DeviceID {
		t.Fatalf("ReloadDiff() = %v, %v", affected, err)
	}
	empty, _ := device.NewSnapshot(nil)
	if _, err := ReloadDiff(current, empty); err == nil {
		t.Fatal("ReloadDiff(removal) error = nil")
	}
}
