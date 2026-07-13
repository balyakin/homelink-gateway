package device

import (
	"net/netip"
	"slices"
	"time"
)

// MaxRecords is the exact HomeLink/1 enrolled-device limit.
const MaxRecords = 253

// Record is one parsed immutable enrolled-device value.
type Record struct {
	DeviceID    string
	DisplayName string
	ClientIPv4  netip.Addr
	ClientIPv6  netip.Addr
	PSK         [32]byte
	Enabled     bool
	CreatedAt   time.Time
}

// Snapshot is an immutable, privately indexed device set.
type Snapshot struct {
	byDeviceID map[string]Record
	byIPv4     map[netip.Addr]string
	byIPv6     map[netip.Addr]string
}

// NewSnapshot validates and privately indexes records.
func NewSnapshot(records []Record) (Snapshot, error) {
	if len(records) > MaxRecords {
		return Snapshot{}, ErrTooManyRecords
	}
	snapshot := Snapshot{
		byDeviceID: make(map[string]Record, len(records)),
		byIPv4:     make(map[netip.Addr]string, len(records)),
		byIPv6:     make(map[netip.Addr]string, len(records)),
	}
	for _, record := range records {
		if err := ValidateRecord(record, time.Time{}); err != nil {
			return Snapshot{}, err
		}
		if _, exists := snapshot.byDeviceID[record.DeviceID]; exists {
			return Snapshot{}, ErrDuplicateDeviceID
		}
		if _, exists := snapshot.byIPv4[record.ClientIPv4]; exists {
			return Snapshot{}, ErrDuplicateIPv4
		}
		if _, exists := snapshot.byIPv6[record.ClientIPv6]; exists {
			return Snapshot{}, ErrDuplicateIPv6
		}
		snapshot.byDeviceID[record.DeviceID] = record
		snapshot.byIPv4[record.ClientIPv4] = record.DeviceID
		snapshot.byIPv6[record.ClientIPv6] = record.DeviceID
	}
	return snapshot, nil
}

// Lookup returns a value copy for deviceID.
func (snapshot Snapshot) Lookup(deviceID string) (Record, bool) {
	record, ok := snapshot.byDeviceID[deviceID]
	return record, ok
}

// Records returns sorted value copies.
func (snapshot Snapshot) Records() []Record {
	records := make([]Record, 0, len(snapshot.byDeviceID))
	for _, record := range snapshot.byDeviceID {
		records = append(records, record)
	}
	slices.SortFunc(records, func(left, right Record) int {
		if left.DeviceID < right.DeviceID {
			return -1
		}
		if left.DeviceID > right.DeviceID {
			return 1
		}
		return 0
	})
	return records
}

// ContainsIPv4 reports whether an address remains allocated, including disabled records.
func (snapshot Snapshot) ContainsIPv4(address netip.Addr) bool {
	_, ok := snapshot.byIPv4[address]
	return ok
}

// ContainsIPv6 reports whether an address remains allocated, including disabled records.
func (snapshot Snapshot) ContainsIPv6(address netip.Addr) bool {
	_, ok := snapshot.byIPv6[address]
	return ok
}

// Len returns the number of enrolled records.
func (snapshot Snapshot) Len() int { return len(snapshot.byDeviceID) }
