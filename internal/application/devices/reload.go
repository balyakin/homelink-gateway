package devices

import (
	"errors"

	"github.com/balyakin/homelink-gateway/internal/domain/device"
)

// ReloadDiff validates address immutability and returns affected device IDs.
func ReloadDiff(current, candidate device.Snapshot) ([]string, error) {
	var affected []string
	for _, oldRecord := range current.Records() {
		newRecord, ok := candidate.Lookup(oldRecord.DeviceID)
		if !ok || newRecord.ClientIPv4 != oldRecord.ClientIPv4 || newRecord.ClientIPv6 != oldRecord.ClientIPv6 {
			return nil, errors.New("reload cannot remove or change an existing address pair")
		}
		if newRecord.Enabled != oldRecord.Enabled || newRecord.PSK != oldRecord.PSK {
			affected = append(affected, oldRecord.DeviceID)
		}
	}
	return affected, nil
}
