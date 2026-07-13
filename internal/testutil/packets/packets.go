// Package packets provides deterministic valid raw packet fixtures.
package packets

import (
	"encoding/binary"
	"net/netip"
)

// IPv4 returns a deterministic minimal UDP-like IPv4 packet fixture.
func IPv4(source, destination netip.Addr, payload []byte) []byte {
	if len(payload) > 1260 {
		return nil
	}
	packet := make([]byte, 20+len(payload))
	packet[0] = 0x45
	// The fixture guard above proves this conversion is at most 1280.
	//nolint:gosec // G115: bounded deterministic test fixture
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = 17
	sourceBytes, destinationBytes := source.As4(), destination.As4()
	copy(packet[12:16], sourceBytes[:])
	copy(packet[16:20], destinationBytes[:])
	copy(packet[20:], payload)
	return packet
}
