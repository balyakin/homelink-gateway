package homelinkv1

import (
	"encoding/binary"
	"testing"
)

func FuzzIPPacket(fuzz *testing.F) {
	ipv4 := []byte{0x45, 0, 0, 20, 0, 1, 0x40, 0, 64, 1, 0, 0, 10, 73, 0, 2, 1, 1, 1, 1}
	ipv6 := make([]byte, 41)
	ipv6[0] = 0x60
	binary.BigEndian.PutUint16(ipv6[4:6], 1)
	seeds := [][]byte{ipv4, ipv6, {}, {0x45}, make([]byte, MaxIPPacketLen), make([]byte, MaxIPPacketLen+1),
		{0x70}, append([]byte(nil), ipv4[:19]...)}
	for _, seed := range seeds {
		fuzz.Add(seed)
	}
	fuzz.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) > MaxIPPacketLen+1 {
			return
		}
		family, err := FamilyFromPacket(data)
		if err == nil {
			_, _ = InspectIP(family, data)
		}
	})
}
