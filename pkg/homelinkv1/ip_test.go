package homelinkv1

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestInspectIPv4(t *testing.T) {
	// ARRANGE
	packet := goldenPacket(t)

	// ACT
	inspected, err := InspectIPv4(packet)

	// ASSERT
	if err != nil || inspected.Source.String() != "10.73.0.2" || inspected.Destination.String() != "1.1.1.1" {
		t.Fatalf("InspectIPv4() = %+v, %v", inspected, err)
	}
	for _, offset := range []int{0, 2} {
		bad := append([]byte(nil), packet...)
		bad[offset] ^= 1
		if _, err := InspectIPv4(bad); !errors.Is(err, ErrBadIPPacket) {
			t.Fatalf("InspectIPv4(offset %d) error = %v", offset, err)
		}
	}
	badReservedFlag := append([]byte(nil), packet...)
	badReservedFlag[6] |= 0x80
	if _, err := InspectIPv4(badReservedFlag); !errors.Is(err, ErrBadIPPacket) {
		t.Fatalf("InspectIPv4(reserved flag) error = %v", err)
	}
}

func TestInspectIPv6(t *testing.T) {
	// ARRANGE
	packet := make([]byte, 41)
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], 1)
	packet[23] = 2
	packet[39] = 1

	// ACT
	inspected, err := InspectIPv6(packet)

	// ASSERT
	if err != nil || inspected.Source.String() != "::2" || inspected.Destination.String() != "::1" {
		t.Fatalf("InspectIPv6() = %+v, %v", inspected, err)
	}
	binary.BigEndian.PutUint16(packet[4:6], 0)
	if _, err := InspectIPv6(packet); !errors.Is(err, ErrBadIPPacket) {
		t.Fatalf("InspectIPv6() error = %v", err)
	}
}
