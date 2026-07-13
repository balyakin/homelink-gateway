package routing

import (
	"testing"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

func publicPacket(source, destination [4]byte) []byte {
	packet := []byte{0x45, 0, 0, 20, 0, 1, 0x40, 0, 64, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	copy(packet[12:16], source[:])
	copy(packet[16:20], destination[:])
	return packet
}

func TestInspect(t *testing.T) {
	// ARRANGE
	packet := publicPacket([4]byte{10, 73, 0, 2}, [4]byte{1, 1, 1, 1})

	// ACT
	got, err := Inspect(homelinkv1.FrameIPv4, packet)

	// ASSERT
	if err != nil || got.Source.String() != "10.73.0.2" || got.Destination.String() != "1.1.1.1" {
		t.Fatalf("Inspect() = %+v, %v", got, err)
	}
}
