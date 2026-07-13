package routing

import "github.com/balyakin/homelink-gateway/pkg/homelinkv1"

// Packet is validated packet metadata and caller-owned bytes.
type Packet = homelinkv1.IPPacket

// Inspect validates and extracts packet metadata.
func Inspect(family byte, packet []byte) (Packet, error) {
	return homelinkv1.InspectIP(family, packet)
}
