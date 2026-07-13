package routing

import (
	"errors"
	"net/netip"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

var (
	// ErrSourceSpoof reports a source not owned by the session.
	ErrSourceSpoof = errors.New("packet source spoof")
	// ErrDestinationBlocked reports a private/special destination.
	ErrDestinationBlocked = errors.New("packet destination blocked")
	// ErrIPv6Blocked reports the mandatory MVP IPv6 block.
	ErrIPv6Blocked = errors.New("IPv6 blocked")
)

// Policy is an immutable per-session anti-spoof policy.
type Policy struct {
	clientIPv4 netip.Addr
	clientIPv6 netip.Addr
}

// NewPolicy validates a fixed HomeLink client address pair.
func NewPolicy(clientIPv4, clientIPv6 netip.Addr) (Policy, error) {
	if !clientIPv4.Is4() || !clientIPv6.Is6() {
		return Policy{}, homelinkv1.ErrBadIPPacket
	}
	return Policy{clientIPv4: clientIPv4, clientIPv6: clientIPv6}, nil
}

// Allow applies source ownership, destination and IPv6-block policy.
func (policy Policy) Allow(packet Packet) error {
	switch packet.Family {
	case homelinkv1.FrameIPv4:
		if packet.Source != policy.clientIPv4 {
			return ErrSourceSpoof
		}
		if !IPv4DestinationAllowed(packet.Destination) {
			return ErrDestinationBlocked
		}
		return nil
	case homelinkv1.FrameIPv6:
		if packet.Source != policy.clientIPv6 {
			return ErrSourceSpoof
		}
		return ErrIPv6Blocked
	default:
		return homelinkv1.ErrBadIPPacket
	}
}
