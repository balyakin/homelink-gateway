package routing

import "net/netip"

var blockedIPv4 = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

var blockedIPv6 = [...]netip.Prefix{
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// BlockedIPv4Prefixes returns a defensive copy of the fixed HomeLink/1 set.
func BlockedIPv4Prefixes() []netip.Prefix {
	return append([]netip.Prefix(nil), blockedIPv4[:]...)
}

// BlockedIPv6Prefixes returns a defensive copy of the fixed HomeLink/1 set.
func BlockedIPv6Prefixes() []netip.Prefix {
	return append([]netip.Prefix(nil), blockedIPv6[:]...)
}

// IPv4DestinationAllowed reports whether an address may leave through the home WAN.
func IPv4DestinationAllowed(address netip.Addr) bool {
	if !address.Is4() || !address.IsGlobalUnicast() {
		return false
	}
	for _, prefix := range blockedIPv4 {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

// IPv6DestinationAllowed always returns false in the MVP after validating family.
func IPv6DestinationAllowed(address netip.Addr) bool {
	if !address.Is6() || !address.IsGlobalUnicast() {
		return false
	}
	for _, prefix := range blockedIPv6 {
		if prefix.Contains(address) {
			return false
		}
	}
	return false
}
