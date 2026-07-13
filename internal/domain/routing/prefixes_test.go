package routing

import (
	"net/netip"
	"testing"
)

func TestBlockedIPv4PrefixesAndBoundaries(t *testing.T) {
	for _, prefix := range BlockedIPv4Prefixes() {
		if IPv4DestinationAllowed(prefix.Addr()) {
			t.Fatalf("IPv4DestinationAllowed(%s) = true", prefix.Addr())
		}
	}
	for _, address := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "223.255.255.254"} {
		if !IPv4DestinationAllowed(netip.MustParseAddr(address)) {
			t.Fatalf("IPv4DestinationAllowed(%s) = false", address)
		}
	}
	if IPv4DestinationAllowed(netip.MustParseAddr("::1")) {
		t.Fatal("IPv4DestinationAllowed(::1) = true")
	}
}

func TestBlockedIPv6Prefixes(t *testing.T) {
	for _, prefix := range BlockedIPv6Prefixes() {
		if IPv6DestinationAllowed(prefix.Addr()) {
			t.Fatalf("IPv6DestinationAllowed(%s) = true", prefix.Addr())
		}
	}
	if IPv6DestinationAllowed(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Fatal("IPv6DestinationAllowed(global) = true in block mode")
	}
	copyPrefixes := BlockedIPv4Prefixes()
	copyPrefixes[0] = netip.MustParsePrefix("1.1.1.0/24")
	if !IPv4DestinationAllowed(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("BlockedIPv4Prefixes() exposed internal storage")
	}
}
