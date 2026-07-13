package routing

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

func TestPolicyAllow(t *testing.T) {
	policy, err := NewPolicy(netip.MustParseAddr("10.73.0.2"), netip.MustParseAddr("fd73:686f:6d65::2"))
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}
	testCases := []struct {
		name    string
		packet  Packet
		wantErr error
	}{
		{name: "public", packet: mustInspect(t, publicPacket([4]byte{10, 73, 0, 2}, [4]byte{1, 1, 1, 1}))},
		{name: "spoof", packet: mustInspect(t, publicPacket([4]byte{10, 73, 0, 3}, [4]byte{1, 1, 1, 1})), wantErr: ErrSourceSpoof},
		{name: "private", packet: mustInspect(t, publicPacket([4]byte{10, 73, 0, 2}, [4]byte{192, 168, 1, 1})), wantErr: ErrDestinationBlocked},
		{name: "bad family", packet: Packet{Family: 3}, wantErr: homelinkv1.ErrBadIPPacket},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE

			// ACT
			err := policy.Allow(testCase.packet)

			// ASSERT
			if testCase.wantErr == nil && err != nil {
				t.Fatalf("Allow() error = %v", err)
			}
			if testCase.wantErr != nil && !errors.Is(err, testCase.wantErr) {
				t.Fatalf("Allow() error = %v, want %v", err, testCase.wantErr)
			}
		})
	}
	if _, err := NewPolicy(netip.MustParseAddr("::1"), netip.MustParseAddr("::2")); err == nil {
		t.Fatal("NewPolicy() error = nil")
	}
}

func TestPolicyBlocksIPv6AfterSourceValidation(t *testing.T) {
	policy, _ := NewPolicy(netip.MustParseAddr("10.73.0.2"), netip.MustParseAddr("fd73:686f:6d65::2"))
	packet := Packet{Family: homelinkv1.FrameIPv6, Source: netip.MustParseAddr("fd73:686f:6d65::2")}
	if err := policy.Allow(packet); !errors.Is(err, ErrIPv6Blocked) {
		t.Fatalf("Allow(IPv6) error = %v", err)
	}
	packet.Source = netip.MustParseAddr("fd73:686f:6d65::3")
	if err := policy.Allow(packet); !errors.Is(err, ErrSourceSpoof) {
		t.Fatalf("Allow(spoofed IPv6) error = %v", err)
	}
}

func mustInspect(t *testing.T, packet []byte) Packet {
	t.Helper()
	inspected, err := Inspect(homelinkv1.FrameIPv4, packet)
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	return inspected
}
