package routing

import (
	"net/netip"
	"testing"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

func BenchmarkPolicyAllow(benchmark *testing.B) {
	policy, _ := NewPolicy(netip.MustParseAddr("10.73.0.2"), netip.MustParseAddr("fd73:686f:6d65::2"))
	packet, _ := Inspect(homelinkv1.FrameIPv4, publicPacket([4]byte{10, 73, 0, 2}, [4]byte{1, 1, 1, 1}))
	benchmark.ReportAllocs()
	for benchmark.Loop() {
		_ = policy.Allow(packet)
	}
}
