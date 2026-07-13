package router

import (
	"context"
	"net/netip"
	"testing"

	"github.com/balyakin/homelink-gateway/internal/application/session"
)

func BenchmarkRegistryRouteFourSessions(benchmark *testing.B) {
	registry, err := NewRegistry(4)
	if err != nil {
		benchmark.Fatal(err)
	}
	destinations := make([]netip.Addr, 4)
	queues := make([]chan []byte, 4)
	for index := range destinations {
		destinations[index] = netip.AddrFrom4([4]byte{100, 64, 0, byte(index + 2)})
		queues[index] = make(chan []byte, 1)
		reservation, reserveErr := registry.Reserve(context.Background(), session.ReservationRequest{
			DeviceID:   "device-" + string(rune('a'+index)),
			ClientIPv4: destinations[index],
			ClientIPv6: netip.AddrFrom16([16]byte{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 1, 0, 0, 0, 0, 0, 0, 0, byte(index + 2)}),
			Cancel:     func(error) {},
		})
		if reserveErr != nil {
			benchmark.Fatal(reserveErr)
		}
		if promoteErr := registry.Promote(context.Background(), reservation, queues[index]); promoteErr != nil {
			benchmark.Fatal(promoteErr)
		}
	}
	packet := make([]byte, 1280)
	benchmark.ReportAllocs()
	benchmark.ResetTimer()
	for index := 0; index < benchmark.N; index++ {
		queueIndex := index & 3
		if !registry.Route(destinations[queueIndex], packet) {
			benchmark.Fatal("route failed")
		}
		<-queues[queueIndex]
	}
}
