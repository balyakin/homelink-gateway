package router

import "context"

//go:generate go tool mockgen -typed -source=ports.go -destination=mock_ports_test.go -package=router

// PacketWriter serializes exact raw packets into TUN.
type PacketWriter interface {
	WritePacket(ctx context.Context, packet []byte) error
}

// PacketReader reads one complete TUN packet into caller-owned storage.
type PacketReader interface {
	ReadPacket(ctx context.Context, buffer []byte) (int, error)
}

// IPFrameSender sends one encoded frame with backpressure observation.
type IPFrameSender interface {
	SendBinary(ctx context.Context, payload []byte) error
	BufferedAmount() uint64
	WaitBufferedLow(ctx context.Context) error
}

// FatalSink escalates shared TUN failures.
type FatalSink interface{ Fail(err error) }

// Metrics records fixed router counters.
type Metrics interface {
	SetSessionCounts(reserved, active int)
	PacketToTUN()
	PacketToClient()
	DropBadFrame()
	DropPolicy()
	DropIPv6Block()
	DropBackpressure()
	DropNoRoute()
	DropToClientQueue()
	TUNFailure()
	TUNWriteFailure()
}
