package tun

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
)

func BenchmarkTUNWriterContention(benchmark *testing.B) {
	reader, file, err := os.Pipe()
	if err != nil {
		benchmark.Fatal(err)
	}
	benchmark.Cleanup(func() {
		if closeErr := reader.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			benchmark.Error(closeErr)
		}
		if closeErr := file.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			benchmark.Error(closeErr)
		}
	})
	writer, err := NewWriter(file)
	if err != nil {
		benchmark.Fatal(err)
	}
	packet := make([]byte, 1280)
	done := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(io.Discard, reader)
		done <- copyErr
	}()
	benchmark.ReportAllocs()
	benchmark.ResetTimer()
	benchmark.RunParallel(func(parallel *testing.PB) {
		for parallel.Next() {
			if writeErr := writer.WritePacket(context.Background(), packet); writeErr != nil {
				benchmark.Error(writeErr)
				return
			}
		}
	})
	benchmark.StopTimer()
	if err := file.Close(); err != nil {
		benchmark.Fatal(err)
	}
	if err := <-done; err != nil {
		benchmark.Fatal(err)
	}
}
