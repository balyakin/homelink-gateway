package tun

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/balyakin/homelink-gateway/internal/application/router"
)

func TestWriterAndDeviceWithPipe(t *testing.T) {
	reader, file, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := reader.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			t.Error(closeErr)
		}
		if closeErr := file.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			t.Error(closeErr)
		}
	})
	if _, err := NewWriter(nil); err == nil {
		t.Fatal("nil writer accepted")
	}
	writer, err := NewWriter(file)
	if err != nil {
		t.Fatal(err)
	}
	packet := []byte("packet")
	read := make(chan []byte, 1)
	go func() {
		buffer := make([]byte, len(packet))
		_, _ = io.ReadFull(reader, buffer)
		read <- buffer
	}()
	if err := writer.WritePacket(context.Background(), packet); err != nil {
		t.Fatal(err)
	}
	if got := <-read; string(got) != string(packet) {
		t.Fatalf("written packet = %q", got)
	}
	canceled, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("stop")
	cancel(cause)
	if err := writer.WritePacket(canceled, packet); !errors.Is(err, cause) {
		t.Fatalf("canceled write = %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writer.WritePacket(context.Background(), packet); !errors.Is(err, router.ErrTUNUnavailable) {
		t.Fatalf("closed write = %v", err)
	}

	readFile, writeFile, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := writeFile.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			t.Error(closeErr)
		}
	})
	device, err := NewDevice(readFile)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, readErr := device.ReadPacket(context.Background(), make([]byte, 64))
		done <- readErr
	}()
	start := time.Now()
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || time.Since(start) >= 100*time.Millisecond {
		t.Fatalf("Close unblock = %v after %v", err, time.Since(start))
	}
}

func TestDeviceGuards(t *testing.T) {
	if _, err := NewDevice(nil); err == nil {
		t.Fatal("nil device accepted")
	}
	canceled, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("stop")
	cancel(cause)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := reader.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			t.Error(closeErr)
		}
		if closeErr := writer.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			t.Error(closeErr)
		}
	})
	device, err := NewDevice(reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := device.ReadPacket(canceled, make([]byte, 1)); !errors.Is(err, cause) {
		t.Fatalf("canceled read = %v", err)
	}
}
