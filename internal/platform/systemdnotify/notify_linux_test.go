//go:build linux

package systemdnotify

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNotifyNoSocketAndValidation(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	if err := Notify(context.Background(), "READY=1"); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"", "READY=2", "STATUS=", "STATUS=bad\nvalue", strings.Repeat("x", 513)} {
		if err := Notify(context.Background(), state); err == nil {
			t.Fatalf("invalid state %q accepted", state)
		}
	}
	canceled, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("stop")
	cancel(cause)
	if err := Notify(canceled, "READY=1"); !errors.Is(err, cause) {
		t.Fatalf("canceled Notify = %v", err)
	}
}

func TestNotifyFilesystemAndAbstractSockets(t *testing.T) {
	testCases := []struct {
		name    string
		listen  string
		environ string
	}{
		{name: "filesystem", listen: filepath.Join(t.TempDir(), "notify.sock")},
		{name: "abstract", listen: "\x00homelink-notify-test", environ: "@homelink-notify-test"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			address := &net.UnixAddr{Name: testCase.listen, Net: "unixgram"}
			listener, err := net.ListenUnixgram("unixgram", address)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := listener.Close(); err != nil {
					t.Error(err)
				}
			})
			environ := testCase.environ
			if environ == "" {
				environ = testCase.listen
			}
			t.Setenv("NOTIFY_SOCKET", environ)
			if err := Notify(context.Background(), "STATUS=ready"); err != nil {
				t.Fatal(err)
			}
			if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			buffer := make([]byte, 64)
			count, _, err := listener.ReadFromUnix(buffer)
			if err != nil || string(buffer[:count]) != "STATUS=ready" {
				t.Fatalf("notification = %q, %v", buffer[:count], err)
			}
		})
	}
	_ = os.Getenv("NOTIFY_SOCKET")
}
