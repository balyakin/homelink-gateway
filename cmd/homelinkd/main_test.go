package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/balyakin/homelink-gateway/internal/platform/bootstrap"
)

func TestRunExitAndOutputContract(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		result     error
		wantCode   int
		wantStderr string
	}{
		{"usage", nil, nil, 2, "homelinkd: usage invalid\n"},
		{"success", []string{"--config", "/etc/homelink/config.yaml"}, nil, 0, ""},
		{"configuration", []string{"--config=/x"}, bootstrap.ErrDaemonConfiguration, 2, "homelinkd: configuration invalid\n"},
		{"installation", []string{"--config=/x"}, bootstrap.ErrDaemonInstallation, 3, "homelinkd: installation incomplete\n"},
		{"runtime", []string{"--config=/x"}, errors.New("canary-secret"), 1, "homelinkd: runtime failure\n"},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			var stderr bytes.Buffer
			called := false
			code := run(testCase.args, &stderr, func(_ context.Context, path string) error {
				called = true
				if path == "" {
					t.Fatal("empty config path reached runner")
				}
				return testCase.result
			})
			if code != testCase.wantCode || stderr.String() != testCase.wantStderr {
				t.Fatalf("run() = %d, %q; want %d, %q", code, stderr.String(), testCase.wantCode, testCase.wantStderr)
			}
			if testCase.name == "usage" && called {
				t.Fatal("runner called for invalid usage")
			}
		})
	}
	if code := run(nil, nil, nil); code != 1 {
		t.Fatalf("run(nil) = %d", code)
	}
}
