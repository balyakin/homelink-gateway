package main

import (
	"context"
	"io"
	"testing"
)

func TestRunDelegatesExactArguments(t *testing.T) {
	args := []string{"list", "--config=/x"}
	called := false
	code := run(args, io.Discard, io.Discard, func(
		_ context.Context,
		got []string,
		stdout, stderr io.Writer,
	) int {
		called = true
		if len(got) != len(args) || got[0] != args[0] || stdout == nil || stderr == nil {
			t.Fatal("CLI arguments or writers changed")
		}
		return 4
	})
	if code != 4 || !called {
		t.Fatalf("run() = %d, called = %v", code, called)
	}
	if code := run(nil, nil, nil, nil); code != 1 {
		t.Fatalf("run(nil) = %d", code)
	}
}
