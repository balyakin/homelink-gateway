package logging

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestTypedLoggerNeverEmitsCanaryOrIdentifier(t *testing.T) {
	var output bytes.Buffer
	var salt [32]byte
	for index := range salt {
		salt[index] = byte(index + 1)
	}
	logger, err := New(&output, "debug", "json", salt)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const canary = "CANARY secret 10.73.0.2"
	logger.State(ctx, canary, canary)
	logger.Security(ctx, canary, canary)
	logger.Operation(ctx, canary, canary)
	logger.Reload(ctx, 1, false, canary)
	logger.Startup(ctx, canary)
	logger.Shutdown(ctx, canary)
	logger.HTTPRuntimeError()
	logger.HTTPHandlerPanic()
	logger.ClockUnsynchronized()
	if strings.Contains(output.String(), canary) || strings.Contains(output.String(), "10.73.0.2") {
		t.Fatalf("sensitive value leaked: %s", output.String())
	}
	if !strings.Contains(output.String(), pseudonym(salt, "device", canary)) {
		t.Fatalf("device pseudonym missing: %s", output.String())
	}
}

func TestRedactionLevelAndPseudonym(t *testing.T) {
	var output bytes.Buffer
	var salt [32]byte
	salt[0] = 1
	logger, err := New(&output, "debug", "text", salt)
	if err != nil {
		t.Fatal(err)
	}
	logger.logger.LogAttrs(context.Background(), slog.LevelError, "event",
		slog.String("candidate_value", "CANARY"),
		slog.Group("nested", slog.String("authorization_header", "CANARY")),
	)
	if strings.Contains(output.String(), "CANARY") || strings.Count(output.String(), "<redacted>") != 2 {
		t.Fatalf("redaction failed: %s", output.String())
	}
	device := pseudonym(salt, "device", "same")
	if device != pseudonym(salt, "device", "same") || device == pseudonym(salt, "remote", "same") {
		t.Fatal("pseudonyms are not deterministic and domain separated")
	}
	if err := logger.SetLevel("warn"); err != nil {
		t.Fatal(err)
	}
	if err := logger.SetLevel("verbose"); err == nil {
		t.Fatal("invalid level accepted")
	}
	if _, err := New(nil, "info", "json", salt); err == nil {
		t.Fatal("nil output accepted")
	}
	if _, err := New(&output, "info", "xml", salt); err == nil {
		t.Fatal("invalid format accepted")
	}
}
