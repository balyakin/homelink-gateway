//go:build linux

package safeio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteReplaceAndRemove(t *testing.T) {
	directory := t.TempDir()
	staging := filepath.Join(directory, ".staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(directory, "record.json")
	state, err := WriteFile(context.Background(), staging, target, []byte("first"), 0o600, os.Getuid(), os.Getgid(), true)
	if err != nil || state != CommitDurable {
		t.Fatalf("exclusive write = %v, %v", state, err)
	}
	state, err = WriteFile(context.Background(), staging, target, []byte("collision"), 0o600, os.Getuid(), os.Getgid(), true)
	if err == nil || state != CommitNotPublished {
		t.Fatalf("collision = %v, %v", state, err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "first" {
		t.Fatalf("collision changed target: %q, %v", data, err)
	}
	state, err = WriteFile(context.Background(), staging, target, []byte("second"), 0o600, os.Getuid(), os.Getgid(), false)
	if err != nil || state != CommitDurable {
		t.Fatalf("replace = %v, %v", state, err)
	}
	state, err = Remove(context.Background(), target)
	if err != nil || state != CommitDurable {
		t.Fatalf("remove = %v, %v", state, err)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target still exists: %v", err)
	}
}

func TestAtomicFileGuards(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "file")
	canceled, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("stop")
	cancel(cause)
	if state, err := WriteFile(canceled, directory, target, nil, 0o600, os.Getuid(), os.Getgid(), true); state != CommitNotPublished || !errors.Is(err, cause) {
		t.Fatalf("canceled write = %v, %v", state, err)
	}
	for _, testCase := range []struct {
		staging, target string
		mode            os.FileMode
	}{
		{staging: "relative", target: target, mode: 0o600},
		{staging: directory, target: "relative", mode: 0o600},
		{staging: directory, target: target, mode: os.ModeDir | 0o600},
	} {
		if _, err := WriteFile(context.Background(), testCase.staging, testCase.target, nil, testCase.mode, os.Getuid(), os.Getgid(), true); err == nil {
			t.Fatalf("invalid write accepted: %+v", testCase)
		}
	}
	if state, err := Remove(context.Background(), "relative"); state != CommitNotPublished || err == nil {
		t.Fatalf("relative remove = %v, %v", state, err)
	}
	symlink := filepath.Join(directory, "link")
	if err := os.Symlink(directory, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFile(context.Background(), symlink, filepath.Join(symlink, "target"), nil, 0o600, os.Getuid(), os.Getgid(), true); err == nil {
		t.Fatal("symlink directory accepted")
	}
}
