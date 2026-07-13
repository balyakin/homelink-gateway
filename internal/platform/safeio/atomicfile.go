package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
)

// CommitState describes publication visibility and crash durability.
type CommitState uint8

const (
	// CommitNotPublished guarantees that the final target was not changed.
	CommitNotPublished CommitState = iota + 1
	// CommitDurable means publication and directory synchronization succeeded.
	CommitDurable
	// CommitUncertain means publication is visible but directory synchronization failed.
	CommitUncertain
)

// ErrCommitUncertain marks a visible publication whose directory sync failed.
var ErrCommitUncertain = errors.New("file commit durability uncertain")

// WriteFile writes a staged file and atomically publishes it.
func WriteFile(
	ctx context.Context,
	stagingDirectory string,
	targetPath string,
	data []byte,
	mode fs.FileMode,
	uid int,
	gid int,
	exclusive bool,
) (CommitState, error) {
	if err := context.Cause(ctx); err != nil {
		return CommitNotPublished, err
	}
	if !filepath.IsAbs(stagingDirectory) || !filepath.IsAbs(targetPath) || mode.Perm() != mode {
		return CommitNotPublished, errors.New("absolute staging/target paths and permission-only mode are required")
	}
	targetName := filepath.Base(targetPath)
	if err := validateBaseName(targetName); err != nil {
		return CommitNotPublished, err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return CommitNotPublished, fmt.Errorf("read staging entropy: %w", err)
	}
	stagingName := ".homelink-" + hex.EncodeToString(random[:])
	return writeFilePlatform(
		ctx, stagingDirectory, filepath.Dir(targetPath), stagingName, targetName,
		data, mode, uid, gid, exclusive,
	)
}

// Remove unlinks a verified basename and syncs its parent directory.
func Remove(ctx context.Context, targetPath string) (CommitState, error) {
	if err := context.Cause(ctx); err != nil {
		return CommitNotPublished, err
	}
	if !filepath.IsAbs(targetPath) {
		return CommitNotPublished, errors.New("absolute target path is required")
	}
	if err := validateBaseName(filepath.Base(targetPath)); err != nil {
		return CommitNotPublished, err
	}
	return removePlatform(filepath.Dir(targetPath), filepath.Base(targetPath))
}

func validateBaseName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return errors.New("invalid file basename")
	}
	return nil
}
