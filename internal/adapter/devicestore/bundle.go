package devicestore

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/balyakin/homelink-gateway/internal/application/devices"
	"github.com/balyakin/homelink-gateway/internal/platform/safeio"
)

// BundleWriter publishes exclusive mode-0600 pairing bundles outside /etc/homelink.
type BundleWriter struct{ uid, gid int }

// NewBundleWriter constructs the stateless bundle writer.
func NewBundleWriter() *BundleWriter { return &BundleWriter{} }

func newBundleWriter(uid, gid int) *BundleWriter { return &BundleWriter{uid: uid, gid: gid} }

// WriteExclusive encodes and durably publishes one bundle without overwrite.
func (writer *BundleWriter) WriteExclusive(
	ctx context.Context,
	path string,
	bundle devices.PairingBundle,
	mode fs.FileMode,
) (devices.CommitState, error) {
	if !filepath.IsAbs(path) || path == "/etc/homelink" || strings.HasPrefix(path, "/etc/homelink/") || mode != 0o600 {
		return devices.CommitNotPublished, errors.New("bundle path or mode is not allowed")
	}
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return devices.CommitNotPublished, errors.New("encode pairing bundle")
	}
	data = append(data, '\n')
	state, err := safeio.WriteFile(ctx, filepath.Dir(path), path, data, mode, writer.uid, writer.gid, true)
	return mapCommitState(state), err
}

// Remove durably unlinks a bundle through a verified directory descriptor.
func (writer *BundleWriter) Remove(ctx context.Context, path string) (devices.CommitState, error) {
	state, err := safeio.Remove(ctx, path)
	return mapCommitState(state), err
}

var _ devices.BundleWriter = (*BundleWriter)(nil)
