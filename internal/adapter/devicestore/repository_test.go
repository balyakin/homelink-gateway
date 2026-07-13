package devicestore

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/balyakin/homelink-gateway/internal/application/devices"
	"github.com/balyakin/homelink-gateway/internal/domain/device"
)

const storeDeviceID = "c8886cc5-6f32-493e-88f4-6649ead8c0de"

func makeStoreRecord(id string, host byte) device.Record {
	var psk [32]byte
	for index := range psk {
		psk[index] = byte(index + int(host))
	}
	v6 := netip.MustParseAddr("fd73:686f:6d65::").As16()
	v6[15] = host
	return device.Record{DeviceID: id, DisplayName: "Phone", ClientIPv4: netip.AddrFrom4([4]byte{10, 73, 0, host}), ClientIPv6: netip.AddrFrom16(v6), PSK: psk, Enabled: true, CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func createRepositoryTree(t *testing.T, record device.Record) (string, uint32, uint32) {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	staging := filepath.Join(directory, ".staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(directory, ".pairing.lock")
	if err := os.WriteFile(lock, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	writeRecordFixture(t, directory, record)
	return directory, uid, gid
}

func writeRecordFixture(t *testing.T, directory string, record device.Record) {
	t.Helper()
	enabled := record.Enabled
	boundary := FileRecord{SchemaVersion: 2, DeviceID: record.DeviceID, DisplayName: record.DisplayName, ClientIPv4: record.ClientIPv4.String(), ClientIPv6: record.ClientIPv6.String(), PSKB64U: base64.RawURLEncoding.EncodeToString(record.PSK[:]), Enabled: &enabled, CreatedAt: record.CreatedAt.Format("2006-01-02T15:04:05Z")}
	data, err := json.Marshal(boundary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, record.DeviceID+".json"), append(data, '\n'), 0o640); err != nil {
		t.Fatal(err)
	}
}

func deadlineContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), time.Second)
}

func TestRepositoryLoadLookupAndTransactions(t *testing.T) {
	record := makeStoreRecord(storeDeviceID, 2)
	directory, uid, gid := createRepositoryTree(t, record)
	if _, err := NewRepository("relative", gid); err == nil {
		t.Fatal("relative repository accepted")
	}
	repository, err := newRepository(directory, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := deadlineContext(t)
	defer cancel()
	snapshot, err := repository.Load(ctx)
	if err != nil || snapshot.Len() != 1 {
		t.Fatalf("Load len=%d err=%v", snapshot.Len(), err)
	}
	got, found, err := repository.Lookup(ctx, record.DeviceID)
	if err != nil || !found || got.PSK != record.PSK {
		t.Fatalf("Lookup=%+v,%v,%v", got, found, err)
	}
	if _, found, _ := repository.Lookup(ctx, "missing"); found {
		t.Fatal("missing lookup found")
	}
	if err := repository.WithCurrent(ctx, record.DeviceID, nil); err == nil {
		t.Fatal("nil callback accepted")
	}
	if err := repository.WithCurrent(ctx, "missing", func(device.Record) error { return nil }); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("missing current=%v", err)
	}
	marker := errors.New("marker")
	if err := repository.WithCurrent(ctx, record.DeviceID, func(device.Record) error { return marker }); !errors.Is(err, marker) {
		t.Fatalf("callback error=%v", err)
	}
	var escaped devices.Transaction
	err = repository.WithExclusive(ctx, func(callbackCtx context.Context, transaction devices.Transaction) error {
		escaped = transaction
		current, err := transaction.Load(callbackCtx)
		if err != nil || current.Len() != 1 {
			return errors.New("load transaction")
		}
		updated, _ := current.Lookup(record.DeviceID)
		updated.Enabled = false
		state, err := transaction.Replace(callbackCtx, updated)
		if err != nil || state != devices.CommitDurable {
			return errors.New("replace transaction")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithExclusive=%v", err)
	}
	if _, err := escaped.Load(ctx); !errors.Is(err, ErrTransactionExpired) {
		t.Fatalf("escaped Load=%v", err)
	}
	if state, err := escaped.Replace(ctx, record); state != devices.CommitNotPublished || !errors.Is(err, ErrTransactionExpired) {
		t.Fatalf("escaped Replace=%v,%v", state, err)
	}
	got, found, _ = repository.Lookup(ctx, record.DeviceID)
	if !found || got.Enabled {
		t.Fatal("replacement not published")
	}
	second := makeStoreRecord("550e8400-e29b-41d4-a716-446655440000", 3)
	if err := repository.WithExclusive(ctx, func(callbackCtx context.Context, transaction devices.Transaction) error {
		state, err := transaction.Create(callbackCtx, second)
		if state != devices.CommitDurable {
			return err
		}
		return err
	}); err != nil {
		t.Fatalf("Create=%v", err)
	}
	if snapshot, err := repository.Load(ctx); err != nil || snapshot.Len() != 2 {
		t.Fatalf("reload len=%d err=%v", snapshot.Len(), err)
	}
	if err := repository.WithExclusive(ctx, nil); err == nil {
		t.Fatal("nil exclusive callback accepted")
	}
	canceled, cancelCause := context.WithCancelCause(context.Background())
	cancelCause(marker)
	if err := repository.WithCurrent(canceled, record.DeviceID, func(device.Record) error { return nil }); !errors.Is(err, marker) {
		t.Fatalf("canceled current=%v", err)
	}
}

func TestRepositoryReloadPublishesThenCompletes(t *testing.T) {
	record := makeStoreRecord(storeDeviceID, 2)
	directory, uid, gid := createRepositoryTree(t, record)
	repository, err := newRepository(directory, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := deadlineContext(t)
	defer cancel()
	if _, err := repository.Load(ctx); err != nil {
		t.Fatal(err)
	}
	record.Enabled = false
	writeRecordFixture(t, directory, record)
	completed := false
	snapshot, published, err := repository.Reload(ctx, func(candidate device.Snapshot) (func(), error) {
		loaded, found := candidate.Lookup(record.DeviceID)
		if !found || loaded.Enabled {
			return nil, errors.New("candidate not loaded")
		}
		return func() { completed = true }, nil
	})
	if err != nil || !published || !completed || snapshot.Len() != 1 {
		t.Fatalf("Reload snapshot=%d published=%v completed=%v err=%v", snapshot.Len(), published, completed, err)
	}
	loaded, found, _ := repository.Lookup(ctx, record.DeviceID)
	if !found || loaded.Enabled {
		t.Fatal("candidate was not published")
	}
	marker := errors.New("reject")
	if _, published, err := repository.Reload(ctx, func(device.Snapshot) (func(), error) {
		return nil, marker
	}); published || !errors.Is(err, marker) {
		t.Fatalf("rejected Reload published=%v err=%v", published, err)
	}
	if _, _, err := repository.Reload(ctx, nil); err == nil {
		t.Fatal("nil reload callback accepted")
	}
	canceled, cancelCause := context.WithCancelCause(context.Background())
	cancelCause(marker)
	if _, _, err := repository.Reload(canceled, func(device.Snapshot) (func(), error) {
		return nil, nil
	}); !errors.Is(err, marker) {
		t.Fatalf("canceled Reload=%v", err)
	}
}

func TestLoaderRejectsUnexpectedAndMalformedEntries(t *testing.T) {
	record := makeStoreRecord(storeDeviceID, 2)
	for _, testCase := range []struct {
		name   string
		mutate func(*testing.T, string)
	}{
		{"unexpected", func(t *testing.T, d string) {
			if err := os.WriteFile(filepath.Join(d, "README"), nil, 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{"bad mode", func(t *testing.T, d string) {
			if err := os.Chmod(filepath.Join(d, record.DeviceID+".json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"bad json", func(t *testing.T, d string) {
			if err := os.WriteFile(filepath.Join(d, record.DeviceID+".json"), []byte(`{}`), 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{"bad lock", func(t *testing.T, d string) {
			if err := os.WriteFile(filepath.Join(d, ".pairing.lock"), []byte("x"), 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{"bad staging", func(t *testing.T, d string) {
			if err := os.Chmod(filepath.Join(d, ".staging"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing lock", func(t *testing.T, d string) {
			if err := os.Remove(filepath.Join(d, ".pairing.lock")); err != nil {
				t.Fatal(err)
			}
		}},
		{"record symlink", func(t *testing.T, d string) {
			path := filepath.Join(d, record.DeviceID+".json")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/dev/null", path); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			directory, uid, gid := createRepositoryTree(t, record)
			testCase.mutate(t, directory)
			if _, err := loadSnapshot(directory, uid, gid, time.Now()); err == nil {
				t.Fatal("malformed tree accepted")
			}
		})
	}
	if _, err := loadRecord("/missing", record.DeviceID+".json", uint32(os.Getuid()), uint32(os.Getgid()), time.Now()); err == nil {
		t.Fatal("missing record accepted")
	}
}

func TestFileLockAndBundleWriter(t *testing.T) {
	record := makeStoreRecord(storeDeviceID, 2)
	directory, uid, gid := createRepositoryTree(t, record)
	if _, err := acquireFileLock(context.Background(), directory, uid, gid, true); err == nil {
		t.Fatal("deadline-free lock accepted")
	}
	ctx, cancel := deadlineContext(t)
	defer cancel()
	lock, err := acquireFileLock(ctx, directory, uid, gid, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.release(); err != nil {
		t.Fatal(err)
	}
	first, err := acquireFileLock(ctx, directory, uid, gid, true)
	if err != nil {
		t.Fatal(err)
	}
	blockedCtx, blockedCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer blockedCancel()
	if _, err := acquireFileLock(blockedCtx, directory, uid, gid, true); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contended lock = %v", err)
	}
	if err := first.release(); err != nil {
		t.Fatal(err)
	}
	badDirectory := t.TempDir()
	if _, err := acquireFileLock(ctx, badDirectory, uid, gid, true); err == nil {
		t.Fatal("invalid lock directory accepted")
	}
	canceled, cancelCause := context.WithCancelCause(ctx)
	cancelCause(errors.New("stop"))
	if _, err := acquireFileLock(canceled, directory, uid, gid, true); err == nil {
		t.Fatal("canceled lock accepted")
	}
	writer := newBundleWriter(os.Getuid(), os.Getgid())
	if NewBundleWriter() == nil {
		t.Fatal("bundle writer is nil")
	}
	bundle := devices.PairingBundle{SchemaVersion: 2, ProfileID: "550e8400-e29b-41d4-a716-446655440000", DeviceID: record.DeviceID, DisplayName: record.DisplayName, ClientIPv4: record.ClientIPv4.String(), ClientIPv6: record.ClientIPv6.String(), SignalingURL: "wss://vpn.example/v1/signal", PSKB64U: base64.RawURLEncoding.EncodeToString(record.PSK[:]), BootstrapBypassIPs: []string{"8.8.8.8"}, BootstrapBypassIPv6: []string{}}
	path := filepath.Join(t.TempDir(), "bundle.json")
	state, err := writer.WriteExclusive(ctx, path, bundle, 0o600)
	if err != nil || state != devices.CommitDurable {
		t.Fatalf("WriteExclusive=%v,%v", state, err)
	}
	if state, err := writer.WriteExclusive(ctx, path, bundle, 0o600); err == nil || state != devices.CommitNotPublished {
		t.Fatalf("overwrite=%v,%v", state, err)
	}
	if state, err := writer.Remove(ctx, path); err != nil || state != devices.CommitDurable {
		t.Fatalf("Remove=%v,%v", state, err)
	}
	if state, err := writer.WriteExclusive(ctx, "relative", bundle, 0o600); err == nil || state != devices.CommitNotPublished {
		t.Fatal("relative bundle accepted")
	}
	parentRoot := t.TempDir()
	missingParent := filepath.Join(parentRoot, "missing", "bundle.json")
	if state, err := writer.WriteExclusive(ctx, missingParent, bundle, 0o600); err == nil || state != devices.CommitNotPublished {
		t.Fatalf("missing parent=%v,%v", state, err)
	}
	realParent := filepath.Join(parentRoot, "real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	symlinkParent := filepath.Join(parentRoot, "link")
	if err := os.Symlink(realParent, symlinkParent); err != nil {
		t.Fatal(err)
	}
	if state, err := writer.WriteExclusive(ctx, filepath.Join(symlinkParent, "bundle.json"), bundle, 0o600); err == nil || state != devices.CommitNotPublished {
		t.Fatalf("symlink parent=%v,%v", state, err)
	}
	if got := mapCommitState(99); got != devices.CommitNotPublished {
		t.Fatalf("map unknown=%v", got)
	}
}

func TestPermissionMetadataHelpers(t *testing.T) {
	directory := t.TempDir()
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	filePath := filepath.Join(directory, "file")
	if err := os.WriteFile(filePath, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	fileInfo, err := os.Lstat(filePath)
	if err != nil || validateFileInfo(fileInfo, 0o640, uid, gid) != nil {
		t.Fatalf("valid file metadata rejected: %v", err)
	}
	if err := os.Chmod(filePath, 0o640|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	fileInfo, err = os.Lstat(filePath)
	if err != nil || validateFileInfo(fileInfo, 0o640, uid, gid) == nil {
		t.Fatalf("setuid file metadata accepted: %v", err)
	}
	var metadata unix.Stat_t
	if err := unix.Stat(filePath, &metadata); err != nil || exactStat(metadata, unix.S_IFREG, 0o640, uid, gid) {
		t.Fatalf("exactStat accepted setuid mode: %v", err)
	}
	if validateFileInfo(fileInfo, 0o600, uid, gid) == nil {
		t.Fatal("wrong file mode accepted")
	}
	directoryInfo, err := os.Lstat(directory)
	if err != nil || validateDirectoryInfo(directoryInfo, directoryInfo.Mode().Perm(), uid, gid) != nil {
		t.Fatalf("valid directory metadata rejected: %v", err)
	}
	if validateDirectoryInfo(fileInfo, 0o640, uid, gid) == nil {
		t.Fatal("file accepted as directory")
	}
}
