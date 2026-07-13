package devicestore

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/balyakin/homelink-gateway/internal/domain/device"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

const maxRecordBytes = 16 * 1024

// FileRecord is the exact schema-2 filesystem boundary DTO.
type FileRecord struct {
	SchemaVersion int    `json:"schema_version" validate:"required,eq=2"`
	DeviceID      string `json:"device_id" validate:"required,uuid4"`
	DisplayName   string `json:"display_name" validate:"required,max=64"`
	ClientIPv4    string `json:"client_ipv4" validate:"required,ip4_addr"`
	ClientIPv6    string `json:"client_ipv6" validate:"required,ip6_addr"`
	PSKB64U       string `json:"psk_b64u" validate:"required,len=43"`
	Enabled       *bool  `json:"enabled" validate:"required"`
	CreatedAt     string `json:"created_at" validate:"required,max=32"`
}

func jsonString() homelinkv1.JSONShape { return homelinkv1.JSONShape{Kind: homelinkv1.JSONString} }
func jsonNumber() homelinkv1.JSONShape { return homelinkv1.JSONShape{Kind: homelinkv1.JSONNumber} }
func jsonBool() homelinkv1.JSONShape   { return homelinkv1.JSONShape{Kind: homelinkv1.JSONBool} }

// FileRecordShape is the exact record object shape.
var FileRecordShape = homelinkv1.JSONShape{Kind: homelinkv1.JSONObject, Fields: map[string]homelinkv1.JSONField{
	"schema_version": {Shape: jsonNumber(), Required: true},
	"device_id":      {Shape: jsonString(), Required: true},
	"display_name":   {Shape: jsonString(), Required: true},
	"client_ipv4":    {Shape: jsonString(), Required: true},
	"client_ipv6":    {Shape: jsonString(), Required: true},
	"psk_b64u":       {Shape: jsonString(), Required: true},
	"enabled":        {Shape: jsonBool(), Required: true},
	"created_at":     {Shape: jsonString(), Required: true},
}}

func loadSnapshot(directory string, uid, gid uint32, now time.Time) (snapshot device.Snapshot, returnErr error) {
	directoryFD, err := unix.Openat2(unix.AT_FDCWD, directory, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return device.Snapshot{}, fmt.Errorf("open devices directory: %w", err)
	}
	var directoryMetadata unix.Stat_t
	directoryStatErr := unix.Fstat(directoryFD, &directoryMetadata)
	if directoryStatErr != nil || !exactStat(directoryMetadata, unix.S_IFDIR, 0o750, uid, gid) {
		return device.Snapshot{}, errors.Join(errors.New("invalid devices directory metadata"), unix.Close(directoryFD))
	}
	directoryFile := os.NewFile(uintptr(directoryFD), directory)
	if directoryFile == nil {
		return device.Snapshot{}, errors.Join(errors.New("wrap devices directory descriptor"), unix.Close(directoryFD))
	}
	defer func() { returnErr = errors.Join(returnErr, directoryFile.Close()) }()
	entries, err := directoryFile.ReadDir(-1)
	if err != nil {
		return device.Snapshot{}, fmt.Errorf("read devices directory: %w", err)
	}
	slices.SortFunc(entries, func(left, right os.DirEntry) int { return strings.Compare(left.Name(), right.Name()) })
	records := make([]device.Record, 0, len(entries))
	lockFound, stagingFound := false, false
	for _, entry := range entries {
		name := entry.Name()
		var metadata unix.Stat_t
		if err := unix.Fstatat(directoryFD, name, &metadata, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return device.Snapshot{}, fmt.Errorf("inspect devices entry %q: %w", name, err)
		}
		if name == ".pairing.lock" {
			if !exactStat(metadata, unix.S_IFREG, 0o640, uid, gid) || metadata.Size != 0 {
				return device.Snapshot{}, errors.New("invalid .pairing.lock metadata")
			}
			lockFound = true
			continue
		}
		if name == ".staging" {
			if !exactStat(metadata, unix.S_IFDIR, 0o700, uid, uid) || metadata.Dev != directoryMetadata.Dev {
				return device.Snapshot{}, errors.New("invalid .staging directory metadata")
			}
			stagingFound = true
			continue
		}
		if metadata.Mode&unix.S_IFMT != unix.S_IFREG || !strings.HasSuffix(name, ".json") {
			return device.Snapshot{}, fmt.Errorf("unexpected devices entry %q", name)
		}
		record, decodeErr := loadRecordAt(directoryFD, name, uid, gid, now)
		if decodeErr != nil {
			return device.Snapshot{}, decodeErr
		}
		records = append(records, record)
	}
	if !lockFound || !stagingFound {
		return device.Snapshot{}, errors.New("devices directory is missing required control entries")
	}
	return device.NewSnapshot(records)
}

func loadRecord(path, filename string, uid, gid uint32, now time.Time) (device.Record, error) {
	directoryFD, err := unix.Openat2(unix.AT_FDCWD, filepath.Dir(path), &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return device.Record{}, fmt.Errorf("open device directory %q: %w", filename, err)
	}
	record, recordErr := loadRecordAt(directoryFD, filepath.Base(path), uid, gid, now)
	return record, errors.Join(recordErr, unix.Close(directoryFD))
}

func loadRecordAt(directoryFD int, filename string, uid, gid uint32, now time.Time) (device.Record, error) {
	descriptor, err := unix.Openat(directoryFD, filename, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return device.Record{}, fmt.Errorf("open device file %q: %w", filename, err)
	}
	var metadata unix.Stat_t
	metadataErr := unix.Fstat(descriptor, &metadata)
	if metadataErr != nil || !exactStat(metadata, unix.S_IFREG, 0o640, uid, gid) ||
		metadata.Size > maxRecordBytes {
		return device.Record{}, errors.Join(fmt.Errorf("invalid device file metadata %q", filename), unix.Close(descriptor))
	}
	file := os.NewFile(uintptr(descriptor), filename)
	if file == nil {
		return device.Record{}, errors.Join(fmt.Errorf("wrap device file %q", filename), unix.Close(descriptor))
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxRecordBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(data) > maxRecordBytes {
		var failures []error
		if readErr != nil {
			failures = append(failures, fmt.Errorf("read device file %q: %w", filename, readErr))
		}
		if closeErr != nil {
			failures = append(failures, fmt.Errorf("close device file %q: %w", filename, closeErr))
		}
		if len(data) > maxRecordBytes {
			failures = append(failures, fmt.Errorf("device file %q exceeds size limit", filename))
		}
		return device.Record{}, errors.Join(failures...)
	}
	var boundary FileRecord
	if err := homelinkv1.StrictDecode(data, FileRecordShape, &boundary); err != nil {
		return device.Record{}, fmt.Errorf("decode device file %q: %w", filename, err)
	}
	if boundary.SchemaVersion != 2 {
		return device.Record{}, fmt.Errorf("device file %q: re-pair device; automatic migration is not supported", filename)
	}
	if !homelinkv1.IsCanonicalUUIDv4(boundary.DeviceID) ||
		filename != boundary.DeviceID+".json" || boundary.Enabled == nil {
		return device.Record{}, fmt.Errorf("invalid device identity %q", filename)
	}
	pskBytes, err := base64.RawURLEncoding.Strict().DecodeString(boundary.PSKB64U)
	if err != nil || len(pskBytes) != 32 {
		return device.Record{}, fmt.Errorf("invalid device key encoding %q", filename)
	}
	createdAt, err := time.Parse("2006-01-02T15:04:05Z", boundary.CreatedAt)
	if err != nil || createdAt.Format("2006-01-02T15:04:05Z") != boundary.CreatedAt {
		return device.Record{}, fmt.Errorf("invalid device creation time %q", filename)
	}
	ipv4, ipv4Err := netip.ParseAddr(boundary.ClientIPv4)
	ipv6, ipv6Err := netip.ParseAddr(boundary.ClientIPv6)
	if ipv4Err != nil || ipv6Err != nil {
		return device.Record{}, fmt.Errorf("invalid device address encoding %q", filename)
	}
	var psk [32]byte
	copy(psk[:], pskBytes)
	record := device.Record{
		DeviceID: boundary.DeviceID, DisplayName: boundary.DisplayName, ClientIPv4: ipv4, ClientIPv6: ipv6,
		PSK: psk, Enabled: *boundary.Enabled, CreatedAt: createdAt,
	}
	if err := device.ValidateRecord(record, now); err != nil {
		return device.Record{}, fmt.Errorf("invalid device record %q: %w", filename, err)
	}
	return record, nil
}

func exactStat(metadata unix.Stat_t, kind uint32, mode uint32, uid, gid uint32) bool {
	return metadata.Mode&unix.S_IFMT == kind && metadata.Mode&0o7777 == mode &&
		metadata.Uid == uid && metadata.Gid == gid
}
