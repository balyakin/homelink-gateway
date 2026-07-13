package config

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// LoadSecrets loads one immutable secret generation after the YAML has validated.
func LoadSecrets(ctx context.Context, config Config, homelinkGID uint32) (Secrets, error) {
	return loadSecretsOwned(ctx, config, 0, homelinkGID)
}

func loadSecretsOwned(ctx context.Context, config Config, uid, homelinkGID uint32) (Secrets, error) {
	if err := context.Cause(ctx); err != nil {
		return Secrets{}, err
	}
	salt, err := readSecureFileOwned(ctx, config.Logging.SaltFile, uid, homelinkGID, 32, 32)
	if err != nil {
		return Secrets{}, fmt.Errorf("load logging salt: %w", err)
	}
	var result Secrets
	copy(result.LogSalt[:], salt)
	result.ICEServers = make([]RuntimeICEServer, 0, len(config.WebRTC.ICEServers))
	for _, server := range config.WebRTC.ICEServers {
		runtime := RuntimeICEServer{URLs: append([]string(nil), server.URLs...), Username: server.Username}
		if server.CredentialFile != "" {
			if filepath.Dir(server.CredentialFile) != "/etc/homelink/secrets" || filepath.Base(server.CredentialFile) == "." {
				return Secrets{}, errors.New("TURN credential path must be directly under the secrets directory")
			}
			data, loadErr := readSecureFileOwned(ctx, server.CredentialFile, uid, homelinkGID, 1, 4096)
			if loadErr != nil {
				return Secrets{}, fmt.Errorf("load TURN credential: %w", loadErr)
			}
			credential, trimErr := trimCredential(data)
			if trimErr != nil {
				return Secrets{}, errors.New("TURN credential content is invalid")
			}
			runtime.Credential = credential
		}
		result.ICEServers = append(result.ICEServers, runtime)
	}
	return result, nil
}

func readSecureFile(ctx context.Context, path string, gid uint32, minimum, maximum int64) ([]byte, error) {
	return readSecureFileOwned(ctx, path, 0, gid, minimum, maximum)
}

func readSecureFileOwned(ctx context.Context, path string, uid, gid uint32, minimum, maximum int64) ([]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	return readOwnedFile(ctx, path, uid, gid, 0o640, minimum, maximum)
}

func trimCredential(data []byte) (string, error) {
	value := string(data)
	if strings.HasSuffix(value, "\r\n") {
		value = strings.TrimSuffix(value, "\r\n")
	} else if strings.HasSuffix(value, "\n") {
		value = strings.TrimSuffix(value, "\n")
	}
	if value == "" || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return "", errors.New("invalid credential text")
	}
	for _, character := range value {
		if character == 0 || unicode.IsControl(character) {
			return "", errors.New("invalid credential control character")
		}
	}
	return value, nil
}
