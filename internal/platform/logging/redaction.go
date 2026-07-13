package logging

import (
	"log/slog"
	"strings"
)

func redactSensitive(_ []string, attribute slog.Attr) slog.Attr {
	key := strings.ToLower(attribute.Key)
	for _, fragment := range []string{
		"psk", "proof", "nonce", "mac", "sdp", "candidate", "session_tag", "credential",
		"packet", "error", "err", "query", "authorization", "cookie",
	} {
		if strings.Contains(key, fragment) {
			return slog.String(attribute.Key, "<redacted>")
		}
	}
	return attribute
}
