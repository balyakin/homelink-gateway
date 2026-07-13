package logging

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func pseudonym(salt [32]byte, namespace, value string) string {
	mac := hmac.New(sha256.New, salt[:])
	_, _ = mac.Write([]byte(namespace + "\n" + value))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:8])
}
