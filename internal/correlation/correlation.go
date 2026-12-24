// Package correlation is the keyed hash of a business value (OC-3): the core records business_ref as
// HMAC-SHA-256(key, value), and clearance-api hashes a raw value the same way to find the record again.
package correlation

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

const (
	// EnvHMACKeyFile names the file holding the HMAC key.
	EnvHMACKeyFile = "CLEARANCE_CORRELATION_HMAC_KEY_FILE"
	// MinKey is the fewest bytes a key may hold.
	MinKey = 32
	// maxKeyFile bounds what is read of the key file.
	maxKeyFile = 4096
	// MaxValue is the longest business value the core keeps (the evidence schema's business_ref bound).
	MaxValue = 256
)

// ErrNoKey refuses a business key with no HMAC key. The chart fails to render with the same message.
var ErrNoKey = errors.New("core.correlation.businessKey (CLEARANCE_CORRELATION_BUSINESS_KEY) is set without " +
	"core.correlation.hmacKey.existingSecret (" + EnvHMACKeyFile + "): business_ref is an HMAC-SHA-256 under that key")

// Usable says whether v is a business value the core records: not empty, at most MaxValue bytes, UTF-8 and free of
// control characters.
func Usable(v string) bool {
	if v == "" || len(v) > MaxValue || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// ReadKey reads the key file: its bytes as they are, at least MinKey and at most 4096 of them. No error quotes them.
func ReadKey(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) < MinKey || len(b) > maxKeyFile {
		return nil, fmt.Errorf("%s does not hold a key of %d to %d bytes", path, MinKey, maxKeyFile)
	}
	return b, nil
}

// Ref is the business_ref of a value: HMAC-SHA-256 under key, lowercase hex.
func Ref(key []byte, value string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil))
}

// KeyID is the business_ref_key of a key: the first 16 hex characters of its SHA-256.
func KeyID(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])[:16]
}
