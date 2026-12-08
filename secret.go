package turnstile

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"log/slog"
)

const redactedText = "[REDACTED]"

// Secret holds a Cloudflare Turnstile secret key without exposing its value to
// formatting, structured logging, or text/JSON encoding.
//
// Its zero value represents a missing secret key. The raw key is stored behind
// an unexported pointer so enclosing structs formatted with %v, %+v, or %#v do
// not print the key bytes. Secret is not comparable with ==.
//
// PHP equivalent: services.turnstile.secret / Client::__construct($secret).
type Secret struct {
	key *string
	_   [0]func()
}

// NewSecret wraps key in a redacted Secret value. An empty string yields the
// zero Secret.
func NewSecret(key string) Secret {
	if key == "" {
		return Secret{}
	}
	copied := key
	return Secret{key: &copied}
}

// IsZero reports whether the secret key is empty.
func (s Secret) IsZero() bool {
	return s.key == nil || *s.key == ""
}

// Valid reports whether the secret is non-empty and consists solely of printable
// non-whitespace ASCII bytes (0x21..=0x7E).
func (s Secret) Valid() bool {
	if s.key == nil {
		return false
	}
	return isPrintableASCII(*s.key)
}

// IsTestKey reports whether the secret is one of Cloudflare's documented dummy
// test secret keys.
func (s Secret) IsTestKey() bool {
	if s.key == nil {
		return false
	}
	return IsTestSecretKey(*s.key)
}

// Equal reports whether s and other hold the same, present key. A missing key
// is never equal to anything, missing or not. The two digests are compared in
// constant time, so a mismatch does not depend on where the keys differ; the
// digests themselves take time proportional to the keys' lengths.
func (s Secret) Equal(other Secret) bool {
	if s.IsZero() || other.IsZero() {
		return false
	}
	a, b := sha256.Sum256([]byte(s.value())), sha256.Sum256([]byte(other.value()))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// value returns the raw key for package-internal siteverify requests only.
func (s Secret) value() string {
	if s.key == nil {
		return ""
	}
	return *s.key
}

// String implements fmt.Stringer and always returns "[REDACTED]".
func (Secret) String() string {
	return redactedText
}

// GoString implements fmt.GoStringer and always returns a redacted representation.
func (Secret) GoString() string {
	return `turnstile.Secret("[REDACTED]")`
}

// Format implements fmt.Formatter and writes "[REDACTED]" for every format verb,
// including %x and %d.
func (Secret) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(redactedText))
}

// LogValue implements slog.LogValuer and returns a redacted string value.
func (Secret) LogValue() slog.Value {
	return slog.StringValue(redactedText)
}

// MarshalText implements encoding.TextMarshaler and always emits "[REDACTED]".
func (Secret) MarshalText() ([]byte, error) {
	return []byte(redactedText), nil
}

// MarshalJSON implements json.Marshaler and always emits `"[REDACTED]"`.
func (Secret) MarshalJSON() ([]byte, error) {
	return []byte(`"` + redactedText + `"`), nil
}
