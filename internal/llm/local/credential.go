package local

import (
	"errors"
	"strings"
)

// Credential is a provider API key. Its value is unexported and every
// formatting and encoding path prints "[REDACTED]", so a Credential inside
// an Advisor or Embedder cannot reach a log line, error, report or cache
// key by accident.
type Credential struct{ v *secretValue }

// secretValue sits behind a pointer so that even fmt's reflection over an
// unexported Credential field prints only an address.
type secretValue struct{ s string }

func (c Credential) get() string {
	if c.v == nil {
		return ""
	}
	return c.v.s
}

// maxCredentialBytes matches the private secret file limit.
const maxCredentialBytes = 4096

// NewCredential validates a key: non-empty, at most 4 KiB, printable ASCII
// without spaces, so it cannot inject or split an HTTP header.
func NewCredential(value string) (Credential, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return Credential{}, errors.New("model API key is empty")
	}
	if len(value) > maxCredentialBytes {
		return Credential{}, errors.New("model API key is longer than 4 KiB")
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return Credential{}, errors.New("model API key contains whitespace, control or non-ASCII characters")
		}
	}
	return Credential{v: &secretValue{s: value}}, nil
}

// IsZero reports whether no key is set.
func (c Credential) IsZero() bool { return c.get() == "" }

func (c Credential) String() string {
	if c.get() == "" {
		return ""
	}
	return "[REDACTED]"
}

// GoString covers %#v.
func (c Credential) GoString() string { return c.String() }

// MarshalText covers encoding/json and any text encoder.
func (c Credential) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// redact removes the key from s; errors built by this package never
// include it, this is defense in depth for errors from the standard
// library.
func (c Credential) redact(s string) string {
	if c.get() == "" {
		return s
	}
	return strings.ReplaceAll(s, c.get(), "[REDACTED]")
}

// redactError returns err unchanged unless its text contains the key.
func redactError(err error, c Credential) error {
	if msg := err.Error(); c.redact(msg) != msg {
		return errors.New(c.redact(msg))
	}
	return err
}
