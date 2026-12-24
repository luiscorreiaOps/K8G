package sre

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// Bounds on human text recorded with a case. They apply on write and again
// on every read, whatever a row holds.
const (
	MaxNoteRunes     = 1000
	MaxIdentityRunes = 128
	MaxIncidentID    = 128
)

// clean turns whitespace (newlines and tabs included) into single spaces,
// drops other control and format characters (ANSI escapes lose their ESC,
// bidirectional overrides and NUL are removed), optionally redacts
// secret-shaped text (redact), and caps the length. Characters are removed before
// redaction, so a zero-width character inside a secret cannot hide it from
// the redactor.
func clean(s string, maxRunes int, redact func(string) string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if redact != nil {
		s = redact(s)
	}
	if utf8.RuneCountInString(s) > maxRunes {
		s = string([]rune(s)[:maxRunes])
	}
	return strings.TrimSpace(s)
}

// CleanNote is a note or resolution summary as recorded and shown: one
// line, no control or format characters, secret-shaped text redacted, at
// most MaxNoteRunes.
func CleanNote(s string) string { return clean(s, MaxNoteRunes, evidence.RedactLine) }

// CleanIdentity is an actor, owner, recorder or scope name as shown: one
// line, no control or format characters, secret-shaped text redacted, at
// most MaxIdentityRunes. An e-mail address alone is a name, as in
// ranking labels, and is kept. It does not validate; see ValidateIdentity.
func CleanIdentity(s string) string { return clean(s, MaxIdentityRunes, redactSecrets) }

// redactSecrets is evidence.RedactLine that keeps a text whose only
// match is an e-mail address.
func redactSecrets(s string) string {
	out, counts := evidence.RedactLineCounts(s)
	for kind := range counts {
		if kind != "email" {
			return out
		}
	}
	return s
}

// ValidateIdentity accepts an actor or owner made of ASCII letters, digits
// and . _ @ : + - / = (the rule of internal/ranking.ValidateActor), so a
// look-alike character cannot imitate another person. "k8g" and "system:"
// names are reserved for what K8G itself records.
func ValidateIdentity(what, id string) error {
	if id == "" {
		return fmt.Errorf("%s is required", what)
	}
	if utf8.RuneCountInString(id) > MaxIdentityRunes {
		return fmt.Errorf("%s is longer than %d characters", what, MaxIdentityRunes)
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._@:+-/=", r)) {
			return fmt.Errorf("%s %q may contain only ASCII letters, digits and . _ @ : + - / =", what, CleanIdentity(id))
		}
	}
	if redactSecrets(id) != id {
		return fmt.Errorf("%s looks like a secret (a token or a key); use a name", what)
	}
	if l := strings.ToLower(id); l == ActorK8G || strings.HasPrefix(l, "system:") || strings.HasPrefix(l, ActorK8G+":") {
		return fmt.Errorf("%s %q is reserved for what K8G records itself", what, id)
	}
	return nil
}

// ErrInvalidIncidentID is returned for an incident ID outside the accepted
// shape.
var ErrInvalidIncidentID = errors.New("an incident ID is 1 to 128 ASCII letters, digits and . _ : - (see 'k8g incidents list')")

// ValidIncidentID checks the shape of an incident ID before it is used in a
// query or shown: K8G's IDs are hex digests, and other sources use the
// same safe characters.
func ValidIncidentID(id string) error {
	if id == "" || len(id) > MaxIncidentID {
		return ErrInvalidIncidentID
	}
	for i, r := range id {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || (i > 0 && strings.ContainsRune("._:-", r))
		if !ok {
			return ErrInvalidIncidentID
		}
	}
	return nil
}
