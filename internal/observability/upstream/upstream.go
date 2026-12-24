// Package upstream turns an observability backend's error response into a
// short reason that is safe to print. A backend's error body is never
// echoed whole: it can reflect the request, including the token or
// header values that authenticated it, and it can carry terminal control
// sequences.
package upstream

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// maxReason bounds the reason taken from a response body, in bytes.
const maxReason = 120

// Reason returns a one-line reason from an error response body: the
// "message" or "error" field of a JSON object, or else the first
// non-empty line. Control and format characters are removed, known
// secret shapes are redacted, every value in secrets is replaced by
// "[redacted]" and the result is at most 120 bytes. It is "" when the
// body has nothing readable.
func Reason(body []byte, secrets ...string) string {
	text := ""
	var obj map[string]any
	if json.Unmarshal(body, &obj) == nil {
		for _, key := range []string{"message", "error", "msg"} {
			if v, ok := obj[key].(string); ok && strings.TrimSpace(v) != "" {
				text = v
				break
			}
		}
	} else {
		for _, line := range strings.Split(string(body), "\n") {
			if strings.TrimSpace(line) != "" {
				text = line
				break
			}
		}
	}
	return Clean(text, secrets...)
}

// Clean makes a reason the backend gave (in a structured field, say) safe
// to print, as Reason does with a body's text.
func Clean(text string, secrets ...string) string {
	for _, s := range secrets {
		if s = strings.TrimSpace(s); len(s) >= 4 {
			text = strings.ReplaceAll(text, s, "[redacted]")
		}
	}
	return evidence.SafeText(text, maxReason)
}

// Error is the error of a failed request to backend: its HTTP status and
// the body's Reason.
func Error(backend string, statusCode int, body []byte, secrets ...string) error {
	if reason := Reason(body, secrets...); reason != "" {
		return fmt.Errorf("%s request failed: HTTP %d: %s", backend, statusCode, reason)
	}
	return fmt.Errorf("%s request failed: HTTP %d", backend, statusCode)
}

// Secrets lists the values of headers, plus extra values (a bearer
// token), for Reason to redact.
func Secrets(headers map[string]string, extra ...string) []string {
	out := append([]string(nil), extra...)
	for _, v := range headers {
		out = append(out, v)
		// "Bearer <token>": the token alone may be reflected too.
		if _, rest, ok := strings.Cut(v, " "); ok {
			out = append(out, rest)
		}
	}
	return out
}
