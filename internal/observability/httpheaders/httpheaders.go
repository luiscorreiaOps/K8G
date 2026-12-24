// Package httpheaders validates the extra request headers an operator
// configures for an observability backend: a tenant header such as the
// multi-tenant X-Scope-OrgID, or an Authorization header for a gateway.
//
// Header values are credentials as far as this package is concerned: no
// error it returns contains a value, only the header name or a line number.
// Callers log at most the names (Names).
package httpheaders

import (
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// MaxHeaders bounds the headers of one backend.
	MaxHeaders = 32
	// maxFileBytes bounds a header file.
	maxFileBytes = 16 << 10
	// maxLineBytes bounds one "Key: Value" entry.
	maxLineBytes = 8 << 10
)

// forbidden are headers the HTTP client owns (framing, routing,
// connection management) or that are hop-by-hop; setting them would change
// where or how a request is sent rather than what it says.
var forbidden = map[string]bool{
	"Connection":          true,
	"Content-Length":      true,
	"Expect":              true,
	"Host":                true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

// Parse turns "Key: Value" (or "Key=Value") entries into a header map keyed
// by canonical name. source names the entries in errors, for example
// "--loki-header"; an error names the header or the entry's position,
// never its value.
func Parse(source string, entries []string) (map[string]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	headers := make(map[string]string, len(entries))
	for i, entry := range entries {
		name, value, err := parseEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("%s entry %d: %w", source, i+1, err)
		}
		if _, dup := headers[name]; dup {
			return nil, fmt.Errorf("%s: header %s is set more than once", source, name)
		}
		headers[name] = value
	}
	if len(headers) > MaxHeaders {
		return nil, fmt.Errorf("%s: more than %d headers", source, MaxHeaders)
	}
	return headers, nil
}

func parseEntry(entry string) (string, string, error) {
	if len(entry) > maxLineBytes {
		return "", "", fmt.Errorf("longer than %d bytes", maxLineBytes)
	}
	sep := strings.IndexAny(entry, ":=")
	if sep < 0 {
		return "", "", errors.New(`expected "Key: Value"`)
	}
	raw := strings.TrimSpace(entry[:sep])
	if raw == "" {
		return "", "", errors.New("empty header name")
	}
	if !validName(raw) {
		return "", "", errors.New("header name must contain only HTTP token characters")
	}
	name := textproto.CanonicalMIMEHeaderKey(raw)
	if forbidden[name] {
		return "", "", fmt.Errorf("header %s is managed by the HTTP client and cannot be set", name)
	}
	value := strings.Trim(entry[sep+1:], " \t")
	if value == "" {
		return "", "", fmt.Errorf("header %s has an empty value", name)
	}
	if !validValue(value) {
		return "", "", fmt.Errorf("header %s value contains a control character (CR, LF or NUL, for example)", name)
	}
	return name, value, nil
}

// validName reports whether s is an RFC 9110 token.
func validName(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// validValue refuses every control character except horizontal tab, so a
// value can never start a new header line.
func validValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// ReadFile reads the "Key: Value" lines of a header file. Blank lines and
// lines starting with '#' are skipped.
//
// The file gets the same checks as the API token file: it is opened inside
// its own directory (a symlink may resolve within that directory, as in a
// mounted Kubernetes Secret, but not leave it), it must be a regular file,
// and it must be owner-private or read-only to its group (0600, 0400 or
// 0440), never accessible by others.
func ReadFile(path string) ([]string, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("header file must be a regular file")
	}
	if st.Mode().Perm()&0o137 != 0 {
		return nil, errors.New("header file must be owner-private or read-only to its group (chmod 600)")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFileBytes {
		return nil, fmt.Errorf("header file is larger than %d KiB", maxFileBytes>>10)
	}
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if trimmed := strings.TrimSpace(line); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return nil, errors.New("header file has no headers")
	}
	return lines, nil
}

// credentialWords mark a header name that carries a credential:
// Authorization, Cookie, X-API-Key, Api-Key, X-Auth-Token, PRIVATE-TOKEN,
// X-Vault-Token, a session ID and the like.
var credentialWords = []string{"auth", "token", "secret", "password", "passwd", "apikey", "api-key", "api_key", "cookie", "credential", "session", "signature"}

// IsCredential reports whether a header name carries a credential. Such a
// header belongs in a header file: a value on the command line is visible
// to every user of the machine (the process list) and stays in the shell
// history.
func IsCredential(name string) bool {
	lower := strings.ToLower(name)
	for _, w := range credentialWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// Load merges the inline entries of flag (for example "--loki-header") and
// the optional header file named by flag+"-file". A header set in both is
// refused, and so is a credential header (IsCredential) given inline: it
// must come from the file.
func Load(flag string, inline []string, file string) (map[string]string, error) {
	headers, err := Parse(flag, inline)
	if err != nil {
		return nil, err
	}
	for _, name := range Names(headers) {
		if IsCredential(name) {
			return nil, fmt.Errorf("%s: header %s carries a credential and a flag value is visible in the process list and shell history; put it in a file (chmod 600) and pass %s-file", flag, name, flag)
		}
	}
	if file == "" {
		return headers, nil
	}
	lines, err := ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("%s-file: %w", flag, err)
	}
	fromFile, err := Parse(flag+"-file", lines)
	if err != nil {
		return nil, err
	}
	if headers == nil {
		return fromFile, nil
	}
	for name, value := range fromFile {
		if _, dup := headers[name]; dup {
			return nil, fmt.Errorf("header %s is set by both %s and %s-file", name, flag, flag)
		}
		headers[name] = value
	}
	if len(headers) > MaxHeaders {
		return nil, fmt.Errorf("%s: more than %d headers", flag, MaxHeaders)
	}
	return headers, nil
}

// Names returns the sorted header names, the only part that may be logged.
func Names(headers map[string]string) []string {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
