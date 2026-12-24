package httpheaders

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const secret = "Bearer s3cr3t-value-never-shown"

func TestParseAcceptsTenantAndAuthHeaders(t *testing.T) {
	h, err := Parse("--loki-header", []string{"X-Scope-OrgID: team-a", "Authorization=" + secret, "  X-Extra :\tv1 "})
	if err != nil {
		t.Fatal(err)
	}
	if h["X-Scope-Orgid"] != "team-a" || h["Authorization"] != secret || h["X-Extra"] != "v1" {
		t.Fatalf("unexpected headers %#v", h)
	}
	if got := strings.Join(Names(h), ","); got != "Authorization,X-Extra,X-Scope-Orgid" {
		t.Fatalf("names %q", got)
	}
	if h, err := Parse("--loki-header", nil); err != nil || h != nil {
		t.Fatalf("empty input: %v %v", h, err)
	}
}

func TestParseRejectsUnsafeEntriesWithoutEchoingValues(t *testing.T) {
	cases := map[string]string{
		"no separator":      "Authorization " + secret,
		"empty name":        ": " + secret,
		"space in name":     "Bad Name: " + secret,
		"non-token name":    "X(Y): " + secret,
		"host":              "Host: " + secret,
		"content-length":    "content-length: " + secret,
		"transfer-encoding": "Transfer-Encoding: " + secret,
		"connection":        "Connection: " + secret,
		"hop-by-hop te":     "TE: " + secret,
		"upgrade":           "Upgrade: " + secret,
		"proxy auth":        "Proxy-Authorization: " + secret,
		"keep-alive":        "Keep-Alive: " + secret,
		"CR in value":       "X-Scope-OrgID: " + secret + "\rX-Injected: 1",
		"LF in value":       "X-Scope-OrgID: " + secret + "\nX-Injected: 1",
		"NUL in value":      "X-Scope-OrgID: " + secret + "\x00",
		"empty value":       "X-Scope-OrgID:   ",
		"oversized":         "X-Big: " + secret + strings.Repeat("a", maxLineBytes),
	}
	for name, entry := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse("--prometheus-header", []string{entry})
			if err == nil {
				t.Fatalf("accepted %q", name)
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Fatalf("error echoes the value: %v", err)
			}
		})
	}
	if _, err := Parse("--tempo-header", []string{"X-A: 1", "x-a: 2"}); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("duplicate accepted: %v", err)
	}
	many := make([]string, MaxHeaders+1)
	for i := range many {
		many[i] = "X-H" + strings.Repeat("a", i+1) + ": v"
	}
	if _, err := Parse("--tempo-header", many); err == nil {
		t.Fatal("too many headers accepted")
	}
}

func writeFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "headers")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadFilePermissions(t *testing.T) {
	content := "# tenant and gateway credentials\n\nX-Scope-OrgID: team-a\r\nAuthorization: " + secret + "\n"
	for _, mode := range []os.FileMode{0o600, 0o400, 0o440, 0o640} {
		lines, err := ReadFile(writeFile(t, content, mode))
		if err != nil || len(lines) != 2 {
			t.Fatalf("mode %o: %v %v", mode, lines, err)
		}
	}
	for _, mode := range []os.FileMode{0o644, 0o604, 0o660, 0o620, 0o700, 0o666} {
		if _, err := ReadFile(writeFile(t, content, mode)); err == nil || !strings.Contains(err.Error(), "owner-private") {
			t.Fatalf("mode %o accepted: %v", mode, err)
		}
	}
	if _, err := ReadFile(writeFile(t, "# only a comment\n", 0o600)); err == nil {
		t.Fatal("empty header file accepted")
	}
	if _, err := ReadFile(writeFile(t, strings.Repeat("X-A: b\n", maxFileBytes), 0o600)); err == nil {
		t.Fatal("oversized header file accepted")
	}
	if _, err := ReadFile(t.TempDir()); err == nil {
		t.Fatal("directory accepted")
	}
}

func TestReadFileFollowsSecretVolumeLinksOnlyInsideItsDirectory(t *testing.T) {
	// A mounted Secret: headers -> ..data/headers, all inside the volume.
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "..2026_01"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "..2026_01", "headers"), []byte("X-Scope-OrgID: team-a\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..2026_01", filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "headers"), filepath.Join(dir, "headers")); err != nil {
		t.Fatal(err)
	}
	if lines, err := ReadFile(filepath.Join(dir, "headers")); err != nil || len(lines) != 1 {
		t.Fatalf("secret volume layout: %v %v", lines, err)
	}
	// A link leaving the directory is refused.
	outside := writeFile(t, "X-Scope-OrgID: team-a\n", 0o600)
	escape := filepath.Join(t.TempDir(), "headers")
	if err := os.Symlink(outside, escape); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(escape); err == nil {
		t.Fatal("symlink outside the directory accepted")
	}
}

func TestLoadMergesFlagAndFile(t *testing.T) {
	file := writeFile(t, "Authorization: "+secret+"\n", 0o600)
	h, err := Load("--tempo-header", []string{"X-Scope-OrgID: team-a"}, file)
	if err != nil || len(h) != 2 || h["Authorization"] != secret {
		t.Fatalf("%#v %v", h, err)
	}
	if _, err := Load("--tempo-header", []string{"X-Scope-OrgID: other"}, writeFile(t, "X-Scope-OrgID: team-b\n", 0o600)); err == nil || !strings.Contains(err.Error(), "both") || strings.Contains(err.Error(), "team-b") {
		t.Fatalf("conflict: %v", err)
	}
	bad := writeFile(t, "X-Ok: 1\nHost: "+secret+"\n", 0o600)
	if _, err := Load("--tempo-header", nil, bad); err == nil || !strings.Contains(err.Error(), "--tempo-header-file entry 2") || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("bad file: %v", err)
	}
	if _, err := Load("--tempo-header", nil, writeFile(t, "X-Ok: 1\n", 0o644)); err == nil || !strings.Contains(err.Error(), "--tempo-header-file") {
		t.Fatalf("world-readable file: %v", err)
	}
}
