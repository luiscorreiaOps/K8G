package cli

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// secretVolume lays out a mounted Kubernetes Secret: token ->
// ..data/token, ..data -> ..2026_01_15, the file 0440.
func secretVolume(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "..2026_01_15"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "..2026_01_15", "token")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..2026_01_15", filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "token"), filepath.Join(dir, "token")); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "token")
}

func TestTokenFileAcceptsAMountedSecretVolume(t *testing.T) {
	path := secretVolume(t, queryToken+"\n", 0o440)
	if got, err := readTokenFile(path); err != nil || got != queryToken {
		t.Fatalf("secret volume layout refused: %v", err)
	}
	var hits atomic.Int32
	srv := grafanaEcho(t, &hits)
	_, stderr, _ := runCLI(t, "query", "grafana", "datasources", "--url", srv.URL, "--token-file", path)
	if hits.Load() != 1 || strings.Contains(stderr, "s3cr3t") {
		t.Fatalf("--token-file on a mounted Secret must be used, hits=%d stderr=%q", hits.Load(), stderr)
	}
}

func TestTokenFileRefusesUnsafeFiles(t *testing.T) {
	for _, mode := range []os.FileMode{0o666, 0o662, 0o602, 0o620, 0o644, 0o604, 0o700} {
		if _, err := readTokenFile(writeSecret(t, queryToken, mode)); err == nil || !strings.Contains(err.Error(), "chmod 600") || strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("mode %o: %v", mode, err)
		}
	}
	if _, err := readTokenFile(secretVolume(t, queryToken, 0o666)); err == nil {
		t.Fatal("a world-writable file behind a secret volume link accepted")
	}
	// A link that leaves its directory is refused, even to a private file.
	escape := filepath.Join(t.TempDir(), "token")
	if err := os.Symlink(writeSecret(t, queryToken, 0o600), escape); err != nil {
		t.Fatal(err)
	}
	if _, err := readTokenFile(escape); err == nil {
		t.Fatal("a link outside the token file's directory accepted")
	}
	if _, err := readTokenFile(t.TempDir()); err == nil {
		t.Fatal("a directory accepted")
	}
	if _, err := readTokenFile(writeSecret(t, "\n", 0o600)); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty token file: %v", err)
	}
	for _, mode := range []os.FileMode{0o600, 0o400, 0o440, 0o640} {
		if got, err := readTokenFile(writeSecret(t, " "+queryToken+"\n", mode)); err != nil || got != queryToken {
			t.Fatalf("mode %o refused: %v", mode, err)
		}
	}
}
