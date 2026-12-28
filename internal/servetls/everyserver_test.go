package servetls

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// loopbackOnly lists the servers that never serve TLS, and why each can
// never be reached from another host. Anything else must serve through
// Config.Serve (or terminate TLS itself).
var loopbackOnly = map[string]string{
	"localapi/server.go":   "Serve refuses any address that is not literal loopback",
	"aitools/mcpserver.go": "listens on 127.0.0.1:0 for the model's tools broker",
	"mcp/http.go":          "mcp-serve always passes allowNonLoopback=false",
}

// TestEveryHTTPServerCanServeTLS reads every http.Server in the code: each
// must serve through servetls (so it can take --tls-cert-file) or terminate
// TLS itself, unless it is listed above with the reason it stays on
// loopback. A new plain-HTTP server fails here instead of in a review.
func TestEveryHTTPServerCanServeTLS(t *testing.T) {
	root := filepath.Join("..")
	seen := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		src := string(raw)
		if !strings.Contains(src, "&http.Server{") {
			return nil
		}
		seen++
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if _, ok := loopbackOnly[rel]; ok {
			return nil
		}
		if !strings.Contains(src, "tlsConfig.Serve(server, listener)") && !strings.Contains(src, "ServeTLS(") {
			t.Errorf("%s builds an http.Server that never serves TLS: serve it through servetls.Config, or list it in loopbackOnly with the reason it cannot leave loopback", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 10 {
		t.Fatalf("read %d http.Servers, want at least 10: the walk is not reaching the code", seen)
	}
}
