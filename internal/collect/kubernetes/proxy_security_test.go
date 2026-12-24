package kubernetes

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The kubeconfig's proxy-url is followed, so K8G names it; the proxy's
// user and password never appear in what it shows.
func TestProxyHostNamesTheKubeconfigProxyWithoutCredentials(t *testing.T) {
	kubeconfig := `apiVersion: v1
kind: Config
clusters:
- name: lab
  cluster:
    server: https://api.example.invalid:6443
    proxy-url: http://ops:pr0xy-pa55@proxy.example.invalid:3128/path
contexts:
- name: lab
  context: {cluster: lab, user: lab}
current-context: lab
users:
- name: lab
  user: {token: t}
`
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(kubeconfig), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cfg, _, err := Connect(Options{Kubeconfig: path, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got := ProxyHost(cfg)
	if got != "proxy.example.invalid:3128" {
		t.Fatalf("ProxyHost = %q", got)
	}
	if strings.Contains(got, "pa55") || strings.Contains(got, "ops") {
		t.Fatalf("proxy credentials shown: %q", got)
	}
	if ProxyHost(nil) != "" {
		t.Fatal("no config means no proxy")
	}
}
