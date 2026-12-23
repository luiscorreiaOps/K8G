package kubernetes

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestConnectivityProbeTransportAllowsOnlyTheProbesWrites(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Success"}`)
			return
		}
		fmt.Fprint(w, `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"p","namespace":"demo"}}`)
	}))
	defer server.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	kubeconfig := filepath.Join(t.TempDir(), "config")
	raw := "apiVersion: v1\nkind: Config\ncurrent-context: test\nclusters:\n- name: test\n  cluster:\n    server: " + server.URL + "\n    certificate-authority-data: " + base64.StdEncoding.EncodeToString(caPEM) + "\ncontexts:\n- name: test\n  context:\n    cluster: test\n    user: test\nusers:\n- name: test\n  user:\n    token: t\n"
	if err := os.WriteFile(kubeconfig, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	_, client, _, err := ConnectForConnectivityProbe(Options{Kubeconfig: kubeconfig, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pods := client.CoreV1().Pods("demo")
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "demo"}}
	allowed := map[string]error{}
	_, allowed["get pod"] = pods.Get(ctx, "p", metav1.GetOptions{})
	_, allowed["create pod"] = pods.Create(ctx, pod, metav1.CreateOptions{})
	allowed["delete pod"] = pods.Delete(ctx, "p", metav1.DeleteOptions{})
	_, allowed["update ephemeral containers"] = pods.UpdateEphemeralContainers(ctx, "p", pod, metav1.UpdateOptions{})
	for name, err := range allowed {
		if err != nil {
			t.Fatalf("%s must be allowed: %v", name, err)
		}
	}
	mu.Lock()
	reached := len(seen)
	mu.Unlock()
	denied := map[string]error{}
	_, denied["update pod"] = pods.Update(ctx, pod, metav1.UpdateOptions{})
	_, denied["patch pod"] = pods.Patch(ctx, "p", "application/merge-patch+json", []byte(`{}`), metav1.PatchOptions{})
	denied["delete deployment"] = client.AppsV1().Deployments("demo").Delete(ctx, "d", metav1.DeleteOptions{})
	_, denied["create secret"] = client.CoreV1().Secrets("demo").Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "s"}}, metav1.CreateOptions{})
	denied["delete pod collection"] = pods.DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{})
	for name, err := range denied {
		if err == nil || !strings.Contains(err.Error(), "connectivity probe transport denied") {
			t.Fatalf("%s must be denied by the transport, got %v", name, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != reached {
		t.Fatalf("denied requests reached the API server: %v", seen[reached:])
	}
}

func TestConnectivityProbeTransportAllowsExecUnderAPathPrefix(t *testing.T) {
	called := 0
	next := roundTrip(func(r *http.Request) (*http.Response, error) {
		called++
		return &http.Response{StatusCode: http.StatusSwitchingProtocols}, nil
	})
	direct := connectivityProbeOnly{next: next}
	proxied := connectivityProbeOnly{next: next, prefix: "/k8s/clusters/c-1"}
	for _, c := range []struct {
		guard connectivityProbeOnly
		url   string
	}{
		{direct, "https://example.test/api/v1/namespaces/demo/pods/p/exec?command=sh"},
		{proxied, "https://proxy.example.test/k8s/clusters/c-1/api/v1/namespaces/demo/pods/p/exec?command=sh"},
	} {
		req, _ := http.NewRequest(http.MethodPost, c.url, nil)
		if _, err := c.guard.RoundTrip(req); err != nil {
			t.Fatalf("exec must be allowed at %s: %v", c.url, err)
		}
	}
	for _, u := range []string{
		"https://example.test/api/v1/namespaces/demo/pods/p/attach",
		"https://example.test/api/v1/namespaces/demo/pods/p/eviction",
		"https://example.test/api/v1/namespaces/demo/services/s/proxy/exec",
		"https://example.test/api/v1/namespaces/demo/pods/p/exec/extra",
		"https://example.test/api/v1/namespaces/demo/services/s/proxy/api/v1/namespaces/demo/pods/p/exec",
		"https://example.test/other/api/v1/namespaces/demo/pods/p/exec",
	} {
		req, _ := http.NewRequest(http.MethodPost, u, nil)
		if _, err := direct.RoundTrip(req); err == nil {
			t.Fatalf("POST %s must be denied", u)
		}
	}
	if called != 2 {
		t.Fatalf("expected only the two exec requests to pass, %d did", called)
	}
}
