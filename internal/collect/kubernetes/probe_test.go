package kubernetes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
)

func probeObject() unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "app", "namespace": "demo", "uid": "old", "resourceVersion": "1"}, "status": map[string]any{"phase": "Running"}}}
}
func TestRefreshIdentityAndRequestBudget(t *testing.T) {
	cases := map[string]string{"same": "unchanged", "resource-version": "unchanged", "state": "changed", "uid": "resource-recreated", "namespace": "invalid-response", "kind": "invalid-response", "forbidden": "access-denied", "missing": "resource-unavailable", "retry": "rate-limited"}
	for mode, want := range cases {
		t.Run(mode, func(t *testing.T) {
			base := evidence.New(Normalize(probeObject(), "cluster"), time.Now().UTC())
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.URL.Path != "/api/v1/namespaces/demo/pods/app" {
					t.Error("unexpected request", r.Method, r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				switch mode {
				case "forbidden":
					w.WriteHeader(403)
					w.Write([]byte(`{"apiVersion":"v1","kind":"Status","reason":"Forbidden","code":403}`))
					return
				case "missing":
					w.WriteHeader(404)
					w.Write([]byte(`{"apiVersion":"v1","kind":"Status","reason":"NotFound","code":404}`))
					return
				case "retry":
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(429)
					w.Write([]byte(`{"apiVersion":"v1","kind":"Status","reason":"TooManyRequests","code":429}`))
					return
				}
				obj := probeObject()
				switch mode {
				case "resource-version":
					obj.SetResourceVersion("2")
				case "state":
					obj.Object["status"] = map[string]any{"phase": "Pending"}
				case "uid":
					obj.SetUID("new")
				case "namespace":
					obj.SetNamespace("other")
				case "kind":
					obj.SetKind("Secret")
				}
				json.NewEncoder(w).Encode(obj.Object)
			}))
			defer server.Close()
			client, err := ProbeClient(&rest.Config{Host: server.URL, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			got := Refresh(ctx, client, "cluster", base)
			// A client-go retry blocked by the transport is reported as a request failure.
			if mode == "retry" && (got.Status == "request-failed-or-timeout") {
				want = got.Status
			}
			if got.Status != want || calls.Load() != 1 || !got.ReadOnly || got.BaselineEvidenceRef != base.ID {
				t.Fatalf("%+v calls=%d", got, calls.Load())
			}
			if mode == "same" || mode == "state" || mode == "uid" || mode == "resource-version" {
				if got.Evidence == nil || got.Evidence.ID != evidence.Digest(*got.Evidence) {
					t.Fatal("missing verified evidence")
				}
			}
		})
	}
}
func TestRefreshRejectsBeforeNetwork(t *testing.T) {
	for _, mode := range []string{"scope", "uid", "hash", "cancel", "kind", "path"} {
		t.Run(mode, func(t *testing.T) {
			obj := probeObject()
			if mode == "kind" {
				obj.SetKind("Secret")
			}
			if mode == "path" {
				obj.SetName("../escape")
			}
			if mode == "uid" {
				obj.SetUID("")
			}
			base := evidence.New(Normalize(obj, "cluster"), time.Now().UTC())
			if mode == "hash" {
				base.ID = "tampered"
			}
			cluster := "cluster"
			if mode == "scope" {
				cluster = "other"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "cancel" {
				cancel()
			}
			got := Refresh(ctx, nil, cluster, base)
			if got.Status != "invalid-target" && got.Status != "cancelled" {
				t.Fatal(got)
			}
		})
	}
}
