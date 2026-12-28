package kubernetes

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

// TestAFocusedCollectionListsOnlyWhatItNamed pins Options.Only: the API
// server sees exactly the named lists, no Nodes, RBAC, CoreDNS or Events.
func TestAFocusedCollectionListsOnlyWhatItNamed(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	only := []schema.GroupVersionResource{{Version: "v1", Resource: "pods"}, {Group: "apps", Version: "v1", Resource: "deployments"}}
	b := Collect(context.Background(), client, nil, "test", Options{Namespace: "demo", PageSize: 50, MaxObjects: 200, Only: only, SchedulingSimulation: true, GatekeeperConstraints: true})
	var paths []string
	for p := range seen {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	want := "/api/v1/namespaces/demo/pods /apis/apps/v1/namespaces/demo/deployments"
	if got := strings.Join(paths, " "); got != want {
		t.Fatalf("listed %s, want only %s", got, want)
	}
	if len(b.Coverage) != 2 {
		t.Fatalf("coverage %+v, want the two named resources", b.Coverage)
	}
}
