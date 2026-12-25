package kubernetes

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/progress"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

// The loading bar shows real progress: one step per list the collection
// makes, in order, naming what it reads, ending with every step done.
func TestCollectReportsRealProgressUntilDone(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"apiVersion":"v1","kind":"List","items":[]}`)
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"demo", "demo,web"} {
		var steps []progress.Step
		ctx := progress.With(context.Background(), func(s progress.Step) { steps = append(steps, s) })
		Collect(ctx, client, nil, "test", Options{Namespace: scope, PageSize: 50, MaxObjects: 200})
		if len(steps) < 3 {
			t.Fatalf("%s: %d steps", scope, len(steps))
		}
		total, last := steps[0].Total, steps[len(steps)-1]
		if last.Done != total || last.Fraction() != 1 {
			t.Fatalf("%s: ends at %d of %d", scope, last.Done, total)
		}
		done, named := 0, map[string]bool{}
		for _, s := range steps {
			if s.Total != total || s.Done < done || s.Done > s.Total {
				t.Fatalf("%s: step %+v after %d of %d", scope, s, done, total)
			}
			done = s.Done
			if s.What != "" {
				named[s.What] = true
			}
		}
		for _, want := range []string{"reading pods in demo", "reading nodes", "reading events"} {
			if !named[want] {
				t.Fatalf("%s: no %q step among %v", scope, want, named)
			}
		}
		if scope != "demo" && !named["reading pods in web"] {
			t.Fatalf("each namespace is its own step: %v", named)
		}
		if strings.Contains(fmt.Sprint(named), "uid") {
			t.Fatal("a step names an object")
		}
	}
}

func TestProgressFractionIsBounded(t *testing.T) {
	for _, c := range []struct {
		s    progress.Step
		want float64
	}{{progress.Step{}, 0}, {progress.Step{Done: 1, Total: 4}, 0.25}, {progress.Step{Done: 9, Total: 4}, 1}, {progress.Step{Done: -1, Total: 4}, 0}} {
		if got := c.s.Fraction(); got != c.want {
			t.Fatalf("%+v: %v", c.s, got)
		}
	}
}
