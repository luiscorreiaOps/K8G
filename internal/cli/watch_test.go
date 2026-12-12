package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"k8s.io/client-go/dynamic"
)

// TestWatchPersistsIncidentsWhenDBConfigured guards against the watch
// command silently dropping every sampled incident on the floor: unlike
// scan/incidents/replay/the generic webhook (all of which already call
// incidentstore.Store.Upsert), watch used to open its --db store only for
// the notification outbox, never persisting incidents/anomalies into the
// incidents table itself.
func TestWatchPersistsIncidentsWhenDBConfigured(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	collect := func(context.Context) (domain.Bundle, error) { return b, nil }
	connect := func() (dynamic.Interface, error) { return nil, nil }

	cfg := config.Default()
	output := "json"
	requireComplete := false
	failOn := "none"
	allNamespaces := false
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, connect)

	dbPath := filepath.Join(t.TempDir(), "watch.db")
	cmd.SetArgs([]string{"--samples", "1", "--db", dbPath})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	store, err := incidentstore.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	records, err := store.List(context.Background(), incidentstore.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) == 0 {
		t.Fatal("expected the sampled incident(s) to be persisted into the incidents table, got none")
	}
}

// TestWatchDoesNotPersistIncidentsWithoutDB documents the unchanged
// behaviour when --db is not set: nothing is attempted and nothing errors,
// the same way it behaved before the fix above.
func TestWatchDoesNotPersistIncidentsWithoutDB(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	collect := func(context.Context) (domain.Bundle, error) { return b, nil }
	connect := func() (dynamic.Interface, error) { return nil, nil }

	cfg := config.Default()
	output := "json"
	requireComplete := false
	failOn := "none"
	allNamespaces := false
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, connect)
	cmd.SetArgs([]string{"--samples", "1"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
}
