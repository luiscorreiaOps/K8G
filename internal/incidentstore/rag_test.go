package incidentstore

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func hex64(c byte) string { return strings.Repeat(string(c), 64) }

func vectorBlob(values ...float32) []byte {
	out := make([]byte, 4*len(values))
	for i, v := range values {
		binary.LittleEndian.PutUint32(out[4*i:], math.Float32bits(v))
	}
	return out
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestRetrievalMigrationUpgradesThePreviousVersion(t *testing.T) {
	ragVersion := 0
	for v, sql := range migrations {
		if strings.Contains(sql, "CREATE TABLE IF NOT EXISTS rag_chunks") {
			ragVersion = v
		}
	}
	if ragVersion == 0 {
		t.Fatal("no migration creates rag_chunks")
	}
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var version int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("expected schema version %d, got %d (%v)", schemaVersion, version, err)
	}
	if _, err := s.db.Exec(fmt.Sprintf(`DROP TABLE rag_embeddings; DROP TABLE rag_chunks; PRAGMA user_version = %d`, ragVersion-1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	for _, table := range []string{"rag_chunks", "rag_embeddings"} {
		var n int
		if err := s2.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil || n != 1 {
			t.Fatalf("table %s missing after upgrade: %d %v", table, n, err)
		}
	}
}

func TestRunbookChunksAndIncrementalEmbeddings(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	collection := hex64('a')
	docA := RunbookDocument{ID: hex64('b'), Path: "a.md", Title: "A", ContentHash: hex64('c'), Content: "alpha"}
	docB := RunbookDocument{ID: hex64('d'), Path: "b.md", Title: "B", ContentHash: hex64('e'), Content: "beta"}
	chunkA := RunbookChunk{ID: hex64('1'), DocumentID: docA.ID, Ordinal: 0, HeadingPath: []string{"A", "Sub"}, Content: "alpha", ContentHash: hex64('2')}
	chunkB := RunbookChunk{ID: hex64('3'), DocumentID: docB.ID, Ordinal: 0, Content: "beta", ContentHash: hex64('4')}
	if err := s.ReplaceRunbookCollection(ctx, collection, []RunbookDocument{docA, docB}, []RunbookChunk{chunkA, chunkB}); err != nil {
		t.Fatal(err)
	}
	chunks, err := s.RunbookChunks(ctx, collection)
	if err != nil || len(chunks) != 2 {
		t.Fatalf("RunbookChunks = %+v, %v", chunks, err)
	}
	if chunks[0].Path != "a.md" || chunks[0].Title != "A" || !reflect.DeepEqual(chunks[0].HeadingPath, []string{"A", "Sub"}) || chunks[1].HeadingPath != nil {
		t.Fatalf("unexpected chunk metadata: %+v", chunks)
	}

	rows := []RunbookEmbedding{
		{ChunkID: chunkA.ID, ContentHash: chunkA.ContentHash, Dimensions: 2, Vector: vectorBlob(1, 0)},
		{ChunkID: chunkB.ID, ContentHash: chunkB.ContentHash, Dimensions: 2, Vector: vectorBlob(0, 1)},
	}
	if err := s.UpsertRunbookEmbeddings(ctx, collection, "model-1", rows); err != nil {
		t.Fatal(err)
	}
	stale := RunbookEmbedding{ChunkID: chunkA.ID, ContentHash: hex64('9'), Dimensions: 2, Vector: vectorBlob(1, 0)}
	if err := s.UpsertRunbookEmbeddings(ctx, collection, "model-1", []RunbookEmbedding{stale}); err == nil {
		t.Fatal("accepted an embedding computed from different chunk text")
	}
	if err := s.UpsertRunbookEmbeddings(ctx, collection, "model-1", []RunbookEmbedding{{ChunkID: chunkA.ID, ContentHash: chunkA.ContentHash, Dimensions: 3, Vector: vectorBlob(1, 0)}}); err == nil {
		t.Fatal("accepted a vector whose size does not match its dimensions")
	}

	// Reindex with document B changed: A's embedding survives, B's chunk
	// ID changes and its embedding is dropped.
	docB.ContentHash, docB.Content = hex64('f'), "beta changed"
	chunkB2 := RunbookChunk{ID: hex64('5'), DocumentID: docB.ID, Ordinal: 0, Content: "beta changed", ContentHash: hex64('6')}
	if err := s.ReplaceRunbookCollection(ctx, collection, []RunbookDocument{docA, docB}, []RunbookChunk{chunkA, chunkB2}); err != nil {
		t.Fatal(err)
	}
	stored, err := s.RunbookEmbeddings(ctx, collection, "model-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[chunkA.ID].Dimensions != 2 || !reflect.DeepEqual(stored[chunkA.ID].Vector, vectorBlob(1, 0)) {
		t.Fatalf("expected only the unchanged chunk's embedding to survive, got %+v", stored)
	}

	if err := s.UpsertRunbookEmbeddings(ctx, collection, "model-2", []RunbookEmbedding{{ChunkID: chunkB2.ID, ContentHash: chunkB2.ContentHash, Dimensions: 3, Vector: vectorBlob(0, 0, 1)}}); err != nil {
		t.Fatal(err)
	}
	models, err := s.RunbookEmbeddingModels(ctx, collection)
	if err != nil || len(models) != 2 || models[0].Model != "model-1" || models[1].Dimensions != 3 {
		t.Fatalf("RunbookEmbeddingModels = %+v, %v", models, err)
	}
	removed, err := s.DeleteRunbookEmbeddings(ctx, collection, "model-2", 3)
	if err != nil || removed != 1 {
		t.Fatalf("expected one other-model row removed, got %d %v", removed, err)
	}

	// The legacy replace clears chunks, and with them every embedding.
	if err := s.ReplaceRunbookDocuments(ctx, collection, []RunbookDocument{docA}); err != nil {
		t.Fatal(err)
	}
	if chunks, _ := s.RunbookChunks(ctx, collection); len(chunks) != 0 {
		t.Fatalf("expected no chunks after a document-only replace, got %d", len(chunks))
	}
	if models, _ := s.RunbookEmbeddingModels(ctx, collection); len(models) != 0 {
		t.Fatalf("expected no embeddings without chunks, got %+v", models)
	}
}

func TestReplaceRunbookCollectionRejectsInvalidChunks(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	doc := RunbookDocument{ID: hex64('b'), Path: "a.md", Title: "A", ContentHash: hex64('c'), Content: "alpha"}
	valid := RunbookChunk{ID: hex64('1'), DocumentID: doc.ID, Content: "alpha", ContentHash: hex64('2')}
	bad := []RunbookChunk{
		{ID: "short", DocumentID: doc.ID, Content: "x", ContentHash: hex64('2')},
		{ID: hex64('1'), DocumentID: hex64('z'), Content: "x", ContentHash: hex64('2')},
		{ID: hex64('1'), DocumentID: doc.ID, Content: "", ContentHash: hex64('2')},
		{ID: hex64('1'), DocumentID: doc.ID, Content: strings.Repeat("x", maxRunbookChunkBytes+1), ContentHash: hex64('2')},
		{ID: hex64('1'), DocumentID: doc.ID, Content: "x", ContentHash: hex64('2'), HeadingPath: []string{"a\nb"}},
	}
	for _, c := range bad {
		if err := s.ReplaceRunbookCollection(ctx, hex64('a'), []RunbookDocument{doc}, []RunbookChunk{c}); err == nil {
			t.Fatalf("accepted invalid chunk %+v", c)
		}
	}
	if err := s.ReplaceRunbookCollection(ctx, hex64('a'), []RunbookDocument{doc}, []RunbookChunk{valid, valid}); err == nil {
		t.Fatal("accepted duplicate chunk ordinals")
	}
}

func TestIncidentDigestsCarryIdentifiersOnly(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	inc := domain.Incident{ID: "inc-1", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "payments", Name: "api"}, Severity: "critical", Rules: []string{"pod.oom-killed", "bad\nrule"}, EvidenceRefs: []string{"SENSITIVE-EVIDENCE"}, Correlation: "free text correlation"}
	other := domain.Incident{ID: "inc-2", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "payments", Name: "worker"}, Severity: "warning", Rules: []string{"pod.crash-loop"}}
	if err := s.Upsert(ctx, "c1", "payments", []domain.Incident{inc, other}, now, false, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c2", "payments", []domain.Incident{{ID: "inc-3", Resource: domain.ResourceRef{Kind: "Pod", Name: "elsewhere"}}}, now, false, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertRemediation(ctx, RemediationRecord{PlanID: "p1", Operation: "bump-memory-request", ResourceKind: "Deployment", ResourceNamespace: "payments", ResourceName: "api", Status: "succeeded", Stage: "verify", StartedAt: now, Plan: []byte(`{"secret":"x"}`), Result: []byte("{}"), IncidentID: "inc-1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveInvestigation(ctx, "inc-1", "c1", "payments", "Deployment", "api", now, domain.Investigation{RunbookID: "oom-killed", StopReason: "confident"}); err != nil {
		t.Fatal(err)
	}
	digests, err := s.IncidentDigests(ctx, "c1", "payments", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(digests) != 2 {
		t.Fatalf("expected the two incidents of scope c1/payments, got %+v", digests)
	}
	var d IncidentDigest
	for _, x := range digests {
		if x.ID == "inc-1" {
			d = x
		}
	}
	want := IncidentDigest{ID: "inc-1", Kind: "Deployment", Namespace: "payments", Name: "api", Severity: "critical", Lifecycle: StatusOpen, Occurrences: 1, LastSeen: d.LastSeen, Rules: []string{"pod.oom-killed"}, Remediations: []RemediationOutcome{{Operation: "bump-memory-request", Status: "succeeded"}}, Runbooks: []string{"oom-killed"}}
	if !reflect.DeepEqual(d, want) {
		t.Fatalf("digest = %+v, want %+v", d, want)
	}
}

// Remediations were read newest-first across all incidents with a shared
// limit, so one incident with many recent attempts left the others with
// none.
func TestIncidentDigestsBoundRemediationsPerIncident(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	busy := domain.Incident{ID: "busy", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "payments", Name: "api"}, Severity: "critical"}
	quiet := domain.Incident{ID: "quiet", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "payments", Name: "worker"}, Severity: "warning"}
	if err := s.Upsert(ctx, "c1", "payments", []domain.Incident{busy, quiet}, t0, false, ""); err != nil {
		t.Fatal(err)
	}
	add := func(plan, incident, status string, at time.Time) {
		t.Helper()
		if err := s.UpsertRemediation(ctx, RemediationRecord{PlanID: plan, Operation: "restart", ResourceKind: "Deployment", ResourceNamespace: "payments", ResourceName: incident, Status: status, Stage: "verify", StartedAt: at, Plan: []byte("{}"), Result: []byte("{}"), IncidentID: incident}); err != nil {
			t.Fatal(err)
		}
	}
	add("q1", "quiet", "verified", t0)
	add("q2", "quiet", "verification-failed", t0.Add(time.Second))
	for i := 0; i < 20; i++ {
		// Within one second as well, so text order of RFC3339Nano would
		// misplace the whole-second value.
		add(fmt.Sprintf("b%02d", i), "busy", fmt.Sprintf("s%02d", i), t0.Add(time.Hour+time.Duration(i)*100*time.Millisecond))
	}
	digests, err := s.IncidentDigests(ctx, "c1", "payments", 10)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]RemediationOutcome{}
	for _, d := range digests {
		got[d.ID] = d.Remediations
	}
	if want := []RemediationOutcome{{Operation: "restart", Status: "verification-failed"}, {Operation: "restart", Status: "verified"}}; !reflect.DeepEqual(got["quiet"], want) {
		t.Fatalf("quiet remediations %+v, want %+v", got["quiet"], want)
	}
	var statuses []string
	for _, r := range got["busy"] {
		statuses = append(statuses, r.Status)
	}
	if want := []string{"s19", "s18", "s17", "s16"}; !reflect.DeepEqual(statuses, want) {
		t.Fatalf("busy remediations %v, want the newest %v", statuses, want)
	}
}
