package ranking

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	_ "modernc.org/sqlite"
)

func TestParseWeightsRejectsMalformedDocuments(t *testing.T) {
	good, err := Prior().MarshalWeights()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseWeights(1, good); err != nil {
		t.Fatalf("MarshalWeights output must load: %v", err)
	}
	doc := string(good)
	for name, raw := range map[string]string{
		"duplicate weight":    strings.TrimSuffix(doc, "}}") + `,"severity.critical":-8}}`,
		"duplicate top key":   strings.TrimSuffix(doc, "}") + `,"featureSet":"` + FeatureSet + `"}`,
		"unknown top key":     strings.TrimSuffix(doc, "}") + `,"extra":1}`,
		"trailing data":       doc + `{}`,
		"out-of-range number": strings.Replace(doc, `"bias":-2`, `"bias":1e999`, 1),
		"beyond the bound":    strings.Replace(doc, `"bias":-2`, `"bias":-21`, 1),
		"missing feature":     strings.Replace(doc, `"bias":-2,`, ``, 1),
		"not a number":        strings.Replace(doc, `"bias":-2`, `"bias":"NaN"`, 1),
		"another feature set": strings.Replace(doc, FeatureSet, "k8g.ranking.features/v0", 1),
	} {
		if raw == doc {
			t.Fatalf("%s: fixture did not change the document", name)
		}
		if _, err := ParseWeights(1, []byte(raw)); err == nil {
			t.Errorf("%s must not load: %s", name, raw)
		}
	}
}

// Scoring never fails on a tampered database: it warns and uses the prior.
// Training, promotion and rollback refuse instead.
func TestTamperedModelFallsBackToThePriorForScoring(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rank.db")
	s, err := incidentstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m := Prior()
	m.Weights[FAnomalyZ] = 2
	weights, _ := m.MarshalWeights()
	v, err := s.SaveRankingModel(ctx, incidentstore.RankingModelRecord{Status: incidentstore.ModelCandidate, FeatureSet: FeatureSet, Weights: weights, Metrics: []byte(`{}`), Labels: 30, Reason: "fixture", CreatedAt: time.Now()}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PromoteRankingModel(ctx, incidentstore.RankingChange{Version: v, Actor: "test", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	svc := NewService(s)
	if got, err := svc.ScoringModel(ctx); err != nil || got.Version != v {
		t.Fatalf("verified model v%d (%v)", got.Version, err)
	}
	inverted := Prior()
	inverted.Weights[FBias], inverted.Weights[FSeverityCritical], inverted.Weights[FSeverityWarning] = 2, -4, -2
	evil, _ := inverted.MarshalWeights()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE ranking_models SET weights = ? WHERE version = ?`, string(evil), v); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ActiveModel(ctx); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("ActiveModel must report the tampered row, got %v", err)
	}
	got, err := svc.ScoringModel(ctx)
	if err != nil || got.Version != PriorVersion || got.Weights != Prior().Weights {
		t.Fatalf("scoring must fall back to the prior: v%d %v", got.Version, err)
	}
	if _, err := svc.TrainAndGate(ctx, true); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("training on a tampered state must be refused, got %v", err)
	}
}
