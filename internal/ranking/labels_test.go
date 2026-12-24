package ranking

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

func feedback(id int64, incident, label, source, actor string, weight float64) incidentstore.FeedbackRecord {
	raw, _ := json.Marshal(Extract(Input{Severity: "warning"}, time.Now()))
	return incidentstore.FeedbackRecord{ID: id, IncidentID: incident, Label: label, Source: source, Weight: weight, Actor: actor, FeatureSet: FeatureSet, Features: raw, CreatedAt: time.Unix(id, 0).UTC()}
}

func TestExplicitLabelsOverrideImplicit(t *testing.T) {
	records := []incidentstore.FeedbackRecord{
		feedback(1, "a", LabelActionable, SourceRemediationVerified, ActorRemediation, WeightRemediationVerified),
		feedback(2, "a", LabelNoise, SourceOperator, "alice", WeightOperator),
		feedback(3, "b", LabelNoise, SourceQuickResolve, ActorLifecycle, WeightQuickResolve),
	}
	ex, report := BuildExamples(records, DefaultGuards())
	if len(ex) != 2 || report.Overridden != 1 {
		t.Fatalf("implicit label for an operator-labeled incident must be dropped: %+v %+v", ex, report)
	}
	if ex[0].IncidentID != "a" || ex[0].Y != 0 || ex[0].Source != SourceOperator || ex[1].Weight != WeightQuickResolve {
		t.Fatalf("unexpected examples %+v", ex)
	}
}

func TestIncidentWeightIsCapped(t *testing.T) {
	var records []incidentstore.FeedbackRecord
	for i, actor := range []string{"alice", "bob", "carol", "dave"} {
		records = append(records, feedback(int64(i+1), "same", LabelActionable, SourceOperator, actor, 1))
	}
	records = append(records, feedback(9, "other", LabelNoise, SourceOperator, "alice", 1))
	ex, report := BuildExamples(records, DefaultGuards())
	var sum float64
	for _, e := range ex {
		if e.IncidentID == "same" {
			sum += e.Weight
		}
	}
	if math.Abs(sum-1) > 1e-12 || report.IncidentsCapped != 1 || ex[len(ex)-1].Weight != 1 {
		t.Fatalf("one incident must contribute at most weight 1, got %v (%+v)", sum, report)
	}
}

func TestActorWeightIsCapped(t *testing.T) {
	var records []incidentstore.FeedbackRecord
	id := int64(0)
	for i := 0; i < 300; i++ {
		id++
		records = append(records, feedback(id, fmt.Sprintf("m-%d", i), LabelActionable, SourceOperator, "mallory", 1))
	}
	for i := 0; i < 10; i++ {
		id++
		records = append(records, feedback(id, fmt.Sprintf("b-%d", i), LabelNoise, SourceOperator, "bob", 1))
	}
	ex, report := BuildExamples(records, DefaultGuards())
	perActor := map[string]float64{}
	for _, e := range ex {
		perActor[e.Actor] += e.Weight
	}
	// Cap is max(0.5 * 310, actorFloor) = 155.
	if math.Abs(perActor["mallory"]-155) > 1e-9 || perActor["bob"] != 10 || report.ActorsCapped != 1 {
		t.Fatalf("actor weights %v report %+v", perActor, report)
	}
}

func TestSingleOperatorBelowFloorIsNotScaled(t *testing.T) {
	var records []incidentstore.FeedbackRecord
	for i := 0; i < 40; i++ {
		records = append(records, feedback(int64(i+1), fmt.Sprintf("i-%d", i), LabelNoise, SourceOperator, "alice", 1))
	}
	ex, report := BuildExamples(records, DefaultGuards())
	for _, e := range ex {
		if e.Weight != 1 {
			t.Fatalf("labels below the actor floor must keep full weight: %+v", report)
		}
	}
}

func TestBuildExamplesSkipsForeignAndInvalidLabels(t *testing.T) {
	foreign := feedback(1, "a", LabelNoise, SourceOperator, "alice", 1)
	foreign.FeatureSet = "k8g.ranking.features/v0"
	broken := feedback(2, "b", LabelNoise, SourceOperator, "alice", 1)
	broken.Features = json.RawMessage(`{"unknown":1}`)
	zero := feedback(3, "c", LabelNoise, SourceQuickResolve, ActorLifecycle, 0)
	heavy := feedback(4, "d", LabelActionable, SourceOperator, "alice", 9)
	ex, report := BuildExamples([]incidentstore.FeedbackRecord{foreign, broken, zero, heavy}, DefaultGuards())
	if len(ex) != 1 || report.Skipped != 3 || ex[0].Weight != 1 {
		t.Fatalf("examples %+v report %+v", ex, report)
	}
}

func TestSanitizeNoteAndActor(t *testing.T) {
	note := SanitizeNote("fixed\x1b[31m by   rotating Authorization: " + strings.Repeat("a", 36) + "\n" + strings.Repeat("x", 400))
	if strings.Contains(note, "aaaaaaaaaaaaaaaa") || strings.ContainsAny(note, "\x1b\n") || len([]rune(note)) > MaxNoteRunes || !strings.HasPrefix(note, "fixed[31m by rotating Authorization: [redacted") {
		t.Fatalf("note not sanitized: %q", note)
	}
	if got := SanitizeActor("  alice\t\x00 "); got != "alice" {
		t.Fatalf("actor %q", got)
	}
	if got := SanitizeActor(strings.Repeat("é", 300)); len([]rune(got)) != MaxActorRunes {
		t.Fatalf("actor length %d", len([]rune(got)))
	}
}
