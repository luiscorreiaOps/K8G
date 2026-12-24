package ask

import (
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/sre"
)

func TestCaseQuestionsNameNoPerson(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	events := []sre.Event{
		{Seq: 1, IncidentID: "inc-1", At: t0, Kind: sre.KindDetected, Origin: sre.OriginObserved, Actor: "k8g", RecordedBy: "os:svc", Cluster: "prod-a", Namespace: "shop", Resource: "Deployment/checkout"},
		{Seq: 2, IncidentID: "inc-1", At: t0.Add(4 * time.Minute), Kind: sre.KindAcknowledged, Origin: sre.OriginHuman, Actor: "maria.silva", RecordedBy: "os:maria"},
		{Seq: 3, IncidentID: "inc-1", At: t0.Add(5 * time.Minute), Kind: sre.KindAssigned, Origin: sre.OriginHuman, Actor: "maria.silva", Owner: "joao@example", RecordedBy: "os:maria"},
		{Seq: 4, IncidentID: "inc-1", At: t0.Add(20 * time.Minute), Kind: sre.KindMitigated, Origin: sre.OriginHuman, Actor: "joao@example", Note: "scaled the pool back", RecordedBy: "os:joao"},
		{Seq: 5, IncidentID: "inc-1", At: t0.Add(21 * time.Minute), Kind: sre.KindNoted, Origin: sre.OriginHuman, Actor: "joao@example", Note: "handed over by Maria.Silva; JOAO watches it", RecordedBy: "os:joao"},
	}
	c := sre.Fold("inc-1", events)
	for _, name := range []string{"case/handoff", "case/response"} {
		q, err := Lookup(name)
		if err != nil {
			t.Fatal(err)
		}
		p, err := Build(q, FromCase(c))
		if err != nil {
			t.Fatal(err)
		}
		for _, who := range []string{"maria", "joao", "@example", "os:"} {
			if strings.Contains(p.User, who) || strings.Contains(p.System, who) {
				t.Fatalf("%s sends a person's identity %q:\n%s", name, who, p.User)
			}
		}
		for _, want := range []string{"person-1", "person-2", "scaled the pool back", "mitigated", "acknowledged by person-1", "owner person-2", "mitigated by person-2", "handed over by person-1; person-2 watches it"} {
			if !strings.Contains(p.User, want) {
				t.Fatalf("%s lacks %q:\n%s", name, want, p.User)
			}
		}
	}
}

func TestCaseQuestionsAreInTheCatalog(t *testing.T) {
	if len(For(KindCase)) != 2 || len(Reserved) != 0 {
		t.Fatalf("case questions: %v reserved %v", For(KindCase), Reserved)
	}
}
