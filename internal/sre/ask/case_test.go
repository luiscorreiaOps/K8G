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

// TestCaseNotesNameNoPersonInAnyForm: a note names people by bare name,
// e-mail part or full identity, in any case and script, including
// people who acted only before the lines sent and people who only
// recorded events; none of them is sent, and RecordedBy never is.
func TestCaseNotesNameNoPersonInAnyForm(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	events := []sre.Event{
		{Seq: 1, IncidentID: "inc-1", At: t0, Kind: sre.KindDetected, Origin: sre.OriginObserved, Actor: "k8g", RecordedBy: "k8s:pod/ops/recorder-7f sa=deployer-bot", Cluster: "prod-a", Namespace: "shop", Resource: "Deployment/checkout"},
		{Seq: 2, IncidentID: "inc-1", At: t0.Add(time.Minute), Kind: sre.KindAcknowledged, Origin: sre.OriginHuman, Actor: "os:early.bird", RecordedBy: "os:early.bird"},
	}
	for i := 0; i < 30; i++ {
		events = append(events, sre.Event{Seq: int64(3 + i), IncidentID: "inc-1", At: t0.Add(time.Duration(2+i) * time.Minute), Kind: sre.KindNoted, Origin: sre.OriginHuman, Actor: "os:maria.silva", RecordedBy: "os:maria.silva", Note: "still watching"})
	}
	events = append(events,
		sre.Event{Seq: 40, IncidentID: "inc-1", At: t0.Add(40 * time.Minute), Kind: sre.KindNoted, Origin: sre.OriginHuman, Actor: "joão.ğüş@example.org", RecordedBy: "os:maria.silva",
			Note: "İstanbul team: MARIA.SILVA paged Early.Bird; JOÃO.ĞÜŞ and deployer-bot agreed; recorder-7f restarted; banana stays"},
		sre.Event{Seq: 41, IncidentID: "inc-1", At: t0.Add(41 * time.Minute), Kind: sre.KindNoted, Origin: sre.OriginHuman, Actor: "os:ana", RecordedBy: "os:ana", Note: "Ana thinks the banana split is fine; maria.silva's call"},
	)
	c := sre.Fold("inc-1", events)
	q, _ := Lookup("case/handoff")
	p, err := Build(q, FromCase(c))
	if err != nil {
		t.Fatal(err)
	}
	low := strings.ToLower(p.User)
	for _, who := range []string{"maria", "silva", "early", "bird", "joão", "ğüş", "joao", "@example", "os:", "k8s:", "deployer", "recorder", "ops/", "sa="} {
		if strings.Contains(low, who) {
			t.Errorf("the prompt names %q:\n%s", who, p.User)
		}
	}
	for _, want := range []string{"İstanbul team", "paged person-1", "banana stays", "the banana split", "person-2's call", "person-3 and person-5 agreed"} {
		if !strings.Contains(p.User, want) {
			t.Errorf("the prompt lacks %q:\n%s", want, p.User)
		}
	}
	if !strings.Contains(p.User, " thinks") || strings.Contains(p.User, "Ana thinks") {
		t.Errorf("a short bare name was not replaced:\n%s", p.User)
	}
}

func TestReplaceFoldIsRuneWise(t *testing.T) {
	for _, tc := range [][4]string{
		{"İlker met MARIA", "maria", "p1", "İlker met p1"},
		{"ẞ and Maria.Silva.", "maria.silva", "p1", "ẞ and p1."},
		{"KELVIN \u212a and kim", "kim", "p1", "KELVIN \u212a and p1"},
		{"\u212aim was here", "kim", "p1", "p1 was here"},
		{"mariana and maria", "maria", "p1", "mariana and p1"},
		{"x", "", "p1", "x"},
	} {
		if got := replaceFold(tc[0], tc[1], tc[2]); got != tc[3] {
			t.Errorf("replaceFold(%q, %q) = %q, want %q", tc[0], tc[1], got, tc[3])
		}
	}
}
