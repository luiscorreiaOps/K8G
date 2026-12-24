package sre

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)

func at(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }

func observed(seq int64, kind string, min int) Event {
	return Event{Seq: seq, IncidentID: "inc", At: at(min), Kind: kind, Origin: OriginObserved, Actor: ActorK8G}
}

func human(seq int64, kind string, min int) Event {
	return Event{Seq: seq, IncidentID: "inc", At: at(min), Kind: kind, Origin: OriginHuman, Actor: "alice"}
}

// fold applies actions through Decide, as the store does, failing on a
// refusal.
func decideAll(t *testing.T, events []Event, observedOpen bool, actions ...Action) []Event {
	t.Helper()
	for _, a := range actions {
		e, err := Decide(Fold("inc", events), observedOpen, a)
		if err != nil {
			t.Fatalf("%s: %v", a.Command, err)
		}
		e.Seq = int64(len(events) + 1)
		events = append(events, e)
	}
	return events
}

func TestDecideTransitions(t *testing.T) {
	start := []Event{observed(1, KindDetected, 0)}
	cases := []struct {
		name         string
		events       []Event
		observedOpen bool
		action       Action
		wantStatus   string // "" means refused
		wantRefused  bool   // refused (status) rather than invalid
	}{
		{"ack from open", start, true, Action{Command: "ack"}, StatusAcknowledged, false},
		{"ack in upper case", start, true, Action{Command: "ACK"}, StatusAcknowledged, false},
		{"mitigate from open", start, true, Action{Command: "mitigate"}, StatusMitigated, false},
		{"mitigate from acknowledged", append(slices.Clone(start), human(2, KindAcknowledged, 1)), true, Action{Command: "mitigate"}, StatusMitigated, false},
		{"ack twice is refused", append(slices.Clone(start), human(2, KindAcknowledged, 1)), true, Action{Command: "ack"}, "", true},
		{"ack after mitigate is refused", append(slices.Clone(start), human(2, KindMitigated, 1)), true, Action{Command: "ack"}, "", true},
		{"mitigate twice is refused", append(slices.Clone(start), human(2, KindMitigated, 1)), true, Action{Command: "mitigate"}, "", true},
		{"resolve needs a note", start, false, Action{Command: "resolve"}, "", false},
		{"resolve while observed open is refused", start, true, Action{Command: "resolve", Note: "fixed"}, "", true},
		{"resolve while observed open with the flag", start, true, Action{Command: "resolve", Note: "fixed", StillObserved: true}, StatusResolved, false},
		{"resolve after observed recovery", append(slices.Clone(start), observed(2, KindRecovered, 5)), false, Action{Command: "resolve", Note: "fixed"}, StatusResolved, false},
		{"resolve from mitigated", append(slices.Clone(start), human(2, KindMitigated, 1)), false, Action{Command: "resolve", Note: "fixed"}, StatusResolved, false},
		{"resolve twice is refused", append(slices.Clone(start), human(2, KindResolved, 1)), false, Action{Command: "resolve", Note: "again"}, "", true},
		{"reopen a resolved case", append(slices.Clone(start), human(2, KindResolved, 1)), false, Action{Command: "reopen"}, StatusOpen, false},
		{"reopen an open case is refused", start, false, Action{Command: "reopen"}, "", true},
		{"assign any time", append(slices.Clone(start), human(2, KindResolved, 1)), false, Action{Command: "assign", Owner: "team:payments"}, StatusResolved, false},
		{"assign needs an owner", start, false, Action{Command: "assign"}, "", false},
		{"assign refuses a look-alike owner", start, false, Action{Command: "assign", Owner: "аlice"}, "", false},
		{"assign refuses a reserved owner", start, false, Action{Command: "assign", Owner: "K8G"}, "", false},
		{"note any time", append(slices.Clone(start), human(2, KindResolved, 1)), false, Action{Command: "note", Note: "postmortem on Monday"}, StatusResolved, false},
		{"note needs text", start, false, Action{Command: "note", Note: " \n\t"}, "", false},
		{"unknown command", start, false, Action{Command: "close"}, "", false},
		{"no case events yet: open", nil, true, Action{Command: "ack"}, StatusAcknowledged, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.action
			if a.Actor == "" {
				a.Actor = "alice"
			}
			a.At = at(10)
			c := Fold("inc", tc.events)
			e, err := Decide(c, tc.observedOpen, a)
			if tc.wantStatus == "" {
				if err == nil {
					t.Fatalf("expected a refusal, got %+v", e)
				}
				var refused *RefusedError
				if errors.As(err, &refused) != tc.wantRefused {
					t.Fatalf("refused=%v want %v: %v", !tc.wantRefused, tc.wantRefused, err)
				}
				if !tc.wantRefused && !errors.Is(err, ErrInvalid) {
					t.Fatalf("expected ErrInvalid: %v", err)
				}
				if tc.wantRefused && (!strings.Contains(err.Error(), "the case is "+c.Status) || !strings.Contains(err.Error(), "allowed now: ")) {
					t.Fatalf("a refusal must name the status and what is allowed: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if e.Origin != OriginHuman || e.Actor != "alice" || !e.At.Equal(at(10)) {
				t.Fatalf("event %+v", e)
			}
			after := Fold("inc", append(slices.Clone(tc.events), e))
			if after.Status != tc.wantStatus {
				t.Fatalf("status %s, want %s", after.Status, tc.wantStatus)
			}
		})
	}
}

func TestDecideRecordsStillObserved(t *testing.T) {
	start := []Event{observed(1, KindDetected, 0)}
	e, err := Decide(Fold("inc", start), true, Action{Command: "resolve", Actor: "alice", Note: "rolled back", StillObserved: true, At: at(3)})
	if err != nil || !e.StillObserved {
		t.Fatalf("%+v %v", e, err)
	}
	// The flag is not recorded when K8G no longer observes the incident.
	e, err = Decide(Fold("inc", start), false, Action{Command: "resolve", Actor: "alice", Note: "rolled back", StillObserved: true, At: at(3)})
	if err != nil || e.StillObserved {
		t.Fatalf("%+v %v", e, err)
	}
}

func TestDecideRejectsActors(t *testing.T) {
	for _, actor := range []string{"", "k8g", "system:lifecycle", "K8G:watch", "bob smith", "bob\x1b[31m", strings.Repeat("a", MaxIdentityRunes+1)} {
		_, err := Decide(Fold("inc", nil), false, Action{Command: "note", Actor: actor, Note: "x", At: at(1)})
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("actor %q accepted: %v", actor, err)
		}
	}
}

func TestFoldEpisodes(t *testing.T) {
	events := []Event{
		{Seq: 1, IncidentID: "inc", At: at(0), Kind: KindDetected, Origin: OriginObserved, Actor: ActorK8G, Onset: ptr(at(-4)), Cluster: "c", Namespace: "shop", Resource: "Deployment/api"},
		human(2, KindAssigned, 1),
		human(3, KindAcknowledged, 2),
		human(4, KindMitigated, 7),
		observed(5, KindRecovered, 9),
		human(6, KindResolved, 30),
		observed(7, KindReopened, 90),
		human(8, KindNoted, 91),
		observed(9, KindRecovered, 95),
		{Seq: 10, IncidentID: "inc", At: at(96), Kind: "escalated", Origin: OriginHuman, Actor: "alice"},
	}
	events[1].Owner = "bob"
	c := Fold("inc", events)
	if c.Status != StatusOpen || c.Owner != "bob" || len(c.Episodes) != 2 || len(c.Timeline) != 9 || c.Ignored != 1 {
		t.Fatalf("case %+v", c)
	}
	if c.Cluster != "c" || c.Namespace != "shop" || c.Resource != "Deployment/api" {
		t.Fatalf("scope %+v", c)
	}
	e1, e2 := c.Episodes[0], c.Episodes[1]
	if e1.Status != StatusResolved || e1.EndedAt == nil || !e1.EndedAt.Equal(at(9)) || !e1.FirstResponseAt.Equal(at(2)) {
		t.Fatalf("episode 1 %+v", e1)
	}
	want := map[Metric]time.Duration{MTTD: 4 * time.Minute, MTTA: 2 * time.Minute, MTTM: 7 * time.Minute, MTTR: 30 * time.Minute, TimeToRecover: 9 * time.Minute}
	for m, d := range want {
		if got, ok := e1.Duration(m); !ok || got != d {
			t.Errorf("%s = %v %v, want %v", m, got, ok, d)
		}
	}
	if *e1.Times.AcknowledgeSeconds != 120 || *e1.Times.ResolveSeconds != 1800 {
		t.Fatalf("times %+v", e1.Times)
	}
	if e2.StartedBy != KindReopened || e2.Status != StatusOpen || e2.Onset != nil {
		t.Fatalf("episode 2 %+v", e2)
	}
	if _, ok := e2.Duration(MTTA); ok {
		t.Fatal("no response yet in episode 2")
	}
	if d, ok := e2.Duration(TimeToRecover); !ok || d != 5*time.Minute {
		t.Fatalf("episode 2 recovery %v %v", d, ok)
	}
}

func TestFoldUntrackedAndHumanReopen(t *testing.T) {
	// Events of an incident stored before case tracking: no detected.
	events := []Event{human(1, KindAcknowledged, 0), human(2, KindResolved, 5), human(3, KindReopened, 20), human(4, KindAcknowledged, 21)}
	c := Fold("inc", events)
	if len(c.Episodes) != 2 || c.Episodes[0].StartedBy != "untracked" || c.Episodes[0].DetectedAt != nil {
		t.Fatalf("%+v", c.Episodes)
	}
	if _, ok := c.Episodes[0].Duration(MTTR); ok {
		t.Fatal("an untracked episode has no MTTR")
	}
	e2 := c.Episodes[1]
	if e2.StartedBy != "reopened-by-person" || c.Status != StatusAcknowledged {
		t.Fatalf("%+v %s", e2, c.Status)
	}
	if d, ok := e2.Duration(MTTA); !ok || d != time.Minute {
		t.Fatalf("MTTA %v %v", d, ok)
	}
}

func TestDurationSkewIsMissing(t *testing.T) {
	// A laptop clock behind the watch Pod's records an ack before detection.
	c := Fold("inc", []Event{observed(1, KindDetected, 10), human(2, KindAcknowledged, 8)})
	if _, ok := c.Episodes[0].Duration(MTTA); ok {
		t.Fatal("a negative duration must be missing, not counted")
	}
}

func TestAllowedMatchesDecide(t *testing.T) {
	histories := map[string][]Event{
		StatusOpen:         {observed(1, KindDetected, 0)},
		StatusAcknowledged: {observed(1, KindDetected, 0), human(2, KindAcknowledged, 1)},
		StatusMitigated:    {observed(1, KindDetected, 0), human(2, KindMitigated, 1)},
		StatusResolved:     {observed(1, KindDetected, 0), human(2, KindResolved, 1)},
	}
	for status, events := range histories {
		c := Fold("inc", events)
		for _, cmd := range Commands {
			_, err := Decide(c, false, Action{Command: cmd, Actor: "alice", Owner: "bob", Note: "n", At: at(5)})
			if slices.Contains(Allowed(status), cmd) != (err == nil) {
				t.Errorf("status %s, %s: allowed=%v err=%v", status, cmd, slices.Contains(Allowed(status), cmd), err)
			}
		}
	}
}

func TestDecideAllSequence(t *testing.T) {
	events := decideAll(t, []Event{observed(1, KindDetected, 0)}, false,
		Action{Command: "assign", Actor: "alice", Owner: "alice", At: at(1)},
		Action{Command: "ack", Actor: "alice", At: at(2)},
		Action{Command: "mitigate", Actor: "alice", At: at(3)},
		Action{Command: "resolve", Actor: "alice", Note: "scaled back", At: at(4)},
		Action{Command: "reopen", Actor: "bob", At: at(5)},
	)
	c := Fold("inc", events)
	if c.Status != StatusOpen || len(c.Episodes) != 2 || c.Owner != "alice" {
		t.Fatalf("%+v", c)
	}
}
