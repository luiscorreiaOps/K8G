package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestThePagerDutyCheckResolvesTheAlertItOpens pins that a connectivity
// check never leaves an alert open: the trigger is followed by a resolve
// of the same dedup key, and a resolve that fails names the key to close.
func TestThePagerDutyCheckResolvesTheAlertItOpens(t *testing.T) {
	var mu sync.Mutex
	var got []string
	failResolve := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev pagerDutyEvent
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		got = append(got, ev.EventAction+":"+ev.DedupKey)
		fail := failResolve && ev.EventAction == "resolve"
		mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	p := PagerDuty{RoutingKey: "key", EventsURL: srv.URL, MaxAttempts: 1}
	if err := p.SendTest(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := "trigger:" + pagerDutyTestDedupKey + " resolve:" + pagerDutyTestDedupKey
	if strings.Join(got, " ") != want {
		t.Fatalf("events %v, want %s", got, want)
	}
	failResolve = true
	err := p.SendTest(context.Background())
	if err == nil || !strings.Contains(err.Error(), pagerDutyTestDedupKey) {
		t.Fatalf("a failed resolve must name the open alert: %v", err)
	}
}

// TestAFailedOrInterruptedTriggerIsStillResolved pins the two ways a
// check could leave its alert open: a trigger that reports an error after
// PagerDuty accepted it, and a caller that gives up between the trigger
// and the resolve. Both still send the resolve.
func TestAFailedOrInterruptedTriggerIsStillResolved(t *testing.T) {
	var mu sync.Mutex
	var got []string
	var cancel context.CancelFunc
	failTrigger := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev pagerDutyEvent
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		got = append(got, ev.EventAction)
		stop, fail := cancel, failTrigger
		mu.Unlock()
		if ev.EventAction == "trigger" {
			if stop != nil {
				stop()
			}
			if fail {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	p := PagerDuty{RoutingKey: "key", EventsURL: srv.URL, MaxAttempts: 1}
	if err := p.SendTest(context.Background()); err == nil {
		t.Fatal("a failed trigger was reported as sent")
	}
	if strings.Join(got, " ") != "trigger resolve" {
		t.Fatalf("failed trigger: events %v, want a resolve after it", got)
	}
	ctx, stop := context.WithCancel(context.Background())
	mu.Lock()
	got, failTrigger, cancel = nil, false, stop
	mu.Unlock()
	_ = p.SendTest(ctx)
	if strings.Join(got, " ") != "trigger resolve" {
		t.Fatalf("interrupted check: events %v, want a resolve after the trigger", got)
	}
}

func TestPagerDutyEventsURLOverride(t *testing.T) {
	for raw, ok := range map[string]bool{
		"": true,
		"https://events.eu.pagerduty.com/v2/enqueue": true,
		"http://127.0.0.1:9999/enqueue":              true,
		"http://192.0.2.10/enqueue":                  false,
		"ftp://events.pagerduty.com":                 false,
		"https://user:pw@events.pagerduty.com":       false,
	} {
		if _, err := CheckPagerDutyEventsURL(raw); (err == nil) != ok {
			t.Errorf("%q: err %v, want ok=%v", raw, err, ok)
		}
	}
}
