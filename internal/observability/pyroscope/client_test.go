package pyroscope

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func window() (time.Time, time.Time) {
	from := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	return from, from.Add(5 * time.Minute)
}

// sample is a flamebearer with a root, two children and a grandchild.
func sample(names []string) map[string]any {
	return map[string]any{
		"flamebearer": map[string]any{
			"names":    names,
			"numTicks": 100,
			"levels": [][]int64{
				{0, 100, 0, 0},
				{0, 70, 20, 1, 0, 30, 30, 2},
				{0, 50, 50, 3},
			},
		},
		"metadata": map[string]any{"units": "samples", "sampleRate": 100},
	}
}

func serve(t *testing.T, status int, payload any, check func(*http.Request)) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if check != nil {
			check(r)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if payload != nil {
			_ = json.NewEncoder(w).Encode(payload)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func TestNewRejectsURLsThatAreNotPlainOrigins(t *testing.T) {
	for _, raw := range []string{"", "ftp://host", "http://", "https://user:pw@host", "::not a url"} {
		if _, err := New(raw, time.Second); err == nil {
			t.Errorf("expected %q to be refused", raw)
		}
	}
}

func TestTopReturnsTheHeaviestFunctionsAndTheRequestShape(t *testing.T) {
	from, until := window()
	var got *http.Request
	s := serve(t, http.StatusOK, sample([]string{"total", "handler", "gc", "compress"}), func(r *http.Request) { got = r.Clone(r.Context()) })
	client, err := New(s.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client.Headers = map[string]string{"X-Scope-OrgID": "tenant-a"}
	query := `process_cpu:cpu:nanoseconds:cpu:nanoseconds{namespace="shop"}`
	profile, err := client.Top(context.Background(), query, from, until, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/pyroscope/render" {
		t.Errorf("expected the render endpoint, got %s", got.URL.Path)
	}
	q := got.URL.Query()
	if q.Get("query") != query || q.Get("format") != "json" {
		t.Errorf("unexpected query parameters: %v", q)
	}
	if q.Get("from") != fmt.Sprint(from.Unix()) || q.Get("until") != fmt.Sprint(until.Unix()) {
		t.Errorf("expected the window as unix seconds, got from=%s until=%s", q.Get("from"), q.Get("until"))
	}
	if got.Header.Get("X-Scope-OrgID") != "tenant-a" {
		t.Error("configured headers must be sent")
	}
	if len(profile.Functions) != 3 {
		t.Fatalf("expected the three functions with self value, got %+v", profile.Functions)
	}
	if profile.Functions[0].Name != "compress" || profile.Functions[0].Self != 50 {
		t.Errorf("expected compress (self 50) first, got %+v", profile.Functions[0])
	}
	if profile.Functions[0].SelfPercent != 50 {
		t.Errorf("expected 50%% of 100 ticks, got %v", profile.Functions[0].SelfPercent)
	}
	if profile.Units != "samples" || profile.SampleRate != 100 || profile.TotalValue != 100 {
		t.Errorf("metadata was not carried through: %+v", profile)
	}
	if profile.Truncated {
		t.Error("three functions under a limit of ten must not be marked truncated")
	}
}

func TestTopTruncatesToTheLimit(t *testing.T) {
	from, until := window()
	s := serve(t, http.StatusOK, sample([]string{"total", "handler", "gc", "compress"}), nil)
	client, _ := New(s.URL, 5*time.Second)
	profile, err := client.Top(context.Background(), "cpu{}", from, until, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(profile.Functions) != 1 || !profile.Truncated {
		t.Fatalf("expected one function and a truncation flag, got %+v", profile)
	}
}

// TestFunctionNamesAreEscaped covers the contract that matters: a profile
// comes from a remote server, so a name carrying terminal control
// sequences must not reach a terminal as-is.
func TestFunctionNamesAreEscaped(t *testing.T) {
	from, until := window()
	hostile := "evil\x1b[2Jname\u202e"
	s := serve(t, http.StatusOK, sample([]string{"total", "handler", "gc", hostile}), nil)
	client, _ := New(s.URL, 5*time.Second)
	profile, err := client.Top(context.Background(), "cpu{}", from, until, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range profile.Functions {
		if strings.ContainsAny(f.Name, "\x1b\u202e") {
			t.Fatalf("a control or bidi character survived into a function name: %q", f.Name)
		}
	}
}

func TestTopRefusesBadWindowsQueriesAndResponses(t *testing.T) {
	from, until := window()
	okServer := serve(t, http.StatusOK, sample([]string{"total", "a", "b", "c"}), nil)
	client, _ := New(okServer.URL, 5*time.Second)
	if _, err := client.Top(context.Background(), "  ", from, until, 10); err == nil {
		t.Error("an empty query must be refused")
	}
	if _, err := client.Top(context.Background(), "cpu{}", until, from, 10); err == nil {
		t.Error("a window that ends before it starts must be refused")
	}

	failing := serve(t, http.StatusInternalServerError, map[string]any{"message": "boom"}, nil)
	failingClient, _ := New(failing.URL, 5*time.Second)
	_, err := failingClient.Top(context.Background(), "cpu{}", from, until, 10)
	if err == nil || strings.Contains(err.Error(), "boom") {
		t.Errorf("expected the status without the server's own message, got %v", err)
	}

	malformed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("{not json"))
	}))
	defer malformed.Close()
	malformedClient, _ := New(malformed.URL, 5*time.Second)
	if _, err := malformedClient.Top(context.Background(), "cpu{}", from, until, 10); err == nil {
		t.Error("a response that is not a flamebearer must be refused")
	}

	outOfRange := serve(t, http.StatusOK, map[string]any{
		"flamebearer": map[string]any{"names": []string{"total"}, "numTicks": 10, "levels": [][]int64{{0, 10, 10, 7}}},
	}, nil)
	outOfRangeClient, _ := New(outOfRange.URL, 5*time.Second)
	if _, err := outOfRangeClient.Top(context.Background(), "cpu{}", from, until, 10); err == nil {
		t.Error("a name index outside the table must be refused, not indexed")
	}
}

func TestTopDeniesRedirects(t *testing.T) {
	from, until := window()
	target := serve(t, http.StatusOK, sample([]string{"total", "a", "b", "c"}), nil)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/pyroscope/render", http.StatusFound)
	}))
	defer redirector.Close()
	client, _ := New(redirector.URL, 5*time.Second)
	if _, err := client.Top(context.Background(), "cpu{}", from, until, 10); err == nil {
		t.Error("a redirect must be denied")
	}
}

func TestNegativeOrOverflowingValuesAreRefused(t *testing.T) {
	for name, levels := range map[string][][]int64{
		"overflow": {{0, math.MaxInt64, math.MaxInt64, 0}, {0, math.MaxInt64, math.MaxInt64, 0}, {0, 5, 5, 1}},
		"negative": {{0, 10, -10, 0}, {0, 5, 5, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			var f flamebearer
			f.Flamebearer.Names = []string{"hidden", "shown"}
			f.Flamebearer.Levels = levels
			f.Flamebearer.NumTicks = 10
			if _, err := reduce(f, "q", time.Unix(0, 0), time.Unix(60, 0), 10); err == nil {
				t.Fatal("expected a profile whose values wrap or go negative to be refused, not to drop a function")
			}
		})
	}
}

func TestLongNamesAreCutOnACharacterBoundary(t *testing.T) {
	var f flamebearer
	f.Flamebearer.Names = []string{strings.Repeat("x", maxFunctionNameLen-1) + "ééé"}
	f.Flamebearer.Levels = [][]int64{{0, 1, 1, 0}}
	f.Flamebearer.NumTicks = 1
	p, err := reduce(f, "q", time.Unix(0, 0), time.Unix(60, 0), 10)
	if err != nil {
		t.Fatal(err)
	}
	if name := p.Functions[0].Name; !utf8.ValidString(name) || strings.Contains(name, `\x`) {
		t.Fatalf("expected the cut to keep whole characters, got %q", name[len(name)-12:])
	}
}
