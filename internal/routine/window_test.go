package routine

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// sparse is what sum(...) over an often empty vector returns: a value only
// at the hours where something happened, nothing at the quiet ones.
func sparse(start time.Time, days []int, hour int, value float64, loc *time.Location) []Point {
	var points []Point
	for _, d := range days {
		day := start.AddDate(0, 0, d)
		points = append(points, Point{At: time.Date(day.Year(), day.Month(), day.Day(), hour, 0, 0, 0, loc), Value: value})
	}
	return points
}

// workdaysOf lists the day offsets from start that are workdays.
func workdaysOf(start time.Time, days int) []int {
	var out []int
	for d := 0; d < days; d++ {
		if ClassOf(start.AddDate(0, 0, d)) == Workday {
			out = append(out, d)
		}
	}
	return out
}

// TestSparseSpikesAreNotARoutine: a spike on 5 of about 43 workdays, read
// from a query that returns nothing on the quiet days, must not become a
// routine: the days without a value are quiet days, not missing ones.
func TestSparseSpikesAreNotARoutine(t *testing.T) {
	workdays := workdaysOf(mondayDec1, 60)
	spikes := []int{workdays[0], workdays[10], workdays[20], workdays[30], workdays[len(workdays)-1]}
	points := sparse(mondayDec1, spikes, 14, 500, saoPaulo)
	s, err := Learn("restarts", points, saoPaulo)
	if err != nil {
		t.Fatal(err)
	}
	if s.Quiet != 0 {
		t.Fatalf("quiet %v: the hours without a value are quiet", s.Quiet)
	}
	for _, b := range s.Buckets {
		if b.Routine {
			t.Fatalf("5 spikes in %d workdays became a routine: %+v", len(workdays), b)
		}
		if b.Class == Workday && b.Hour == 14 && (b.Days < 40 || b.Active != 5) {
			t.Fatalf("bucket %+v: want every workday of the window counted, 5 active", b)
		}
	}
	// The same spikes in a series that has values at every other hour
	// (a query filtered with "> 0" at 14:00, say): 14:00 still holds every
	// workday of the window.
	for d := 0; d < 60; d++ {
		day := mondayDec1.AddDate(0, 0, d)
		for h := 0; h < 24; h++ {
			if h != 14 {
				points = append(points, Point{At: time.Date(day.Year(), day.Month(), day.Day(), h, 0, 0, 0, saoPaulo), Value: 1})
			}
		}
	}
	if s, err = Learn("restarts", points, saoPaulo); err != nil {
		t.Fatal(err)
	}
	for _, b := range s.Buckets {
		if b.Routine || (b.Class == Workday && b.Hour == 14 && b.Days < 40) {
			t.Fatalf("5 spikes in %d workdays: %+v", len(workdays), b)
		}
	}
	// Five consecutive spikes inside an explicit 60-day window: the window,
	// not the points, says how many days there were.
	points = sparse(mondayDec1, workdays[20:25], 14, 500, saoPaulo)
	s, err = LearnWindow("restarts", points, saoPaulo, mondayDec1, mondayDec1.AddDate(0, 0, 60))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range s.Buckets {
		if b.Routine {
			t.Fatalf("5 consecutive spikes in a 60-day window became a routine: %+v", b)
		}
	}
}

// TestSparseRoutineIsLearned: a routine read from a sparse query (a value
// only on the mornings that had restarts) is still learned.
func TestSparseRoutineIsLearned(t *testing.T) {
	workdays := workdaysOf(mondayDec1, 28)
	points := sparse(mondayDec1, workdays, 7, 2, saoPaulo)
	s, err := LearnWindow("restarts", points, saoPaulo, mondayDec1, mondayDec1.AddDate(0, 0, 28))
	if err != nil {
		t.Fatal(err)
	}
	var routines []Bucket
	for _, b := range s.Buckets {
		if b.Routine {
			routines = append(routines, b)
		}
	}
	if len(routines) != 1 || routines[0].Hour != 7 || routines[0].Days != 20 || routines[0].Active != 20 || routines[0].Median != 2 {
		t.Fatalf("routines %+v", routines)
	}
	// A weekend hour exists in the window even without a single value.
	if b, ok := s.BucketAt(time.Date(2026, 12, 5, 7, 0, 0, 0, saoPaulo), saoPaulo); !ok || b.Days != 8 || b.Active != 0 {
		t.Fatalf("weekend 07:00 %+v %v", b, ok)
	}
	// A missed morning, read as no value at all, is a missed routine.
	next := mondayDec1.AddDate(0, 0, 28)
	h := s.TestWindow(nil, saoPaulo, next, next.AddDate(0, 0, 7))
	if h.Below != 5 || h.Hours != 7*24 {
		t.Fatalf("holdout %+v: want 5 missed mornings out of %d hours", h, 7*24)
	}
}

func TestLearnWindowBounds(t *testing.T) {
	points := company(21, mondayDec1, usual)
	if _, err := LearnWindow("restarts", points, saoPaulo, mondayDec1, mondayDec1); err == nil {
		t.Fatal("an empty window was accepted")
	}
	if _, err := LearnWindow("restarts", points, saoPaulo, mondayDec1, mondayDec1.AddDate(0, 0, MaxWindowDays+5)); err == nil {
		t.Fatal("a window longer than MaxWindowDays was accepted")
	}
	if _, err := LearnWindow("restarts", points, saoPaulo, mondayDec1.AddDate(1, 0, 0), mondayDec1.AddDate(1, 0, 7)); err == nil {
		t.Fatal("a window without a single point was accepted")
	}
}

// TestHalfHourZoneHours: in a zone half an hour off UTC, a value at 11:15
// local belongs to the 11:00 hour, not to 10:30.
func TestHalfHourZoneHours(t *testing.T) {
	kolkata, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip("no tz database:", err)
	}
	s := Series{Name: "logins", Quiet: 0, Noise: 1, Buckets: []Bucket{{Class: Workday, Hour: 11, Days: 20, Active: 20, Median: 5, Scale: 1, Routine: true}}}
	at := time.Date(2026, 12, 23, 11, 15, 0, 0, kolkata) // a Wednesday
	h := s.Test([]Point{{At: at, Value: 5}}, kolkata)
	if h.Explained != 1 || h.Unexplained != 0 {
		t.Fatalf("holdout %+v: 11:15 must be judged in the 11:00 hour", h)
	}
	h = s.Test([]Point{{At: at, Value: 50}}, kolkata)
	if len(h.Examples) != 1 || !h.Examples[0].At.Equal(time.Date(2026, 12, 23, 11, 0, 0, 0, kolkata)) {
		t.Fatalf("examples %+v: want the 11:00 local hour", h.Examples)
	}
	if b, ok := s.BucketAt(at, kolkata); !ok || b.Hour != 11 {
		t.Fatalf("BucketAt %+v %v", b, ok)
	}
	// Learning from UTC-aligned hourly points (10:30, 11:30 ... local)
	// keeps each in its own local hour.
	var points []Point
	start := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	for at := start; at.Before(start.AddDate(0, 0, 21)); at = at.Add(time.Hour) {
		v := 0.0
		if local := at.In(kolkata); ClassOf(local) == Workday && local.Hour() == 11 {
			v = 5
		}
		points = append(points, Point{At: at, Value: v})
	}
	learned, err := Learn("logins", points, kolkata)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range learned.Buckets {
		if b.Routine != (b.Class == Workday && b.Hour == 11) {
			t.Fatalf("bucket %+v", b)
		}
	}
}

// TestNamedTimeZoneOnly: a file must name its time zone. "Local" would be
// judged in the reader's zone, not the zone it was learned in.
func TestNamedTimeZoneOnly(t *testing.T) {
	s, _ := Learn("restarts", company(21, mondayDec1, usual), saoPaulo)
	f := File{SchemaVersion: SchemaVersion, LearnedAt: mondayDec1.AddDate(0, 0, 21), From: mondayDec1, To: mondayDec1.AddDate(0, 0, 21), Series: []Series{s}}
	for zone, ok := range map[string]bool{"UTC": true, "America/Sao_Paulo": true, "Local": false, "": false, "local": false} {
		f.TimeZone = zone
		raw := mustJSON(t, f)
		if _, err := Parse(raw); (err == nil) != ok {
			t.Errorf("timeZone %q: err %v", zone, err)
		}
		if _, err := f.Location(); (err == nil) != ok {
			t.Errorf("Location %q: err %v", zone, err)
		}
	}
	for _, loc := range []*time.Location{time.Local, time.FixedZone("", -3*3600)} {
		if _, err := Learn("restarts", company(21, mondayDec1, usual), loc); err == nil || !strings.Contains(err.Error(), "time zone") {
			t.Errorf("Learn in %q: err %v", loc, err)
		}
	}
	local, _ := time.LoadLocation("Local")
	if _, err := Learn("restarts", company(21, mondayDec1, usual), local); err == nil {
		t.Error(`Learn in LoadLocation("Local") accepted`)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
