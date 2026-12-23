package routine

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var saoPaulo = time.FixedZone("BRT", -3*3600)

// company is the shape measured on a real development cluster: on
// workdays, about two restarts between 07:00 and 08:00 as workloads scale
// up, none at other hours and none on weekends.
func company(days int, start time.Time, morning func(day int) float64) []Point {
	var points []Point
	for d := 0; d < days; d++ {
		day := start.AddDate(0, 0, d)
		for h := 0; h < 24; h++ {
			t := time.Date(day.Year(), day.Month(), day.Day(), h, 0, 0, 0, saoPaulo)
			v := 0.0
			if ClassOf(t) == Workday && h == 7 {
				v = morning(d)
			}
			points = append(points, Point{At: t, Value: v})
		}
	}
	return points
}

var mondayDec1 = time.Date(2026, 11, 30, 0, 0, 0, 0, saoPaulo) // a Monday

func usual(d int) float64 { return []float64{2, 3, 1, 2, 2, 3, 1}[d%7] }

func TestLearnsTheWorkdayMorning(t *testing.T) {
	s, err := Learn("restarts", company(21, mondayDec1, usual), saoPaulo)
	if err != nil {
		t.Fatal(err)
	}
	var routines []Bucket
	for _, b := range s.Buckets {
		if b.Routine {
			routines = append(routines, b)
		}
	}
	if len(routines) != 1 || routines[0].Class != Workday || routines[0].Hour != 7 || routines[0].Days != 15 || routines[0].Active != 15 {
		t.Fatalf("routines %+v", routines)
	}
	wed := time.Date(2026, 12, 23, 7, 30, 0, 0, saoPaulo)
	sun := time.Date(2026, 12, 27, 7, 30, 0, 0, saoPaulo)
	for _, tc := range []struct {
		at    time.Time
		value float64
		want  Fit
	}{
		{wed, 2, Within},
		{wed, 3, Within},
		{wed, 12, Above},                       // far more than the usual morning
		{wed.Add(6 * time.Hour), 3, NoRoutine}, // restarts at 13:30 are not routine
		{sun, 2, NoRoutine},                    // nor on a Sunday morning
	} {
		if got := s.Judge(tc.at, tc.value); got.Fit != tc.want {
			t.Errorf("%s value %v: %s, want %s", tc.at.Format("Mon 15:04"), tc.value, got.Fit, tc.want)
		}
	}
	if d := routines[0].Describe("restarts", saoPaulo); !strings.Contains(d, "workdays 07:00-08:00") || !strings.Contains(d, "15 of 15 days") {
		t.Fatal(d)
	}
}

// TestOneBusyDayIsNotARoutine: a burst on a single day, even a large one,
// or on a minority of days, never becomes a routine, so nobody can teach
// K8G to ignore something by doing it once.
func TestOneBusyDayIsNotARoutine(t *testing.T) {
	points := company(21, mondayDec1, func(int) float64 { return 0 })
	for _, burst := range []int{3, 10, 17} { // three of fifteen workdays at 14:00
		day := mondayDec1.AddDate(0, 0, burst)
		points = append(points, Point{At: time.Date(day.Year(), day.Month(), day.Day(), 14, 0, 0, 0, saoPaulo), Value: 500})
	}
	s, err := Learn("restarts", points, saoPaulo)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range s.Buckets {
		if b.Routine {
			t.Fatalf("a burst on a minority of days became a routine: %+v", b)
		}
	}
	// Too few days of history: nothing is learned yet.
	s, _ = Learn("restarts", company(4, mondayDec1, usual), saoPaulo)
	for _, b := range s.Buckets {
		if b.Routine {
			t.Fatalf("a routine from %d days: %+v", b.Days, b)
		}
	}
}

func TestMissedRoutineAndBadValues(t *testing.T) {
	points := company(21, mondayDec1, func(int) float64 { return 100 })
	points = append(points, Point{At: mondayDec1.Add(7 * time.Hour), Value: math.NaN()}, Point{At: mondayDec1.Add(7 * time.Hour), Value: math.Inf(1)})
	s, err := Learn("running-pods", points, saoPaulo)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Judge(time.Date(2026, 12, 23, 7, 10, 0, 0, saoPaulo), 0); got.Fit != Below {
		t.Fatalf("a morning without the usual scale-up: %s", got.Fit)
	}
	if _, err := Learn("Bad Name", points, saoPaulo); err == nil {
		t.Fatal("invalid name accepted")
	}
	if _, err := Learn("x", nil, saoPaulo); err == nil {
		t.Fatal("empty series accepted")
	}
}

func TestHoldoutOnUnseenDays(t *testing.T) {
	s, _ := Learn("restarts", company(21, mondayDec1, usual), saoPaulo)
	next := mondayDec1.AddDate(0, 0, 21)
	test := company(7, next, usual)
	test = append(test, Point{At: next.Add(2*24*time.Hour + 14*time.Hour), Value: 40}) // Wednesday 14:00 incident
	h := s.Test(test, saoPaulo)
	if h.Explained != 5 || h.Unexplained != 1 || h.Above != 0 || h.Below != 0 {
		t.Fatalf("%+v", h)
	}
	if len(h.Examples) != 1 || h.Examples[0].Value != 40 {
		t.Fatalf("examples %+v", h.Examples)
	}
}

// TestEditedFileCannotDeclareARoutine: whether a bucket is a routine is
// recomputed from its counts when a file is read, and malformed or hostile
// files are refused.
func TestEditedFileCannotDeclareARoutine(t *testing.T) {
	s, _ := Learn("restarts", company(21, mondayDec1, usual), saoPaulo)
	f := File{SchemaVersion: SchemaVersion, TimeZone: "America/Sao_Paulo", LearnedAt: mondayDec1.AddDate(0, 0, 21), From: mondayDec1, To: mondayDec1.AddDate(0, 0, 21), Series: []Series{s}}
	for i := range f.Series[0].Buckets {
		if f.Series[0].Buckets[i].Hour == 14 {
			f.Series[0].Buckets[i].Routine = true // forged
		}
	}
	raw, _ := json.Marshal(f)
	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range got.Series[0].Buckets {
		if b.Hour == 14 && b.Routine {
			t.Fatal("a forged routine survived loading")
		}
		if b.Hour == 7 && b.Class == Workday && !b.Routine {
			t.Fatal("the real routine was lost")
		}
	}
	mutate := func(m func(*File)) []byte {
		var c File
		_ = json.Unmarshal(raw, &c)
		m(&c)
		out, _ := json.Marshal(c)
		return out
	}
	hostile := map[string][]byte{
		"schema":        mutate(func(c *File) { c.SchemaVersion = "v0" }),
		"zone":          mutate(func(c *File) { c.TimeZone = "../../etc/passwd" }),
		"order":         mutate(func(c *File) { c.From, c.To = c.To, c.From }),
		"future":        mutate(func(c *File) { c.To = c.LearnedAt.Add(48 * time.Hour) }),
		"active > days": mutate(func(c *File) { c.Series[0].Buckets[0].Active = c.Series[0].Buckets[0].Days + 1 }),
		"hour":          mutate(func(c *File) { c.Series[0].Buckets[0].Hour = 24 }),
		"class":         mutate(func(c *File) { c.Series[0].Buckets[0].Class = "holiday" }),
		"scale":         mutate(func(c *File) { c.Series[0].Buckets[0].Scale = 0 }),
		"duplicate":     mutate(func(c *File) { c.Series = append(c.Series, c.Series[0]) }),
		"unknown field": []byte(strings.Replace(string(raw), `"series"`, `"exec":"x","series"`, 1)),
		"trailing":      append(append([]byte{}, raw...), []byte(`{}`)...),
	}
	for name, h := range hostile {
		if _, err := Parse(h); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "routines.json")
	if err := Save(path, f); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, f); err == nil {
		t.Fatal("an existing file was overwritten")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("a world-writable file was loaded")
	}
	link := filepath.Join(dir, "link.json")
	_ = os.Chmod(path, 0o600)
	if err := os.Symlink(path, link); err == nil {
		if _, err := Load(link); err == nil {
			t.Fatal("a symlink was loaded")
		}
	}
	if !f.Stale(f.LearnedAt.Add(MaxAge+time.Hour)) || f.Stale(f.LearnedAt.Add(time.Hour)) {
		t.Fatal("staleness")
	}
}

func FuzzParse(f *testing.F) {
	s, _ := Learn("restarts", company(14, mondayDec1, usual), saoPaulo)
	raw, _ := json.Marshal(File{SchemaVersion: SchemaVersion, TimeZone: "UTC", LearnedAt: mondayDec1.AddDate(0, 0, 14), From: mondayDec1, To: mondayDec1.AddDate(0, 0, 14), Series: []Series{s}})
	f.Add(raw)
	f.Fuzz(func(t *testing.T, raw []byte) {
		file, err := Parse(raw)
		if err != nil {
			return
		}
		for _, s := range file.Series {
			for _, b := range s.Buckets {
				if b.Routine && (b.Days < MinDays || float64(b.Active) < MinShare*float64(b.Days)) {
					t.Fatalf("routine without its evidence: %+v", b)
				}
			}
		}
	})
}
