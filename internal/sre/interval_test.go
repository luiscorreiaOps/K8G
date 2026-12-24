package sre

import (
	"testing"
	"time"
)

func ts(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

func iv(a, b string) Interval { return Interval{ts(a), ts(b)} }

func TestIntervalAlgebra(t *testing.T) {
	a := []Interval{iv("2026-01-01T00:00:00Z", "2026-01-01T02:00:00Z"), iv("2026-01-01T01:00:00Z", "2026-01-01T03:00:00Z"), iv("2026-01-01T05:00:00Z", "2026-01-01T05:00:00Z")}
	u := Union(a)
	if len(u) != 1 || Measure(u) != 3*3600 {
		t.Fatalf("union %v", u)
	}
	b := []Interval{iv("2026-01-01T00:30:00Z", "2026-01-01T01:00:00Z"), iv("2026-01-01T02:30:00Z", "2026-01-01T04:00:00Z")}
	if got := Measure(Intersect(a, b)); got != 3600 {
		t.Fatalf("intersect %v", got)
	}
	if got := Measure(Subtract(a, b)); got != 2*3600 {
		t.Fatalf("subtract %v", got)
	}
	if got := Subtract(a, b); len(got) != 2 || !got[1].To.Equal(ts("2026-01-01T02:30:00Z")) {
		t.Fatalf("subtract pieces %v", got)
	}
	// Touching intervals merge; reversed ones are empty.
	if got := Union([]Interval{iv("2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z"), iv("2026-01-01T01:00:00Z", "2026-01-01T02:00:00Z"), iv("2026-01-01T09:00:00Z", "2026-01-01T08:00:00Z")}); len(got) != 1 {
		t.Fatalf("touching %v", got)
	}
}

func TestWallAcrossDaylightSaving(t *testing.T) {
	ny, _ := time.LoadLocation("America/New_York")
	cases := []struct {
		name      string
		y         int
		m         time.Month
		d, h, min int
		want      string
	}{
		{"plain winter", 2026, time.January, 15, 9, 0, "2026-01-15T14:00:00Z"},
		{"skipped 02:30 reads the offset before", 2026, time.March, 8, 2, 30, "2026-03-08T07:30:00Z"},
		{"repeated 01:30 is the first", 2026, time.November, 1, 1, 30, "2026-11-01T05:30:00Z"},
		{"after fall back", 2026, time.November, 1, 3, 0, "2026-11-01T08:00:00Z"},
		{"day 32 normalizes", 2026, time.January, 32, 0, 0, "2026-02-01T05:00:00Z"},
	}
	for _, c := range cases {
		if got := Wall(ny, c.y, c.m, c.d, c.h, c.min); !got.Equal(ts(c.want)) {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	sp, _ := time.LoadLocation("America/Sao_Paulo")
	if got := Wall(sp, 2026, time.December, 1, 0, 0); !got.Equal(ts("2026-12-01T03:00:00Z")) {
		t.Errorf("sao paulo %s", got)
	}
	// Sao Paulo kept DST in 2018: midnight of 2018-11-04 did not exist.
	if got := Wall(sp, 2018, time.November, 4, 0, 0); !got.Equal(ts("2018-11-04T03:00:00Z")) {
		t.Errorf("sao paulo skipped midnight %s", got)
	}
}
