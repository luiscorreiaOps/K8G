package sre

import (
	"slices"
	"time"
)

// Interval is the half-open time range [From, To). Every SLI, SLO and SLA
// figure is a measure of such ranges: windows, periods, maintenance
// windows, business hours and incident episodes.
type Interval struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// Seconds is the interval's length, 0 when it is empty or reversed.
func (iv Interval) Seconds() float64 {
	if !iv.To.After(iv.From) {
		return 0
	}
	return iv.To.Sub(iv.From).Seconds()
}

// Union sorts intervals and merges the ones that overlap or touch; empty
// and reversed intervals are dropped.
func Union(in []Interval) []Interval {
	s := make([]Interval, 0, len(in))
	for _, iv := range in {
		if iv.To.After(iv.From) {
			s = append(s, Interval{iv.From.UTC(), iv.To.UTC()})
		}
	}
	slices.SortFunc(s, func(a, b Interval) int { return a.From.Compare(b.From) })
	out := s[:0]
	for _, iv := range s {
		if n := len(out); n > 0 && !iv.From.After(out[n-1].To) {
			if iv.To.After(out[n-1].To) {
				out[n-1].To = iv.To
			}
			continue
		}
		out = append(out, iv)
	}
	return out
}

// Intersect is the part of a inside b; both are unioned first.
func Intersect(a, b []Interval) []Interval {
	a, b = Union(a), Union(b)
	var out []Interval
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		from := laterOf(a[i].From, b[j].From)
		to := earlierOf(a[i].To, b[j].To)
		if to.After(from) {
			out = append(out, Interval{from, to})
		}
		if a[i].To.Before(b[j].To) {
			i++
		} else {
			j++
		}
	}
	return out
}

// Subtract is the part of a outside b.
func Subtract(a, b []Interval) []Interval {
	a, b = Union(a), Union(b)
	var out []Interval
	for _, iv := range a {
		cur := iv.From
		for _, cut := range b {
			if !cut.To.After(cur) || !cut.From.Before(iv.To) {
				continue
			}
			if cut.From.After(cur) {
				out = append(out, Interval{cur, cut.From})
			}
			cur = laterOf(cur, cut.To)
		}
		if iv.To.After(cur) {
			out = append(out, Interval{cur, iv.To})
		}
	}
	return out
}

// Measure is the total length of the union of in, in seconds.
func Measure(in []Interval) float64 {
	var s float64
	for _, iv := range Union(in) {
		s += iv.Seconds()
	}
	return s
}

func laterOf(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func earlierOf(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// Wall is the instant of a local wall-clock time in loc. A wall time that
// a daylight-saving change skips (spring forward) or repeats (fall back)
// is read with the UTC offset in effect just before the change, the rule
// of Python's zoneinfo with fold=0 (PEP 495): a skipped 02:30 becomes
// 03:30 of the new offset, a repeated 01:30 is its first occurrence. day
// may be out of range (32, 0): it is normalized like time.Date does.
func Wall(loc *time.Location, year int, month time.Month, day, hour, minute int) time.Time {
	naive := time.Date(year, month, day, hour, minute, 0, 0, time.UTC)
	offsetAt := func(t time.Time) time.Duration {
		_, off := t.In(loc).Zone()
		return time.Duration(off) * time.Second
	}
	before := offsetAt(naive.Add(-36 * time.Hour))
	after := offsetAt(naive.Add(36 * time.Hour))
	tBefore := naive.Add(-before)
	if before == after {
		// No change nearby, or one too far to matter: check anyway.
		if offsetAt(tBefore) == before {
			return tBefore.UTC()
		}
	}
	tAfter := naive.Add(-after)
	if offsetAt(tBefore) == before || offsetAt(tAfter) != after {
		return tBefore.UTC()
	}
	return tAfter.UTC()
}
