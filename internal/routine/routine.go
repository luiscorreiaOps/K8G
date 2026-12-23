// Package routine learns a cluster's hourly routines: what a series
// usually does at each hour of a workday and of a weekend day, in the
// cluster's own time zone. A company that scales up and restarts its
// workloads every workday at 07:00 has a routine; the same restarts on a
// Sunday, or four times the usual amount at 07:00, do not fit it.
//
// Learning is deterministic and explainable: one value per day and hour,
// robust statistics (median and median absolute deviation), and a bucket
// becomes a routine only when the series is active in it on most of the
// days of the learning window, so one busy day, or someone forcing a
// pattern for a day, never makes a routine. An hour of the window without
// a value is a quiet hour (value 0): a query such as sum(...) returns
// nothing when nothing happened, and those quiet days count.
//
// Hours and days are those of a named time zone (an IANA name or UTC),
// never the machine's "Local" zone, so a file learned on one machine is
// judged in the same hours on another. A routine only explains: it never
// hides a finding, and a value far above it still counts as unusual.
package routine

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"time"
)

// Defaults of a Learner.
const (
	// MinDays is the minimum number of days of the learning window a
	// bucket must span before it can be a routine.
	MinDays = 5
	// MinShare is the share of the window's days the series must be
	// active on in a bucket for it to be a routine.
	MinShare = 0.6
	// Tolerance is how many robust deviations around the bucket's median
	// still fit the routine.
	Tolerance = 3.0
	// MaxSeries bounds a routines file.
	MaxSeries = 32
	// MaxWindowDays bounds how far back learning reads.
	MaxWindowDays = 90
)

// Day classes. Holidays are not known; a holiday is a weekday.
const (
	Workday = "workday"
	Weekend = "weekend"
)

var namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)

// Point is one observed value of a series.
type Point struct {
	At    time.Time
	Value float64
}

// Bucket is what a series does at one hour of one day class.
type Bucket struct {
	Class string `json:"class"`
	Hour  int    `json:"hour"`
	// Days is how many days of the learning window held this hour (an
	// hour without a value counts as quiet); Active is on how many of them
	// the series was above its quiet level.
	Days   int     `json:"days"`
	Active int     `json:"active"`
	Median float64 `json:"median"`
	// Scale is the robust deviation (1.4826 x MAD, at least 1.2533 x the
	// mean absolute deviation and 10% of the median) that sets how far a
	// value may stray and still fit.
	Scale   float64 `json:"scale"`
	Routine bool    `json:"routine"`
}

// Series is one learned series.
type Series struct {
	Name string `json:"name"`
	// Quiet is the series' median over every hour: its level outside any
	// routine.
	Quiet   float64  `json:"quiet"`
	Noise   float64  `json:"noise"`
	Buckets []Bucket `json:"buckets"`
	// Explains lists finding rule prefixes (e.g. behavior.restart) this
	// series' routines give context to: a finding of one of them during a
	// routine hour is marked as such, never hidden or lowered.
	Explains []string `json:"explains,omitempty"`
}

// MaxExplains bounds Series.Explains.
const MaxExplains = 8

// ExplainsPattern is the shape of one Series.Explains prefix.
var ExplainsPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.:-]{1,95}$`)

// BucketAt is the bucket covering t, if learned.
func (s Series) BucketAt(t time.Time, loc *time.Location) (Bucket, bool) {
	local := t.In(loc)
	class := ClassOf(local)
	for _, b := range s.Buckets {
		if b.Class == class && b.Hour == local.Hour() {
			return b, true
		}
	}
	return Bucket{}, false
}

// Learn builds a Series from points over the window they span, from the
// first point's hour to the end of the last one's. Prefer LearnWindow when
// the window queried is known: quiet days at its edges have no point to
// show them.
func Learn(name string, points []Point, loc *time.Location) (Series, error) {
	from, to := span(points)
	return LearnWindow(name, points, loc, from, to)
}

// LearnWindow builds a Series from the points in [from, to). Each (local
// day, hour) keeps its highest value, so one value counts per day, and
// every hour of the window without a value is quiet (0). loc must be a
// named location (an IANA name or UTC, as time.LoadLocation returns it);
// time.Local is refused, since its hours depend on the machine that reads
// the result. The window is at most MaxWindowDays (plus a day of slack).
func LearnWindow(name string, points []Point, loc *time.Location, from, to time.Time) (Series, error) {
	if !namePattern.MatchString(name) {
		return Series{}, fmt.Errorf("series name %q must be 1-64 lowercase letters, digits, '.', '_' or '-'", name)
	}
	if err := checkLocation(loc); err != nil {
		return Series{}, err
	}
	if !from.Before(to) || to.Sub(from) > maxWindow {
		return Series{}, fmt.Errorf("series %s: the learning window must be non-empty and at most %d days", name, MaxWindowDays)
	}
	slots, seen := hourSlots(points, loc, from, to)
	if seen == 0 {
		return Series{}, fmt.Errorf("series %s has no values", name)
	}
	type key struct {
		class string
		hour  int
	}
	daily := map[key][]float64{}
	all := make([]float64, 0, len(slots))
	for _, sl := range slots {
		k := key{ClassOf(sl.start), sl.start.Hour()}
		daily[k] = append(daily[k], sl.value)
		all = append(all, sl.value)
	}
	s := Series{Name: name}
	s.Quiet, s.Noise = robust(all)
	// A nearly flat series (health checks only) has almost no deviation;
	// a change of less than a fifth of its level is not activity.
	s.Noise = math.Max(s.Noise, 0.2*math.Abs(s.Quiet))
	for _, class := range []string{Workday, Weekend} {
		for hour := 0; hour < 24; hour++ {
			values := daily[key{class, hour}]
			if len(values) == 0 {
				continue
			}
			b := Bucket{Class: class, Hour: hour, Days: len(values)}
			for _, v := range values {
				if v > s.Quiet+s.Noise {
					b.Active++
				}
			}
			b.Median, b.Scale = robust(values)
			b.Scale = math.Max(b.Scale, math.Max(1.2533*meanDeviation(values, b.Median), 0.1*math.Abs(b.Median)))
			b.Routine = b.Days >= MinDays && float64(b.Active) >= MinShare*float64(b.Days)
			s.Buckets = append(s.Buckets, b)
		}
	}
	return s, nil
}

// maxWindow bounds a learning or test window: MaxWindowDays and a day of
// slack for the hour a window may start or end inside of.
const maxWindow = (MaxWindowDays + 1) * 24 * time.Hour

// checkLocation refuses a missing location and the machine's local one.
func checkLocation(loc *time.Location) error {
	if loc == nil || loc == time.Local || loc.String() == "" || loc.String() == "Local" {
		return errors.New("a named time zone (an IANA name such as America/Sao_Paulo, or UTC) is required, not the machine's local zone")
	}
	return nil
}

// span is the window the points cover: from the first point to an hour
// after the last one. Without a finite point it is empty.
func span(points []Point) (from, to time.Time) {
	for _, p := range points {
		if !finite(p.Value) {
			continue
		}
		if from.IsZero() || p.At.Before(from) {
			from = p.At
		}
		if to.IsZero() || p.At.After(to) {
			to = p.At
		}
	}
	if from.IsZero() {
		return from, from
	}
	return from, to.Add(time.Hour)
}

// slot is one local hour of a window and the highest value seen in it.
type slot struct {
	start time.Time
	value float64
}

// hourSlots lists, in order, every local hour of loc that overlaps [from,
// to), with the highest finite value of the points in [from, to) that fall
// in it, or 0 when none does. An hour is built from its local date and
// clock (never by truncating an instant, which is wrong in zones half an
// hour off UTC); an hour a DST change skips is left out, and one it
// repeats is a single slot. seen counts the points used. The window is
// cut to maxWindow.
func hourSlots(points []Point, loc *time.Location, from, to time.Time) (slots []slot, seen int) {
	if to.Sub(from) > maxWindow {
		to = from.Add(maxWindow)
	}
	type dayHour struct {
		y    int
		m    time.Month
		d, h int
	}
	highest := map[dayHour]float64{}
	for _, p := range points {
		if !finite(p.Value) || p.At.Before(from) || !p.At.Before(to) {
			continue
		}
		t := p.At.In(loc)
		k := dayHour{t.Year(), t.Month(), t.Day(), t.Hour()}
		if v, ok := highest[k]; !ok || p.Value > v {
			highest[k] = p.Value
		}
		seen++
	}
	if !from.Before(to) {
		return nil, seen
	}
	first := from.In(loc)
	for i := 0; ; i++ {
		// The day's first instant; a skipped midnight moves it forward
		// within the same date.
		day := time.Date(first.Year(), first.Month(), first.Day()+i, 0, 0, 0, 0, loc)
		if !day.Before(to) {
			break
		}
		y, m, d := day.Date()
		for h := 0; h < 24; h++ {
			start := time.Date(y, m, d, h, 0, 0, 0, loc)
			if start.Hour() != h || start.Day() != d {
				continue // skipped by a DST change
			}
			if !start.Before(to) || !start.Add(time.Hour).After(from) {
				continue
			}
			slots = append(slots, slot{start, highest[dayHour{y, m, d, h}]})
		}
	}
	return slots, seen
}

// robust returns the median and 1.4826 x MAD of values, with a small floor
// so a perfectly flat series still has a scale.
func robust(values []float64) (median, scale float64) {
	median = medianOf(values)
	dev := make([]float64, len(values))
	for i, v := range values {
		dev[i] = math.Abs(v - median)
	}
	scale = 1.4826 * medianOf(dev)
	if scale < 1e-9 {
		scale = 1e-9
	}
	return median, scale
}

// meanDeviation is the mean absolute deviation from median. Scaled by
// 1.2533 it estimates the standard deviation, and unlike the median
// deviation it does not collapse to zero when most days bring the same
// small count (2 restarts on most mornings, 1 or 3 on others).
func meanDeviation(values []float64, median float64) float64 {
	sum := 0.0
	for _, v := range values {
		sum += math.Abs(v - median)
	}
	return sum / float64(len(values))
}

func medianOf(values []float64) float64 {
	v := append([]float64(nil), values...)
	sort.Float64s(v)
	n := len(v)
	if n%2 == 1 {
		return v[n/2]
	}
	return (v[n/2-1] + v[n/2]) / 2
}

// ClassOf is the day class of t in its own location.
func ClassOf(t time.Time) string {
	if wd := t.Weekday(); wd == time.Saturday || wd == time.Sunday {
		return Weekend
	}
	return Workday
}

// Fit says how one value relates to the routine of its hour.
type Fit string

const (
	// NoRoutine: the hour has no routine; the caller's own judgement
	// stands.
	NoRoutine Fit = "no-routine"
	// Within: the value is what this hour usually brings.
	Within Fit = "within-routine"
	// Above: the value is far above the routine; it stays unusual.
	Above Fit = "above-routine"
	// Below: the routine did not happen (for example the usual scale-up
	// was missing).
	Below Fit = "below-routine"
)

// Verdict is the routine's view of one value.
type Verdict struct {
	Fit    Fit
	Bucket Bucket
}

// Judge places value, observed at t (in the routine's time zone), against
// the series' routine for that hour.
func (s Series) Judge(t time.Time, value float64) Verdict {
	class, hour := ClassOf(t), t.Hour()
	for _, b := range s.Buckets {
		if b.Class != class || b.Hour != hour {
			continue
		}
		if !b.Routine {
			return Verdict{Fit: NoRoutine, Bucket: b}
		}
		switch {
		case value > b.Median+Tolerance*b.Scale:
			return Verdict{Fit: Above, Bucket: b}
		case value < b.Median-Tolerance*b.Scale:
			return Verdict{Fit: Below, Bucket: b}
		}
		return Verdict{Fit: Within, Bucket: b}
	}
	return Verdict{Fit: NoRoutine}
}

// Describe is a one-line, human description of a routine bucket.
func (b Bucket) Describe(series string, loc *time.Location) string {
	days := "workdays"
	if b.Class == Weekend {
		days = "weekend days"
	}
	return fmt.Sprintf("%s %02d:00-%02d:00 (%s): %s is usually %s, active on %d of %d days", days, b.Hour, (b.Hour+1)%24, loc, series, trim(b.Median), b.Active, b.Days)
}

func trim(v float64) string {
	if v == math.Trunc(v) && math.Abs(v) < 1e15 {
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%.2f", v)
}
