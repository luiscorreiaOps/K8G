// Package routine learns a cluster's hourly routines: what a series
// usually does at each hour of a workday and of a weekend day, in the
// cluster's own time zone. A company that scales up and restarts its
// workloads every workday at 07:00 has a routine; the same restarts on a
// Sunday, or four times the usual amount at 07:00, do not fit it.
//
// Learning is deterministic and explainable: one value per day and hour,
// robust statistics (median and median absolute deviation), and a bucket
// becomes a routine only when the series is active in it on most of the
// distinct days observed, so one busy day, or someone forcing a pattern
// for a day, never makes a routine. A routine only explains: it never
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
	// MinDays is the minimum number of distinct days a bucket must be
	// observed on before it can be a routine.
	MinDays = 5
	// MinShare is the share of observed days the series must be active on
	// in a bucket for it to be a routine.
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
	// Days is how many distinct days had a value in this bucket; Active is
	// on how many of them the series was above its quiet level.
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
}

// Learn builds a Series from points. Each (local day, hour) keeps its
// highest value, so one value counts per day.
func Learn(name string, points []Point, loc *time.Location) (Series, error) {
	if !namePattern.MatchString(name) {
		return Series{}, fmt.Errorf("series name %q must be 1-64 lowercase letters, digits, '.', '_' or '-'", name)
	}
	if loc == nil {
		return Series{}, errors.New("time zone is required")
	}
	type key struct {
		class string
		hour  int
	}
	daily := map[key]map[string]float64{}
	var all []float64
	for _, p := range points {
		if math.IsNaN(p.Value) || math.IsInf(p.Value, 0) {
			continue
		}
		t := p.At.In(loc)
		k := key{ClassOf(t), t.Hour()}
		if daily[k] == nil {
			daily[k] = map[string]float64{}
		}
		day := t.Format("2006-01-02")
		if v, ok := daily[k][day]; !ok || p.Value > v {
			daily[k][day] = p.Value
		}
	}
	for _, days := range daily {
		for _, v := range days {
			all = append(all, v)
		}
	}
	if len(all) == 0 {
		return Series{}, fmt.Errorf("series %s has no values", name)
	}
	s := Series{Name: name}
	s.Quiet, s.Noise = robust(all)
	// A nearly flat series (health checks only) has almost no deviation;
	// a change of less than a fifth of its level is not activity.
	s.Noise = math.Max(s.Noise, 0.2*math.Abs(s.Quiet))
	for _, class := range []string{Workday, Weekend} {
		for hour := 0; hour < 24; hour++ {
			days := daily[key{class, hour}]
			if len(days) == 0 {
				continue
			}
			values := make([]float64, 0, len(days))
			b := Bucket{Class: class, Hour: hour, Days: len(days)}
			for _, v := range days {
				values = append(values, v)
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
