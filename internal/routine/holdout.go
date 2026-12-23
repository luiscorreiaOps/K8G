package routine

import (
	"sort"
	"time"
)

// Example is one test hour worth showing.
type Example struct {
	At    time.Time `json:"at"`
	Value float64   `json:"value"`
	Fit   Fit       `json:"fit"`
}

// Holdout is how a learned series judges hours it was not learned from.
type Holdout struct {
	Series string `json:"series"`
	// Hours is how many test hours had a value; Active how many were above
	// the series' quiet level.
	Hours  int `json:"hours"`
	Active int `json:"active"`
	// Explained active hours fit a routine; Above ones exceed it;
	// Unexplained ones have no routine at their hour. Below counts
	// routine hours where the routine did not happen.
	Explained   int       `json:"explained"`
	Above       int       `json:"above"`
	Unexplained int       `json:"unexplained"`
	Below       int       `json:"below"`
	Examples    []Example `json:"examples,omitempty"`
}

// maxExamples bounds Holdout.Examples.
const maxExamples = 12

// Test judges test points (one value per local day and hour, the highest)
// against s.
func (s Series) Test(test []Point, loc *time.Location) Holdout {
	h := Holdout{Series: s.Name}
	hourly := map[time.Time]float64{}
	for _, p := range test {
		t := p.At.In(loc).Truncate(time.Hour)
		if v, ok := hourly[t]; !ok || p.Value > v {
			hourly[t] = p.Value
		}
	}
	times := make([]time.Time, 0, len(hourly))
	for t := range hourly {
		times = append(times, t)
	}
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	for _, t := range times {
		v := hourly[t]
		h.Hours++
		verdict := s.Judge(t, v)
		active := v > s.Quiet+s.Noise
		if active {
			h.Active++
		}
		notable := false
		switch {
		case verdict.Fit == Above:
			h.Above++
			notable = true
		case verdict.Fit == Below:
			h.Below++
			notable = true
		case active && verdict.Fit == Within:
			h.Explained++
		case active:
			h.Unexplained++
			notable = true
		}
		if notable && len(h.Examples) < maxExamples {
			h.Examples = append(h.Examples, Example{At: t, Value: v, Fit: verdict.Fit})
		}
	}
	return h
}
