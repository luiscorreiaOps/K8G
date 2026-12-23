package routine

import "time"

// Example is one test hour worth showing.
type Example struct {
	At    time.Time `json:"at"`
	Value float64   `json:"value"`
	Fit   Fit       `json:"fit"`
}

// Holdout is how a learned series judges hours it was not learned from.
type Holdout struct {
	Series string `json:"series"`
	// Hours is how many test hours the window held (an hour without a
	// value is quiet); Active how many were above the series' quiet level.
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

// Test judges test points against s over the window they span, from the
// first point's hour to the end of the last one's. Prefer TestWindow when
// the window queried is known.
func (s Series) Test(test []Point, loc *time.Location) Holdout {
	from, to := span(test)
	return s.TestWindow(test, loc, from, to)
}

// TestWindow judges the local hours of [from, to) against s, each by the
// highest of its test points, or as quiet (0) when it has none, so a
// routine that did not happen and left no value still counts as Below.
// The window is cut to MaxWindowDays (plus a day of slack), and loc must
// be a named location, as for LearnWindow: with another nothing is judged.
func (s Series) TestWindow(test []Point, loc *time.Location, from, to time.Time) Holdout {
	h := Holdout{Series: s.Name}
	if checkLocation(loc) != nil {
		return h
	}
	slots, _ := hourSlots(test, loc, from, to)
	for _, sl := range slots {
		t, v := sl.start, sl.value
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
