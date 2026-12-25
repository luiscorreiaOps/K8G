package console

import (
	"math"
	"strconv"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// The SRE screen sorts its SLO table by any column, as the list screens
// do (Shift+left/right, Shift+up/down, :sort, a click on a heading); the
// SLA table follows the name and state columns, and keeps the file's
// order for the others. The default is the file's order.

// missing sorts after every value, whichever the direction asked for
// first: a row still loading or without data.
const missing = math.MaxInt / 2

// stateRank orders states worst first.
func stateRank(state string) int {
	switch state {
	case sre.StateExhausted, sre.PeriodBelow, sre.SLABreached:
		return 0
	case sre.StateAtRisk:
		return 1
	case sre.StateOK, sre.PeriodMet:
		return 2
	case "":
		return missing
	}
	return 3
}

func milli(p *float64) int {
	if p == nil {
		return missing
	}
	return int(math.Round(*p * 1000))
}

// windowHours is a window such as 30d, 12h or 2w in hours.
func windowHours(w string) int {
	if len(w) < 2 {
		return missing
	}
	n, err := strconv.Atoi(w[:len(w)-1])
	if err != nil {
		return missing
	}
	switch w[len(w)-1] {
	case 'm':
		return n / 60
	case 'h':
		return n
	case 'd':
		return n * 24
	case 'w':
		return n * 24 * 7
	}
	return missing
}

func burn1h(st sre.SLOStatus) *float64 {
	for _, b := range st.BurnRates {
		if b.Window == "1h" {
			return b.BurnRate
		}
	}
	return nil
}

// sloKey is SLO d's value in sort column col of the SRE screen.
func (s *state) sloKey(d sre.SLO, col int) sortKey {
	name := strings.ToLower(d.Name)
	switch col {
	case 1:
		return sortKey{s: name}
	case 3:
		return sortKey{n: int(math.Round(d.Objective * 1000)), s: name}
	case 7:
		return sortKey{n: windowHours(d.Window), s: name}
	}
	if s.sre.period != "" {
		var st *sre.SLOPeriodStatus
		if s.sre.byPeriod != nil {
			for i := range s.sre.byPeriod.SLOs {
				if s.sre.byPeriod.SLOs[i].Name == d.Name {
					st = &s.sre.byPeriod.SLOs[i]
				}
			}
		}
		if st == nil {
			return sortKey{n: missing, s: name}
		}
		switch col {
		case 2:
			return sortKey{n: stateRank(st.State), s: name}
		case 4:
			return sortKey{n: milli(st.AttainmentPercent), s: name}
		case 5:
			return sortKey{n: milli(st.Budget.ConsumedPercent), s: name}
		case 6:
			c := st.Coverage.Percent
			return sortKey{n: milli(&c), s: name}
		}
		return sortKey{n: missing, s: name}
	}
	st, ok := s.sloStatus(d.Name)
	if !ok {
		return sortKey{n: missing, s: name}
	}
	switch col {
	case 2:
		return sortKey{n: stateRank(st.State), s: name}
	case 4:
		return sortKey{n: milli(st.AttainmentPercent), s: name}
	case 5:
		return sortKey{n: milli(st.Budget.RemainingPercent), s: name}
	case 6:
		return sortKey{n: milli(burn1h(st)), s: name}
	}
	return sortKey{n: missing, s: name}
}

// slaKey is SLA a's value in sort column col: its name or its state;
// the other columns keep the file's order.
func (s *state) slaKey(a sre.SLA, col int) sortKey {
	switch col {
	case 1:
		return sortKey{s: strings.ToLower(a.Name)}
	case 2:
		if st, ok := s.slaStatus(a.Name); ok {
			return sortKey{n: stateRank(st.State), s: strings.ToLower(a.Name)}
		}
		return sortKey{n: missing, s: strings.ToLower(a.Name)}
	}
	return sortKey{}
}

// sreOrder is the order of n rows by key under the screen's sort; rows
// without a value stay last in either direction.
func (s *state) sreOrder(n int, key func(i, col int) sortKey) []int {
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	spec := s.sort[tabSRE]
	if spec.col == 0 {
		return idx
	}
	var have, none []int
	for _, i := range idx {
		if key(i, spec.col).n == missing {
			none = append(none, i)
		} else {
			have = append(have, i)
		}
	}
	return append(ordered(have, spec, key), none...)
}
