package sre

import (
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// IncidentData is the data of an incident SLI over fetch, from cases read
// at now: every episode of a matching case is bad from its start (detected,
// or its onset with start: onset) to its end (the first of resolved and
// recovered), or to now while it is still open. Episodes are unioned, so
// two incidents open at once count once. Watched time runs from
// watchedSince to now.
func IncidentData(sli IncidentSLI, cases []Case, truncated bool, fetch Interval, now time.Time) SLIData {
	now = now.UTC()
	d := SLIData{Kind: SLIIncidents, Step: time.Minute, Start: fetch.From}
	d.Quality.Truncated = truncated
	since, _ := time.Parse(time.RFC3339, sli.WatchedSince)
	watchEnd := earlierOf(fetch.To, now)
	if w := (Interval{laterOf(fetch.From, since), watchEnd}); w.To.After(w.From) {
		d.Watched = []Interval{w}
	}
	clusters := map[string]bool{}
	var bad []Interval
	for _, c := range cases {
		if !sli.Matches(c) {
			continue
		}
		if sli.MinSeverity != "" {
			if c.Observed == nil || c.Observed.Severity == "" {
				d.Quality.UnknownSeverity++
				continue
			}
			if domain.SeverityRank(c.Observed.Severity) > domain.SeverityRank(sli.MinSeverity) {
				continue
			}
		}
		d.Quality.Cases++
		clusters[c.Cluster] = true
		for _, ep := range c.Episodes {
			iv, ok := EpisodeSpan(ep, sli.Start == "onset", now)
			if !ok {
				d.Quality.SkippedEpisodes++
				continue
			}
			bad = append(bad, iv)
		}
	}
	d.Quality.Clusters = len(clusters)
	d.Bad = Union(bad)
	return d
}

// EpisodeSpan is the time an episode was open: from its start (detected,
// or onset when fromOnset and it is earlier) to its end, or now while it
// is open; times after now are cut at now. ok is false when it ends
// before it starts.
func EpisodeSpan(ep Episode, fromOnset bool, now time.Time) (Interval, bool) {
	start := ep.StartedAt
	if ep.DetectedAt != nil {
		start = *ep.DetectedAt
	}
	if fromOnset && ep.Onset != nil && ep.Onset.Before(start) {
		start = *ep.Onset
	}
	end := now
	if ep.EndedAt != nil && ep.EndedAt.Before(now) {
		end = *ep.EndedAt
	}
	if start.After(now) {
		return Interval{}, false
	}
	if end.Before(start) {
		return Interval{}, false
	}
	return Interval{start.UTC(), end.UTC()}, true
}

// Matches reports whether case c is in the SLI's scope.
func (sli IncidentSLI) Matches(c Case) bool {
	if sli.Cluster != "" && c.Cluster != sli.Cluster {
		return false
	}
	if sli.Namespace != "" && c.Namespace != sli.Namespace {
		return false
	}
	if sli.Resource != "" {
		k, n, _ := strings.Cut(sli.Resource, "/")
		ck, cn, _ := strings.Cut(c.Resource, "/")
		if !strings.EqualFold(k, ck) || n != cn {
			return false
		}
	}
	return true
}
