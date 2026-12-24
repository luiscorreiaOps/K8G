package sre

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CaseSchemaVersion identifies the JSON form of Case ('k8g cases show -o
// json'). Fields are only added within a version.
const CaseSchemaVersion = "k8g.case/v1alpha1"

// Event kinds of the case log.
const (
	// Observed by K8G's detection (Upsert):
	KindDetected  = "detected"  // a new incident; starts an episode
	KindRecovered = "recovered" // an open incident no longer observed
	// KindReopened is observed (a resolved incident seen again) or human
	// (a person reopens a resolved case); both start an episode.
	KindReopened = "reopened"
	// Human only:
	KindAcknowledged = "acknowledged"
	KindMitigated    = "mitigated"
	KindResolved     = "resolved"
	KindAssigned     = "assigned"
	KindNoted        = "noted"
)

// Origins of an event. The store sets the origin, never a flag: Upsert
// writes observed events, the human write path human ones.
const (
	OriginObserved = "observed"
	OriginHuman    = "human"
)

// ActorK8G is the actor of every observed event.
const ActorK8G = "k8g"

// Case statuses.
const (
	StatusOpen         = "open"
	StatusAcknowledged = "acknowledged"
	StatusMitigated    = "mitigated"
	StatusResolved     = "resolved"
)

// KnownKind reports whether kind is an event kind of this version.
func KnownKind(kind string) bool {
	switch kind {
	case KindDetected, KindRecovered, KindReopened, KindAcknowledged, KindMitigated, KindResolved, KindAssigned, KindNoted:
		return true
	}
	return false
}

// Event is one entry of a case's log, as stored. Text fields are cleaned
// when written and again when read.
type Event struct {
	Seq        int64     `json:"seq"`
	IncidentID string    `json:"incidentID"`
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`
	Origin     string    `json:"origin"`
	// Actor is "k8g" for observed events and the person (--actor,
	// K8G_ACTOR or the operating-system user) for human ones. RecordedBy is
	// the identity of the process that wrote the row, whatever actor was
	// claimed: "os:<user>" on a workstation, "k8s:pod/<ns>/<pod>" in a
	// cluster.
	Actor      string `json:"actor"`
	RecordedBy string `json:"recordedBy"`
	Owner      string `json:"owner,omitempty"`
	Note       string `json:"note,omitempty"`
	// StillObserved is set on a resolve declared while K8G still observed
	// the incident open (--still-observed).
	StillObserved bool `json:"stillObserved,omitempty"`
	// Onset is the earliest evidence timestamp of the episode an observed
	// detected or reopened event starts (see Onset).
	Onset     *time.Time `json:"onset,omitempty"`
	Cluster   string     `json:"cluster,omitempty"`
	Namespace string     `json:"namespace,omitempty"`
	// Resource is the incident's root resource, "Kind/name".
	Resource string `json:"resource,omitempty"`
}

// Observed reports whether K8G's detection recorded e.
func (e Event) Observed() bool { return e.Origin == OriginObserved }

// ObservedState is the detection lifecycle of the incident row, when it
// still exists.
type ObservedState struct {
	Lifecycle  string     `json:"lifecycle"`
	FirstSeen  time.Time  `json:"firstSeen"`
	LastSeen   time.Time  `json:"lastSeen"`
	ResolvedAt *time.Time `json:"resolvedAt,omitempty"`
	// Severity is the incident row's current severity (critical, warning
	// or info), for SLO scopes and SLA response targets.
	Severity string `json:"severity,omitempty"`
}

// Episode is one period of a case: from detected or reopened to the next
// of them. An episode whose start predates case tracking (events of an
// incident stored before it) has StartedBy "untracked" and no DetectedAt.
type Episode struct {
	Number    int       `json:"number"`
	StartedBy string    `json:"startedBy"`
	StartedAt time.Time `json:"startedAt"`
	// DetectedAt is the start: the detected or reopened event's time.
	DetectedAt     *time.Time `json:"detectedAt,omitempty"`
	Onset          *time.Time `json:"onset,omitempty"`
	AcknowledgedAt *time.Time `json:"acknowledgedAt,omitempty"`
	MitigatedAt    *time.Time `json:"mitigatedAt,omitempty"`
	ResolvedAt     *time.Time `json:"resolvedAt,omitempty"`
	RecoveredAt    *time.Time `json:"recoveredAt,omitempty"`
	// FirstResponseAt is the first acknowledged, mitigated or resolved.
	FirstResponseAt *time.Time `json:"firstResponseAt,omitempty"`
	// EndedAt is the first of ResolvedAt and RecoveredAt.
	EndedAt *time.Time `json:"endedAt,omitempty"`
	// Status is the case status at the end of the episode (now, for the
	// last one).
	Status        string        `json:"status"`
	StillObserved bool          `json:"resolvedWhileObserved,omitempty"`
	Times         ResponseTimes `json:"responseTimes"`
}

// ResponseTimes are an episode's own samples of the metrics, in seconds;
// a missing timestamp (or one before the start) leaves its field out.
type ResponseTimes struct {
	DetectSeconds      *float64 `json:"detectSeconds,omitempty"`
	AcknowledgeSeconds *float64 `json:"acknowledgeSeconds,omitempty"`
	MitigateSeconds    *float64 `json:"mitigateSeconds,omitempty"`
	ResolveSeconds     *float64 `json:"resolveSeconds,omitempty"`
	RecoverSeconds     *float64 `json:"recoverSeconds,omitempty"`
}

// Case is an incident's folded case: its current status and owner, its
// episodes and its full timeline of observed and human events in log
// order. It is the stable JSON of 'k8g cases show -o json'.
type Case struct {
	SchemaVersion string         `json:"schemaVersion"`
	IncidentID    string         `json:"incidentID"`
	Status        string         `json:"status"`
	Owner         string         `json:"owner,omitempty"`
	Cluster       string         `json:"cluster,omitempty"`
	Namespace     string         `json:"namespace,omitempty"`
	Resource      string         `json:"resource,omitempty"`
	Observed      *ObservedState `json:"observed,omitempty"`
	Episodes      []Episode      `json:"episodes"`
	Timeline      []Event        `json:"timeline"`
	// Truncated says older events were not read (see the store's bound);
	// the first episode may then be partial.
	Truncated bool `json:"truncated,omitempty"`
	// Ignored counts events of a kind this version does not know.
	Ignored int `json:"ignoredEvents,omitempty"`
}

// Current returns the last episode, if any.
func (c Case) Current() (Episode, bool) {
	if len(c.Episodes) == 0 {
		return Episode{}, false
	}
	return c.Episodes[len(c.Episodes)-1], true
}

// Fold builds the case of incidentID from its events, in log (Seq) order.
// A case with no event is open with no episode.
func Fold(incidentID string, events []Event) Case {
	c := Case{SchemaVersion: CaseSchemaVersion, IncidentID: incidentID, Status: StatusOpen, Episodes: []Episode{}, Timeline: []Event{}}
	var ep *Episode
	start := func(e Event, by string) {
		c.Episodes = append(c.Episodes, Episode{Number: len(c.Episodes) + 1, StartedBy: by, StartedAt: e.At})
		ep = &c.Episodes[len(c.Episodes)-1]
		if by != "untracked" {
			ep.DetectedAt = ptr(e.At)
			ep.Onset = e.Onset
		}
		c.Status = StatusOpen
	}
	first := func(dst **time.Time, t time.Time) {
		if *dst == nil {
			*dst = ptr(t)
		}
	}
	for _, e := range events {
		if !KnownKind(e.Kind) {
			c.Ignored++
			continue
		}
		c.Timeline = append(c.Timeline, e)
		if e.Cluster != "" || e.Resource != "" {
			c.Cluster, c.Namespace, c.Resource = e.Cluster, e.Namespace, e.Resource
		}
		switch e.Kind {
		case KindDetected:
			start(e, KindDetected)
			continue
		case KindReopened:
			by := KindReopened
			if !e.Observed() {
				by = "reopened-by-person"
			}
			start(e, by)
			continue
		case KindAssigned:
			c.Owner = e.Owner
			continue
		case KindNoted:
			continue
		}
		if ep == nil {
			start(e, "untracked")
		}
		switch e.Kind {
		case KindRecovered:
			first(&ep.RecoveredAt, e.At)
		case KindAcknowledged:
			first(&ep.AcknowledgedAt, e.At)
			first(&ep.FirstResponseAt, e.At)
			c.Status = StatusAcknowledged
		case KindMitigated:
			first(&ep.MitigatedAt, e.At)
			first(&ep.FirstResponseAt, e.At)
			c.Status = StatusMitigated
		case KindResolved:
			first(&ep.ResolvedAt, e.At)
			first(&ep.FirstResponseAt, e.At)
			ep.StillObserved = ep.StillObserved || e.StillObserved
			c.Status = StatusResolved
		}
		ep.Status = c.Status
	}
	for i := range c.Episodes {
		finishEpisode(&c.Episodes[i])
	}
	if n := len(c.Episodes); n > 0 {
		c.Episodes[n-1].Status = c.Status
	}
	return c
}

// finishEpisode sets the episode's end and its response times.
func finishEpisode(ep *Episode) {
	if ep.Status == "" {
		ep.Status = StatusOpen
	}
	switch {
	case ep.ResolvedAt != nil && ep.RecoveredAt != nil:
		ep.EndedAt = ptr(minTime(*ep.ResolvedAt, *ep.RecoveredAt))
	case ep.ResolvedAt != nil:
		ep.EndedAt = ptr(*ep.ResolvedAt)
	case ep.RecoveredAt != nil:
		ep.EndedAt = ptr(*ep.RecoveredAt)
	}
	sec := func(m Metric) *float64 {
		if d, ok := ep.Duration(m); ok {
			s := d.Seconds()
			return &s
		}
		return nil
	}
	ep.Times = ResponseTimes{DetectSeconds: sec(MTTD), AcknowledgeSeconds: sec(MTTA), MitigateSeconds: sec(MTTM), ResolveSeconds: sec(MTTR), RecoverSeconds: sec(TimeToRecover)}
}

// Duration is the episode's sample of metric m (MTBF has none: it spans
// two episodes). ok is false when a timestamp is missing or the result
// would be negative (clocks of different machines disagreeing).
func (ep Episode) Duration(m Metric) (d time.Duration, ok bool) {
	var from, to *time.Time
	switch m {
	case MTTD:
		from, to = ep.Onset, ep.DetectedAt
	case MTTA:
		from, to = ep.DetectedAt, ep.FirstResponseAt
	case MTTM:
		from, to = ep.DetectedAt, ep.MitigatedAt
	case MTTR:
		from, to = ep.DetectedAt, ep.ResolvedAt
	case TimeToRecover:
		from, to = ep.DetectedAt, ep.RecoveredAt
	default:
		return 0, false
	}
	if from == nil || to == nil || to.Before(*from) {
		return 0, false
	}
	return to.Sub(*from), true
}

// Commands are the words of the human actions, in help order.
var Commands = []string{"ack", "mitigate", "resolve", "reopen", "assign", "note"}

// commandKinds maps a command to the event kind it records.
var commandKinds = map[string]string{"ack": KindAcknowledged, "mitigate": KindMitigated, "resolve": KindResolved, "reopen": KindReopened, "assign": KindAssigned, "note": KindNoted}

// KindOf returns the event kind a command records, matched without regard
// to case.
func KindOf(command string) (string, bool) {
	k, ok := commandKinds[strings.ToLower(strings.TrimSpace(command))]
	return k, ok
}

// Allowed lists the commands a person may run on a case in status.
func Allowed(status string) []string {
	switch status {
	case StatusOpen:
		return []string{"ack", "mitigate", "resolve", "assign", "note"}
	case StatusAcknowledged:
		return []string{"mitigate", "resolve", "assign", "note"}
	case StatusMitigated:
		return []string{"resolve", "assign", "note"}
	case StatusResolved:
		return []string{"reopen", "assign", "note"}
	}
	return []string{"assign", "note"}
}

// Action is a person's request to change a case.
type Action struct {
	Command string
	Actor   string
	Owner   string
	Note    string
	// StillObserved declares a resolve while K8G still observes the
	// incident open.
	StillObserved bool
	At            time.Time
}

// ErrInvalid wraps a request that is malformed whatever the case status
// (missing note, bad actor or owner).
var ErrInvalid = errors.New("invalid case action")

// RefusedError is a valid action the case status does not allow now.
type RefusedError struct {
	Command string
	Status  string
	Reason  string
	Allowed []string
}

func (e *RefusedError) Error() string {
	msg := fmt.Sprintf("cannot %s: the case is %s", e.Command, e.Status)
	if e.Reason != "" {
		msg += "; " + e.Reason
	}
	return msg + "; allowed now: " + strings.Join(e.Allowed, ", ")
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Decide is the only gate for human case changes: it checks a against the
// case and the incident's detection lifecycle (observedOpen: K8G still
// observes it open) and returns the event to record, with its text
// cleaned. Seq, RecordedBy, scope and Origin are set by the store.
func Decide(c Case, observedOpen bool, a Action) (Event, error) {
	command := strings.ToLower(strings.TrimSpace(a.Command))
	kind, ok := commandKinds[command]
	if !ok {
		return Event{}, invalid("unknown case command %q", CleanIdentity(a.Command))
	}
	if err := ValidateIdentity("actor", a.Actor); err != nil {
		return Event{}, invalid("%v", err)
	}
	if a.At.IsZero() {
		return Event{}, invalid("the action has no time")
	}
	e := Event{IncidentID: c.IncidentID, At: a.At.UTC(), Kind: kind, Origin: OriginHuman, Actor: a.Actor, Note: CleanNote(a.Note)}
	refuse := func(reason string) error {
		return &RefusedError{Command: command, Status: c.Status, Reason: reason, Allowed: Allowed(c.Status)}
	}
	switch kind {
	case KindAcknowledged:
		if c.Status != StatusOpen {
			return Event{}, refuse("only an open case can be acknowledged")
		}
	case KindMitigated:
		if c.Status != StatusOpen && c.Status != StatusAcknowledged {
			return Event{}, refuse("only an open or acknowledged case can be mitigated")
		}
	case KindResolved:
		if c.Status == StatusResolved {
			return Event{}, refuse("it is already resolved")
		}
		if e.Note == "" {
			return Event{}, invalid("resolve requires --note, a resolution summary")
		}
		if observedOpen && !a.StillObserved {
			return Event{}, refuse("K8G still observes this incident open; pass --still-observed to declare it resolved anyway")
		}
		e.StillObserved = observedOpen
	case KindReopened:
		if c.Status != StatusResolved {
			return Event{}, refuse("only a resolved case can be reopened")
		}
	case KindAssigned:
		if err := ValidateIdentity("owner", a.Owner); err != nil {
			return Event{}, invalid("%v", err)
		}
		e.Owner = a.Owner
	case KindNoted:
		if e.Note == "" {
			return Event{}, invalid("note requires --text")
		}
	}
	return e, nil
}

// CaseReader is what LoadCase reads: internal/incidentstore implements it.
type CaseReader interface {
	// CaseEvents returns the incident's events in log order, the newest
	// ones when there are more than the store's bound (truncated true).
	CaseEvents(ctx context.Context, incidentID string) (events []Event, truncated bool, err error)
	// ObservedState returns the incident row's lifecycle, or nil when the
	// row no longer exists.
	ObservedState(ctx context.Context, incidentID string) (*ObservedState, error)
}

// ErrNoCase is returned by LoadCase for an incident with neither a row nor
// a case event.
var ErrNoCase = errors.New("no incident or case with this ID")

// LoadCase reads and folds one case: the entry point for the CLI, the
// console and AI questions.
func LoadCase(ctx context.Context, r CaseReader, incidentID string) (Case, error) {
	if err := ValidIncidentID(incidentID); err != nil {
		return Case{}, err
	}
	events, truncated, err := r.CaseEvents(ctx, incidentID)
	if err != nil {
		return Case{}, err
	}
	obs, err := r.ObservedState(ctx, incidentID)
	if err != nil {
		return Case{}, err
	}
	if obs == nil && len(events) == 0 {
		return Case{}, ErrNoCase
	}
	c := Fold(incidentID, events)
	c.Observed, c.Truncated = obs, truncated
	return c, nil
}

func ptr(t time.Time) *time.Time { t = t.UTC(); return &t }

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// Statuses are the case statuses, in lifecycle order.
var Statuses = []string{StatusOpen, StatusAcknowledged, StatusMitigated, StatusResolved}

// ValidStatus reports whether s is a case status.
func ValidStatus(s string) bool {
	for _, v := range Statuses {
		if s == v {
			return true
		}
	}
	return false
}

// Matches reports whether c has status and owner; "" matches any.
func (c Case) Matches(status, owner string) bool {
	return (status == "" || c.Status == status) && (owner == "" || c.Owner == owner)
}
