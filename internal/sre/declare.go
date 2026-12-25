package sre

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"sigs.k8s.io/yaml"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// DeclarationsVersion is the apiVersion of a declarations file
// (--sre-file). Fields are only added within a version.
const DeclarationsVersion = "k8g.sre/v1alpha1"

// Bounds of the declarations. Evaluations run four at a time whatever
// the count, so a larger file takes longer, never more at once.
const (
	MaxDeclarationBytes = 4 << 20
	MaxSLOs             = 500
	MaxSLAs             = 500
	MaxQueryBytes       = 2000
	MaxDescriptionRunes = 200
	// MaxPoints bounds the steps one SLI read spans (window or period
	// divided by step), whatever the window.
	MaxPoints = 30000
	// MaxRollingDays bounds a rolling window.
	MaxRollingDays = 90
	// MaxObjective is the strictest objective accepted, in percent: 100
	// leaves no error budget, so budgets and burn rates are undefined.
	MaxObjective = 99.999
	// MinObjective is the loosest.
	MinObjective = 50.0
)

// WindowCalendarMonth is the calendar-month SLO window, in UTC.
const WindowCalendarMonth = "calendar-month"

// SLI kinds.
const (
	SLIRatio     = "ratio"
	SLILatency   = "latency"
	SLIIncidents = "incidents"
)

// WindowPlaceholder is the text a Prometheus SLI query must contain; it is
// replaced by the step ("5m") before the query is sent.
const WindowPlaceholder = "$window"

// Declarations are the SLOs and SLAs of one source: the sre section of
// --config, or a --sre-file. Every field is declared; nothing is inferred
// from the cluster. Unknown fields are errors.
type Declarations struct {
	// APIVersion is required in a --sre-file, optional in --config.
	APIVersion string            `json:"apiVersion,omitempty"`
	Prometheus *PrometheusSource `json:"prometheus,omitempty"`
	SLOs       []SLO             `json:"slos,omitempty"`
	SLAs       []SLA             `json:"slas,omitempty"`
}

// PrometheusSource is where Prometheus SLIs are read.
type PrometheusSource struct {
	// URL is a Prometheus-compatible base URL (Prometheus, Thanos, Mimir).
	URL string `json:"url"`
	// HeaderFile is an absolute path to "Key: Value" header lines, for
	// credential headers; it is read with the rules of 'k8g query'.
	HeaderFile string `json:"headerFile,omitempty"`
	// Timeout of one request, 1s to 60s; default 15s.
	Timeout string `json:"timeout,omitempty"`
}

// SLO is one service level objective.
type SLO struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Service     string `json:"service,omitempty"`
	// Objective is the target attainment, in percent (99.9).
	Objective float64 `json:"objective"`
	// Window is a rolling "Nd" (1d to 90d) or "calendar-month" (UTC).
	Window string `json:"window"`
	SLI    SLI    `json:"sli"`
	// Subject is the resource the SLO is about, so 'k8g slo report --for'
	// and the console find it; it changes nothing in the evaluation.
	Subject *Subject `json:"subject,omitempty"`
}

// Subject is one resource: Kind/name, in a namespace unless it is
// cluster-scoped.
type Subject struct {
	Namespace string `json:"namespace,omitempty"`
	Resource  string `json:"resource"`
}

// String is namespace/Kind/name, or Kind/name.
func (s Subject) String() string {
	if s.Namespace == "" {
		return s.Resource
	}
	return s.Namespace + "/" + s.Resource
}

// Is reports whether s names the resource kind/name in namespace; kinds
// compare without regard to case (deployment, Deployment).
func (s Subject) Is(namespace, kind, name string) bool {
	k, n, _ := strings.Cut(s.Resource, "/")
	return s.Namespace == namespace && strings.EqualFold(k, kind) && n == name
}

func (s Subject) validate(where string) error {
	if s.Namespace != "" && !dnsRE.MatchString(s.Namespace) {
		return fieldError(where, "subject.namespace", "must be a namespace name")
	}
	if !kindRE.MatchString(s.Resource) {
		return fieldError(where, "subject.resource", "must be Kind/name, such as Deployment/checkout")
	}
	return nil
}

// SLI declares exactly one indicator.
type SLI struct {
	Ratio     *RatioSLI    `json:"ratio,omitempty"`
	Latency   *LatencySLI  `json:"latency,omitempty"`
	Incidents *IncidentSLI `json:"incidents,omitempty"`
}

// RatioSLI is good events over total events. Each query returns the events
// of one step ending at each evaluation time, with $window as the step:
// sum(increase(x[$window])) (or sum(rate(x[$window])), the same ratio).
// Exactly one of Good and Bad.
type RatioSLI struct {
	Good  string `json:"good,omitempty"`
	Bad   string `json:"bad,omitempty"`
	Total string `json:"total"`
	Step  string `json:"step,omitempty"`
}

// LatencySLI is a time-slice indicator: a step is good when Query (a
// latency in seconds over the step, such as a histogram_quantile over
// rate(x[$window])) is at or under Threshold.
type LatencySLI struct {
	Query     string `json:"query"`
	Threshold string `json:"threshold"`
	Step      string `json:"step,omitempty"`
}

// IncidentSLI is the time a scope had no open incident episode, from the
// cases of --db.
type IncidentSLI struct {
	// Cluster is the cluster identity of the cases ('k8g cases list');
	// empty matches every cluster of the database.
	Cluster   string `json:"cluster,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	// Resource is "Kind/name" of the incident's root resource.
	Resource string `json:"resource,omitempty"`
	// MinSeverity counts only incidents at least this severe (info,
	// warning, critical); empty counts all.
	MinSeverity string `json:"minSeverity,omitempty"`
	// Start is when an episode starts counting: "detected" (default) or
	// "onset" (its earliest evidence, when known).
	Start string `json:"start,omitempty"`
	// WatchedSince is when K8G started recording this scope with --db
	// (RFC 3339). K8G cannot tell from the database when it was not
	// watching, so time before it is unknown, never good.
	WatchedSince string `json:"watchedSince"`
}

// Kind is the declared SLI kind.
func (s SLI) Kind() string {
	switch {
	case s.Ratio != nil:
		return SLIRatio
	case s.Latency != nil:
		return SLILatency
	case s.Incidents != nil:
		return SLIIncidents
	}
	return ""
}

// Unit is what the SLI counts: events or seconds.
func (s SLI) Unit() string {
	if s.Ratio != nil {
		return "events"
	}
	return "seconds"
}

// Step is the SLI's step: declared, else 5m (Prometheus) or 1m
// (incidents).
func (s SLI) Step() time.Duration {
	raw := ""
	switch {
	case s.Ratio != nil:
		raw = s.Ratio.Step
	case s.Latency != nil:
		raw = s.Latency.Step
	case s.Incidents != nil:
		return time.Minute
	}
	if d, ok := steps[raw]; ok {
		return d
	}
	return 5 * time.Minute
}

// steps are the accepted steps: each divides a day and the burn windows
// it can serve.
var steps = map[string]time.Duration{"1m": time.Minute, "5m": 5 * time.Minute, "10m": 10 * time.Minute, "15m": 15 * time.Minute, "30m": 30 * time.Minute, "1h": time.Hour}

// Budget is the error budget fraction, 1 - objective/100.
func (s SLO) Budget() float64 { return 1 - s.Objective/100 }

// Rolling is the rolling window length; ok is false for calendar-month.
func (s SLO) Rolling() (time.Duration, bool) {
	d, err := parseDays(s.Window)
	return d, err == nil
}

var (
	nameRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	labelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$`)
	dnsRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	kindRE  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,62}/[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	idRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// parseDays reads "Nd" with N in 1..MaxRollingDays.
func parseDays(s string) (time.Duration, error) {
	n, ok := strings.CutSuffix(s, "d")
	if !ok {
		return 0, errors.New("not Nd")
	}
	v, err := strconv.Atoi(n)
	if err != nil || v < 1 || v > MaxRollingDays || strconv.Itoa(v) != n {
		return 0, errors.New("out of range")
	}
	return time.Duration(v) * 24 * time.Hour, nil
}

// fieldError names the declaration and field at fault.
func fieldError(where, field, format string, args ...any) error {
	return fmt.Errorf("%s: %s %s", where, field, fmt.Sprintf(format, args...))
}

// validText checks a free description: printable, one line, bounded.
func validText(where, field, s string, max int) error {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return fieldError(where, field, "must be valid UTF-8 of at most %d characters", max)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return fieldError(where, field, "must be one line without control or format characters")
		}
	}
	if evidence.RedactLine(s) != s {
		return fieldError(where, field, "looks like it holds a secret")
	}
	return nil
}

// validQuery checks a declared PromQL text: bounded, printable, holding
// the step placeholder and no other $ variable (a Grafana variable such as
// $__rate_interval would reach Prometheus as text).
func validQuery(where, field, q string) error {
	if strings.TrimSpace(q) == "" {
		return fieldError(where, field, "is required")
	}
	if len(q) > MaxQueryBytes || !utf8.ValidString(q) {
		return fieldError(where, field, "must be valid UTF-8 of at most %d bytes", MaxQueryBytes)
	}
	for _, r := range q {
		if r != ' ' && r != '\t' && r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf)) {
			return fieldError(where, field, "must not hold control or format characters")
		}
	}
	if !strings.Contains(q, WindowPlaceholder) {
		return fieldError(where, field, "must use %s as the range of its rate or increase (it becomes the step)", WindowPlaceholder)
	}
	if strings.Count(q, "$") != strings.Count(q, WindowPlaceholder) {
		return fieldError(where, field, "may use no $ variable other than %s", WindowPlaceholder)
	}
	return nil
}

func validStep(where, field, s string) error {
	if s == "" {
		return nil
	}
	if _, ok := steps[s]; !ok {
		return fieldError(where, field, "must be one of 1m, 5m, 10m, 15m, 30m or 1h")
	}
	return nil
}

// Validate checks one SLO field by field.
func (s SLO) Validate() error {
	where := "slo " + strconv.Quote(evidence.Safe(s.Name))
	if !nameRE.MatchString(s.Name) {
		return fieldError(where, "name", "must be 1 to 63 lowercase letters, digits and -, starting and ending with a letter or digit")
	}
	if err := validText(where, "description", s.Description, MaxDescriptionRunes); err != nil {
		return err
	}
	if s.Service != "" && !labelRE.MatchString(s.Service) {
		return fieldError(where, "service", "must be 1 to 64 ASCII letters, digits and . _ : / -")
	}
	switch {
	case math.IsNaN(s.Objective) || s.Objective >= 100:
		return fieldError(where, "objective", "must be below 100: an objective of 100%% leaves no error budget, so budgets and burn rates are undefined; declare at most %g", MaxObjective)
	case s.Objective > MaxObjective || s.Objective < MinObjective:
		return fieldError(where, "objective", "must be between %g and %g (percent)", MinObjective, MaxObjective)
	}
	if s.Window != WindowCalendarMonth {
		if _, err := parseDays(s.Window); err != nil {
			return fieldError(where, "window", "must be a rolling Nd from 1d to %dd (28d, 30d) or %q", MaxRollingDays, WindowCalendarMonth)
		}
	}
	n := 0
	for _, set := range []bool{s.SLI.Ratio != nil, s.SLI.Latency != nil, s.SLI.Incidents != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return fieldError(where, "sli", "must declare exactly one of ratio, latency or incidents")
	}
	switch {
	case s.SLI.Ratio != nil:
		r := s.SLI.Ratio
		if (r.Good == "") == (r.Bad == "") {
			return fieldError(where, "sli.ratio", "must declare exactly one of good and bad, with total")
		}
		if r.Good != "" {
			if err := validQuery(where, "sli.ratio.good", r.Good); err != nil {
				return err
			}
		} else if err := validQuery(where, "sli.ratio.bad", r.Bad); err != nil {
			return err
		}
		if err := validQuery(where, "sli.ratio.total", r.Total); err != nil {
			return err
		}
		if err := validStep(where, "sli.ratio.step", r.Step); err != nil {
			return err
		}
	case s.SLI.Latency != nil:
		l := s.SLI.Latency
		if err := validQuery(where, "sli.latency.query", l.Query); err != nil {
			return err
		}
		d, err := time.ParseDuration(l.Threshold)
		if err != nil || d <= 0 || d > time.Hour {
			return fieldError(where, "sli.latency.threshold", "must be a duration above 0 and at most 1h, such as 300ms")
		}
		if err := validStep(where, "sli.latency.step", l.Step); err != nil {
			return err
		}
	case s.SLI.Incidents != nil:
		if err := s.SLI.Incidents.validate(where); err != nil {
			return err
		}
	}
	if s.Subject != nil {
		if err := s.Subject.validate(where); err != nil {
			return err
		}
	}
	if s.SLI.Incidents == nil {
		if pts := int(s.span() / s.SLI.Step()); pts > MaxPoints {
			return fieldError(where, "window", "needs %d steps of %s, more than %d: use a larger step", pts, stepText(s.SLI.Step()), MaxPoints)
		}
	}
	return nil
}

func (i *IncidentSLI) validate(where string) error {
	if i.Cluster != "" && !idRE.MatchString(i.Cluster) {
		return fieldError(where, "sli.incidents.cluster", "must be 1 to 128 ASCII letters, digits and . _ : -")
	}
	if i.Namespace != "" && !dnsRE.MatchString(i.Namespace) {
		return fieldError(where, "sli.incidents.namespace", "must be a namespace name")
	}
	if i.Resource != "" && !kindRE.MatchString(i.Resource) {
		return fieldError(where, "sli.incidents.resource", "must be Kind/name, such as Deployment/checkout")
	}
	if i.Namespace == "" && i.Resource == "" {
		return fieldError(where, "sli.incidents", "must declare namespace, resource or both")
	}
	switch i.MinSeverity {
	case "", "info", "warning", "critical":
	default:
		return fieldError(where, "sli.incidents.minSeverity", "must be info, warning or critical")
	}
	switch i.Start {
	case "", "detected", "onset":
	default:
		return fieldError(where, "sli.incidents.start", "must be detected or onset")
	}
	if _, err := time.Parse(time.RFC3339, i.WatchedSince); err != nil {
		return fieldError(where, "sli.incidents.watchedSince", "is required: the RFC 3339 time K8G started recording this scope with --db (time before it is unknown, never good)")
	}
	return nil
}

// Check validates every declaration of one source; references from an
// SLA to an SLO are checked by Resolve, once both sources are known.
func (d *Declarations) Check(source string) error {
	if d == nil {
		return nil
	}
	if d.APIVersion != "" && d.APIVersion != DeclarationsVersion {
		return fmt.Errorf("%s: apiVersion must be %s", source, DeclarationsVersion)
	}
	if p := d.Prometheus; p != nil {
		if err := p.validate(); err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
	}
	// Which limit, by how much, and what to do: the file is the user's
	// to split or trim.
	switch {
	case len(d.SLOs) > MaxSLOs && len(d.SLAs) > MaxSLAs:
		return fmt.Errorf("%s: %d SLOs and %d SLAs, over the limit of %d SLOs and %d SLAs per file: remove %d SLOs and %d SLAs, or split them over several files", source, len(d.SLOs), len(d.SLAs), MaxSLOs, MaxSLAs, len(d.SLOs)-MaxSLOs, len(d.SLAs)-MaxSLAs)
	case len(d.SLOs) > MaxSLOs:
		return fmt.Errorf("%s: %d SLOs, over the limit of %d per file: remove %d, or split them over several files", source, len(d.SLOs), MaxSLOs, len(d.SLOs)-MaxSLOs)
	case len(d.SLAs) > MaxSLAs:
		return fmt.Errorf("%s: %d SLAs, over the limit of %d per file: remove %d, or split them over several files", source, len(d.SLAs), MaxSLAs, len(d.SLAs)-MaxSLAs)
	}
	seen := map[string]bool{}
	for _, s := range d.SLOs {
		if err := s.Validate(); err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		if seen[s.Name] {
			return fmt.Errorf("%s: slo %q is declared twice", source, s.Name)
		}
		seen[s.Name] = true
	}
	seen = map[string]bool{}
	for _, a := range d.SLAs {
		if err := a.Validate(); err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		if seen[a.Name] {
			return fmt.Errorf("%s: sla %q is declared twice", source, a.Name)
		}
		seen[a.Name] = true
	}
	return nil
}

func (p *PrometheusSource) validate() error {
	if p.URL == "" {
		return errors.New("prometheus.url is required")
	}
	if err := ValidPrometheusURL(p.URL); err != nil {
		return err
	}
	if p.HeaderFile != "" && !filepath.IsAbs(p.HeaderFile) {
		return errors.New("prometheus.headerFile must be an absolute path")
	}
	if p.Timeout != "" {
		d, err := time.ParseDuration(p.Timeout)
		if err != nil || d < time.Second || d > time.Minute {
			return errors.New("prometheus.timeout must be a duration from 1s to 60s")
		}
	}
	return nil
}

// ValidPrometheusURL accepts an http or https origin without credentials,
// query or fragment.
func ValidPrometheusURL(raw string) error {
	if len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n") {
		return errors.New("prometheus.url must be an http or https URL")
	}
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok || (scheme != "http" && scheme != "https") || rest == "" || strings.ContainsAny(rest, "@?#") {
		return errors.New("prometheus.url must be an http or https URL with a host, without credentials, query or fragment")
	}
	return nil
}

// Timeout is the declared request timeout, 15s by default.
func (p *PrometheusSource) RequestTimeout() time.Duration {
	if p != nil {
		if d, err := time.ParseDuration(p.Timeout); err == nil {
			return d
		}
	}
	return 15 * time.Second
}

// ParseDeclarations reads a --sre-file: JSON or YAML, at most
// MaxDeclarationBytes, apiVersion required, duplicate and unknown fields
// refused, every declaration checked.
func ParseDeclarations(raw []byte, source string) (Declarations, error) {
	var d Declarations
	if len(raw) > MaxDeclarationBytes {
		return d, fmt.Errorf("%s: larger than %d KiB", source, MaxDeclarationBytes>>10)
	}
	js := raw
	if t := bytes.TrimSpace(raw); len(t) == 0 || t[0] != '{' {
		var err error
		if js, err = yaml.YAMLToJSONStrict(raw); err != nil {
			return d, fmt.Errorf("%s: invalid YAML (a key may be repeated): %s", source, evidence.SafeText(err.Error(), 200))
		}
	}
	if err := evidence.RejectDuplicates(js); err != nil {
		return d, fmt.Errorf("%s: invalid JSON or a repeated key: %s", source, evidence.SafeText(err.Error(), 200))
	}
	if err := CheckKeys(js); err != nil {
		return d, fmt.Errorf("%s: %s", source, evidence.SafeText(err.Error(), 200))
	}
	dec := json.NewDecoder(bytes.NewReader(js))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, fmt.Errorf("%s: invalid declarations or unknown field: %s", source, evidence.SafeText(err.Error(), 200))
	}
	if dec.More() {
		return d, fmt.Errorf("%s: more than one document", source)
	}
	if d.APIVersion != DeclarationsVersion {
		return d, fmt.Errorf("%s: apiVersion must be %s", source, DeclarationsVersion)
	}
	return d, d.Check(source)
}

// Resolve combines the declarations of --config (cfg, from cfgSource) and
// of --sre-file (file, from fileSource). SLOs, SLAs and the Prometheus
// source may each come from one of them; declared in both, it is an
// error naming both, never an override. Every SLA must reference SLOs
// that exist.
func Resolve(cfg *Declarations, cfgSource string, file *Declarations, fileSource string) (Declarations, error) {
	out := Declarations{APIVersion: DeclarationsVersion}
	if cfg == nil {
		cfg = &Declarations{}
	}
	if file == nil {
		file = &Declarations{}
	}
	both := func(what string) error {
		return fmt.Errorf("%s are declared in both %s and %s: declare them in one place (neither overrides the other)", what, cfgSource, fileSource)
	}
	switch {
	case len(cfg.SLOs) > 0 && len(file.SLOs) > 0:
		return out, both("slos")
	case len(cfg.SLAs) > 0 && len(file.SLAs) > 0:
		return out, both("slas")
	case cfg.Prometheus != nil && file.Prometheus != nil && *cfg.Prometheus != *file.Prometheus:
		return out, fmt.Errorf("prometheus is declared differently in %s and %s: declare it in one place (neither overrides the other)", cfgSource, fileSource)
	}
	out.SLOs = append(append(out.SLOs, cfg.SLOs...), file.SLOs...)
	out.SLAs = append(append(out.SLAs, cfg.SLAs...), file.SLAs...)
	out.Prometheus = cfg.Prometheus
	if out.Prometheus == nil {
		out.Prometheus = file.Prometheus
	}
	return out, out.checkRefs()
}

// checkRefs checks that each SLA references declared SLOs and is not
// stricter than them without an explicit override.
func (d Declarations) checkRefs() error {
	byName := map[string]SLO{}
	for _, s := range d.SLOs {
		byName[s.Name] = s
	}
	for _, a := range d.SLAs {
		for i, c := range a.Availability {
			for _, ref := range c.SLOs {
				s, ok := byName[ref]
				if !ok {
					return fmt.Errorf("sla %q: availability[%d].slos names %q, which is not a declared SLO", a.Name, i, ref)
				}
				if c.Target > s.Objective && !c.AllowStricterThanSLO {
					return fmt.Errorf("sla %q: availability[%d].target %g is stricter than slo %q's objective %g: an SLA promises less than the team aims for; lower the target, or declare allowStricterThanSLO: true", a.Name, i, c.Target, ref, s.Objective)
				}
				if pts := int(a.longestRead() / s.SLI.Step()); s.SLI.Incidents == nil && pts > MaxPoints {
					return fmt.Errorf("sla %q: availability[%d] reads slo %q over a %s, up to %d steps of %s, more than %d: give the SLO a larger step", a.Name, i, ref, a.Period, pts, stepText(s.SLI.Step()), MaxPoints)
				}
			}
		}
	}
	return nil
}

// longestRead is the longest span an SLA evaluation reads: its longest
// period (92 days, plus an hour for a DST change) and the hour before.
func (a SLA) longestRead() time.Duration {
	days := 31
	if a.Period == PeriodQuarter {
		days = 92
	}
	return time.Duration(days)*24*time.Hour + 2*time.Hour
}

// FindSLO returns the declared SLO named name.
func (d Declarations) FindSLO(name string) (SLO, bool) {
	for _, s := range d.SLOs {
		if s.Name == name {
			return s, true
		}
	}
	return SLO{}, false
}

// FindSLA returns the declared SLA named name.
func (d Declarations) FindSLA(name string) (SLA, bool) {
	for _, a := range d.SLAs {
		if a.Name == name {
			return a, true
		}
	}
	return SLA{}, false
}
