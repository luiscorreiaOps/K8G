// Package sre is the single owner of K8G's SRE domain logic. Every SRE
// rule lives here, and only here:
//
//   - the incident case: its event kinds, the status machine (open,
//     acknowledged, mitigated, resolved) and which human action is allowed
//     from which status (Decide);
//   - which event a detection sample produces (SeenKind) and the onset of
//     an episode taken from evidence (Onset);
//   - folding a case's events into episodes and per-episode response
//     times (Fold);
//   - the response-time metrics aggregated over a window (Compute): MTTD,
//     MTTA, MTTM, MTTR, time to observed recovery and MTBF;
//   - the cleaning of human text recorded with a case (CleanNote,
//     CleanIdentity, ValidIncidentID);
//   - SLO and SLA declarations and their field-by-field validation
//     (ParseDeclarations, Resolve), from a --sre-file or the sre section
//     of --config;
//   - SLO evaluation over SLI data (EvaluateSLO): attainment, error
//     budget, burn rates, multiwindow alert states, forecast, coverage;
//     incident-minute SLIs from cases (IncidentData);
//   - SLA evaluation per calendar period in a time zone (EvaluateSLA):
//     availability without maintenance, response timers on a 24x7 or
//     business-hours clock, credit tiers; the interval algebra and local
//     wall times it uses (interval.go).
//
// The Prometheus SLI reader is internal/sre/promsli. Later SRE work
// (recurrence, change-failure rate) goes in this package too.
//
// The other layers stay thin: internal/incidentstore only persists and
// reads the rows (the append-only, hash-chained incident_case_events
// table, and the observed events Upsert writes), internal/cli only parses
// flags and renders, and the console calls the same API. The package is
// pure: no I/O, no clock (callers pass times), no cluster access, and
// nothing here ever triggers a remediation.
//
// AI questions about cases (internal/sre/ask) read a Case from LoadCase:
// its folded state, episodes, interleaved timeline and response times. A
// model may draft a note or a summary; only a human command records a
// state change (Decide is the only gate).
package sre
