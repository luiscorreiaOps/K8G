package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	"github.com/luiscorreiaOps/K8G/internal/tui"
	"github.com/spf13/cobra"
	"k8s.io/apimachinery/pkg/util/validation"
)

// casesCommand is 'k8g cases': incident response on the cases kept in a
// --db file. Every rule (which action is allowed, what a metric means)
// lives in internal/sre; this file parses flags and renders.
func casesCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "cases", Short: "Track incident response: acknowledge, mitigate, resolve, and response times",
		Long: `Track the response to incidents saved with --db. Each incident has a case:
K8G records when it detected the incident, when it no longer observed it
(recovered) and when it saw it again (reopened); people record when they
acknowledged, mitigated and resolved it, who owns it, and notes.

From these events 'k8g cases metrics' computes response times over a
window: time to detect (from the earliest evidence), acknowledge,
mitigate, resolve and recover, and the time between failures.

A case moves open -> acknowledged -> mitigated -> resolved; a resolved
case can be reopened. Resolving needs a summary (--note) and is refused
while K8G still observes the incident open, unless --still-observed is
passed. Assign and note work at any time.

The case log is append-only and hash-chained ('k8g cases verify'). Every
write records who acted (--actor, else K8G_ACTOR, else your
operating-system user; ASCII letters, digits and . _ @ : + - / =) and,
separately, the operating-system user or Pod that ran the command. Notes
are cleaned: one line, no control characters, secret-shaped text
redacted. Cases only touch the --db file: never the cluster, never a
remediation.

See docs/sre.md.`,
		Example: `# Cases with an open response, then one in full
k8g cases list --db ~/k8g/incidents.db --status open
k8g cases show --db ~/k8g/incidents.db --id <incident-id>

# Respond to it
k8g cases ack --db ~/k8g/incidents.db --id <incident-id>
k8g cases resolve --db ~/k8g/incidents.db --id <incident-id> \
  --note 'rolled back release 42'

# Response times of the last 30 days
k8g cases metrics --db ~/k8g/incidents.db --since 30d`}
	var dbPath string
	root.PersistentFlags().StringVar(&dbPath, "db", "", "SQLite file written by 'k8g incidents --db' or 'k8g watch --db' (required)")
	// Reading commands open the file read-only; an action records in it.
	open := func(name string) (*incidentstore.Store, error) {
		return openExistingStore(dbPath, "cases "+name)
	}
	openToWrite := func(name string) (*incidentstore.Store, error) {
		return openExistingStoreToWrite(dbPath, "cases "+name)
	}
	root.AddCommand(casesListCommand(out, output, open), casesShowCommand(out, output, open))
	for _, a := range casesActions {
		root.AddCommand(casesActionCommand(out, output, openToWrite, a))
	}
	root.AddCommand(casesMetricsCommand(out, output, open), casesVerifyCommand(out, output, open))
	return root
}

type openCasesDB func(name string) (*incidentstore.Store, error)

// caseIDFlag validates --id.
func caseIDFlag(command, id string) error {
	if id == "" {
		return fail(2, "cases "+command+" requires --id")
	}
	if err := sre.ValidIncidentID(id); err != nil {
		return fail(2, err.Error())
	}
	return nil
}

func casesListCommand(out io.Writer, output *string, open openCasesDB) *cobra.Command {
	var status, owner, namespace, cluster string
	var limit int
	cmd := &cobra.Command{Use: "list", Short: "List cases with their status, owner and episodes",
		Long: fmt.Sprintf(`List incident cases, most recently active first: their status, owner,
episodes and whether K8G still observes the incident. The %d most
recently active cases are read; filters apply to those. The command only
reads the database.`, incidentstore.MaxCases),
		Example: `# Every case
k8g cases list --db ~/k8g/incidents.db

# Open cases in one namespace
k8g cases list --db ~/k8g/incidents.db --status open --namespace shop

# Cases one person owns, as JSON
k8g cases list --db ~/k8g/incidents.db --owner alice -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			status = strings.ToLower(strings.TrimSpace(status))
			if status != "" && !sre.ValidStatus(status) {
				return fail(2, "--status must be one of "+strings.Join(sre.Statuses, ", "))
			}
			if limit <= 0 || limit > incidentstore.MaxCases {
				return fail(2, fmt.Sprintf("--limit must be between 1 and %d", incidentstore.MaxCases))
			}
			store, err := open("list")
			if err != nil {
				return err
			}
			defer store.Close()
			all, truncated, err := store.ListCases(cmd.Context(), incidentstore.CaseFilter{Cluster: cluster, Namespace: namespace})
			if err != nil {
				return fail(1, "cannot list cases: "+err.Error())
			}
			cases := []sre.Case{}
			matching := 0
			for _, c := range all {
				if c.Matches(status, owner) {
					matching++
					if len(cases) < limit {
						cases = append(cases, c)
					}
				}
			}
			if *output == "json" || *output == "yaml" {
				return renderStructured(out, struct {
					SchemaVersion string     `json:"schemaVersion"`
					Cases         []sre.Case `json:"cases"`
					Truncated     bool       `json:"truncated,omitempty"`
					// Matching counts the cases read that match the
					// filters, when --limit showed fewer.
					Matching int `json:"matching,omitempty"`
				}{"k8g.case-list/v1alpha1", cases, truncated, limitedCount(matching, len(cases))}, *output)
			}
			return renderCaseList(out, cases, matching, truncated)
		}}
	cmd.Flags().StringVar(&status, "status", "", "Show only cases in this status: open, acknowledged, mitigated or resolved")
	cmd.Flags().StringVar(&owner, "owner", "", "Show only cases assigned to this owner")
	cmd.Flags().StringVar(&namespace, "namespace", "", "Show only cases of resources in this namespace")
	cmd.Flags().StringVar(&cluster, "cluster", "", "Show only cases from this cluster identity hash")
	cmd.Flags().IntVar(&limit, "limit", 100, fmt.Sprintf("Maximum cases shown (at most %d)", incidentstore.MaxCases))
	return cmd
}

func casesShowCommand(out io.Writer, output *string, open openCasesDB) *cobra.Command {
	var id string
	cmd := &cobra.Command{Use: "show", Short: "Show one case: status, episodes, response times and timeline",
		Long: `Show one incident's case: its status and owner, whether K8G still
observes the incident, each episode with its response times, and the full
timeline of what K8G observed and what people recorded, in order. The
commands allowed next are listed. The command only reads the database;
exit code 3 means no incident or case has this ID.

-o json is a stable document (schema k8g.case/v1alpha1, see docs/sre.md)
that a script or a model can read to draft a note or a summary; only a
person's command changes a case.`,
		Example: `# Show one case
k8g cases show --db ~/k8g/incidents.db --id <incident-id>

# The case as JSON
k8g cases show --db ~/k8g/incidents.db --id <incident-id> -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if err := caseIDFlag("show", id); err != nil {
				return err
			}
			store, err := open("show")
			if err != nil {
				return err
			}
			defer store.Close()
			c, err := sre.LoadCase(cmd.Context(), store, id)
			if errors.Is(err, sre.ErrNoCase) {
				return fail(3, "no incident or case with this ID")
			}
			if err != nil {
				return fail(1, "cannot read the case: "+err.Error())
			}
			if *output == "json" || *output == "yaml" {
				return renderStructured(out, c, *output)
			}
			return renderCase(out, c)
		}}
	cmd.Flags().StringVar(&id, "id", "", "Incident ID, from 'k8g cases list' or 'k8g incidents list' (required)")
	return cmd
}

// caseAction describes one write command.
type caseAction struct {
	name, short, long, example string
	// noteFlag is the flag carrying the note ("note" or "text"), and
	// noteRequired whether the command needs it.
	noteFlag     string
	noteRequired bool
	owner        bool
	stillFlag    bool
}

var casesActions = []caseAction{
	{name: "ack", short: "Acknowledge an open case: someone is on it",
		long: `Acknowledge an open case: someone is responding. The first
acknowledgement, mitigation or resolution of an episode is its first
response (MTTA). Only an open case can be acknowledged.`,
		example: `k8g cases ack --db ~/k8g/incidents.db --id <incident-id>
k8g cases ack --db ~/k8g/incidents.db --id <incident-id> --note 'paged by on-call'`,
		noteFlag: "note"},
	{name: "mitigate", short: "Mark the impact as mitigated (open or acknowledged case)",
		long: `Record that the impact is mitigated (a rollback, a scale-up, a
failover) even if the cause is not fixed yet (MTTM). Allowed from open
or acknowledged.`,
		example: `k8g cases mitigate --db ~/k8g/incidents.db --id <incident-id> \
  --note 'traffic moved to the other region'`,
		noteFlag: "note"},
	{name: "resolve", short: "Declare a case resolved, with a summary",
		long: `Declare the case resolved (MTTR). --note is required: a short resolution
summary. While K8G still observes the incident open the command is
refused, unless --still-observed declares it resolved anyway (for example
a fix that K8G's next sample will confirm); that flag is recorded with the
event.`,
		example: `k8g cases resolve --db ~/k8g/incidents.db --id <incident-id> \
  --note 'raised the memory limit; no restarts since'
# K8G has not seen it recover yet
k8g cases resolve --db ~/k8g/incidents.db --id <incident-id> \
  --note 'fixed upstream' --still-observed`,
		noteFlag: "note", noteRequired: true, stillFlag: true},
	{name: "reopen", short: "Reopen a resolved case; starts a new episode",
		long: `Reopen a resolved case: the problem is back or the fix did not hold. A new
episode starts now, with its own response times.`,
		example:  `k8g cases reopen --db ~/k8g/incidents.db --id <incident-id> --note 'errors again after the deploy'`,
		noteFlag: "note"},
	{name: "assign", short: "Set the owner of a case",
		long: `Set who owns the case (ASCII letters, digits and . _ @ : + - / =, for
example alice or team:payments). Allowed in any status.`,
		example:  `k8g cases assign --db ~/k8g/incidents.db --id <incident-id> --owner team:payments`,
		noteFlag: "note", owner: true},
	{name: "note", short: "Add a note to a case's timeline",
		long: `Add a note to the case's timeline, in any status. The note is cleaned:
one line, no control characters, secret-shaped text redacted.`,
		example:  `k8g cases note --db ~/k8g/incidents.db --id <incident-id> --text 'waiting on the database team'`,
		noteFlag: "text", noteRequired: true},
}

func casesActionCommand(out io.Writer, output *string, open openCasesDB, a caseAction) *cobra.Command {
	var id, note, owner, actorFlag string
	var still bool
	cmd := &cobra.Command{Use: a.name, Short: a.short,
		Long: a.long + `

The event records who acted (--actor, else K8G_ACTOR, else your
operating-system user) and the operating-system user or Pod that ran the
command. Exit codes: 2 for a bad flag, 3 when no incident or case has
this ID, 4 when the case's status does not allow it (the message says
what is allowed).`,
		Example: a.example,
		Args:    cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if err := caseIDFlag(a.name, id); err != nil {
				return err
			}
			if a.noteRequired && strings.TrimSpace(note) == "" {
				what := "a resolution summary"
				if a.name == "note" {
					what = "the note"
				}
				return fail(2, fmt.Sprintf("cases %s requires --%s, %s", a.name, a.noteFlag, what))
			}
			if a.owner && owner == "" {
				return fail(2, "cases assign requires --owner")
			}
			actor, err := resolveActor(actorFlag)
			if err != nil {
				return fail(2, err.Error())
			}
			store, err := open(a.name)
			if err != nil {
				return err
			}
			defer store.Close()
			change, err := store.RecordCaseAction(cmd.Context(), id, sre.Action{Command: a.name, Actor: actor, Owner: owner, Note: note, StillObserved: still, At: time.Now().UTC()})
			var refused *sre.RefusedError
			switch {
			case errors.Is(err, incidentstore.ErrNoCase):
				return fail(3, "no incident or case with this ID")
			case errors.As(err, &refused):
				return fail(4, refused.Error())
			case errors.Is(err, sre.ErrInvalid):
				return fail(2, err.Error())
			case err != nil:
				return fail(1, "cannot record the case change: "+err.Error())
			}
			if *output == "json" || *output == "yaml" {
				return renderStructured(out, change, *output)
			}
			return renderCaseChange(out, change)
		}}
	cmd.Flags().StringVar(&id, "id", "", "Incident ID, from 'k8g cases list' or 'k8g incidents list' (required)")
	usage := fmt.Sprintf("Optional note, at most %d characters; secret-shaped text is redacted", sre.MaxNoteRunes)
	switch {
	case a.name == "resolve":
		usage = fmt.Sprintf("Resolution summary (required), at most %d characters; secret-shaped text is redacted", sre.MaxNoteRunes)
	case a.noteRequired:
		usage = fmt.Sprintf("The note (required), at most %d characters; secret-shaped text is redacted", sre.MaxNoteRunes)
	}
	cmd.Flags().StringVar(&note, a.noteFlag, "", usage)
	if a.owner {
		cmd.Flags().StringVar(&owner, "owner", "", "New owner (required): ASCII letters, digits and . _ @ : + - / =")
	}
	if a.stillFlag {
		cmd.Flags().BoolVar(&still, "still-observed", false, "Resolve even though K8G still observes the incident open; recorded with the event")
	}
	cmd.Flags().StringVar(&actorFlag, "actor", "", "Who acts; defaults to K8G_ACTOR, then the operating-system user")
	return cmd
}

func casesMetricsCommand(out io.Writer, output *string, open openCasesDB) *cobra.Command {
	var since, until, namespace, cluster string
	cmd := &cobra.Command{Use: "metrics", Short: "Response times over a window: MTTD, MTTA, MTTM, MTTR, MTBF",
		Long: `Aggregate the response times of the episodes that started in a window:
count, mean, median and 90th percentile of time to detect (from the
earliest evidence), acknowledge, mitigate, resolve and observed recovery,
and the time between failures of the same incident. An episode missing a
timestamp is left out of that metric and counted as missing. Every
definition and limit is printed with the figures (see docs/sre.md).

The command only reads the database.`,
		Example: `# The last 30 days
k8g cases metrics --db ~/k8g/incidents.db --since 30d

# One namespace in a fixed window, as JSON
k8g cases metrics --db ~/k8g/incidents.db --namespace shop \
  --since 2026-11-01T00:00:00Z --until 2026-12-01T00:00:00Z -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			from, to, err := timeWindow(since, until, time.Now())
			if err != nil {
				return fail(2, err.Error())
			}
			namespaces, err := metricsNamespaces(namespace)
			if err != nil {
				return fail(2, err.Error())
			}
			store, err := open("metrics")
			if err != nil {
				return err
			}
			defer store.Close()
			m, err := caseMetrics(cmd.Context(), store, cluster, namespaces, from, to)
			if err != nil {
				return err
			}
			if *output == "json" || *output == "yaml" {
				return renderStructured(out, m, *output)
			}
			return renderCaseMetrics(out, m)
		}}
	cmd.Flags().StringVar(&since, "since", "30d", "Episodes detected since this time (RFC 3339) or duration ago, e.g. 36h or 30d; empty for all")
	cmd.Flags().StringVar(&until, "until", "", "Episodes detected before this time (RFC 3339) or duration ago")
	cmd.Flags().StringVar(&namespace, "namespace", "", "Only cases of resources in these namespaces (comma-separated)")
	cmd.Flags().StringVar(&cluster, "cluster", "", "Only cases from this cluster identity hash")
	return cmd
}

func casesVerifyCommand(out io.Writer, output *string, open openCasesDB) *cobra.Command {
	cmd := &cobra.Command{Use: "verify", Short: "Verify the case log's hash chain",
		Long: `Check every row of the case log in order: its sequence number, its link
to the previous row and its own hash, and that the triggers refusing
updates and deletes are in place. The first broken row is named.

The chain has no key: it detects rows edited, removed or reordered inside
the log and accidents, but someone who can rewrite the whole file can
recompute every hash, and a removed tail looks like a shorter log. Keep
the --db file private (K8G creates it 0600).

Exit code 1 when the log does not verify.`,
		Example: `k8g cases verify --db ~/k8g/incidents.db
k8g cases verify --db ~/k8g/incidents.db -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			store, err := open("verify")
			if err != nil {
				return err
			}
			defer store.Close()
			rep, err := store.VerifyCaseChain(cmd.Context())
			if err != nil {
				return fail(1, "cannot read the case log: "+err.Error())
			}
			if *output == "json" || *output == "yaml" {
				err = renderStructured(out, rep, *output)
			} else {
				err = renderCaseVerify(out, rep)
			}
			if err != nil {
				return err
			}
			if !rep.Verified {
				return fail(1, fmt.Sprintf("the case log does not verify at seq %d", rep.FirstBrokenSeq))
			}
			if !rep.AppendOnly {
				return fail(1, "the case log's triggers are not the ones K8G creates: "+rep.Triggers)
			}
			return nil
		}}
	return cmd
}

// statusRole colors a case status.
func caseStatusRole(status string) tui.Role {
	switch status {
	case sre.StatusOpen:
		return tui.Critical
	case sre.StatusAcknowledged:
		return tui.Warning
	case sre.StatusMitigated:
		return tui.Info
	case sre.StatusResolved:
		return tui.OK
	}
	return tui.Meta
}

const caseStamp = "2006-01-02T15:04:05Z"

func stampOf(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format(caseStamp)
}

// humanDuration is a duration at the precision a person reads: 45s, 12m,
// 3h20m, 2d4h.
func humanDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Round(time.Second)/time.Second))
	case d < time.Hour:
		m := d.Round(time.Second)
		if s := int(m/time.Second) % 60; s != 0 {
			return fmt.Sprintf("%dm%ds", int(m/time.Minute), s)
		}
		return fmt.Sprintf("%dm", int(m/time.Minute))
	case d < 48*time.Hour:
		m := d.Round(time.Minute)
		return fmt.Sprintf("%dh%02dm", int(m/time.Hour), int(m/time.Minute)%60)
	}
	h := d.Round(time.Hour)
	return fmt.Sprintf("%dd%dh", int(h/(24*time.Hour)), int(h/time.Hour)%24)
}

func secondsText(s *float64) string {
	if s == nil {
		return "-"
	}
	return humanDuration(time.Duration(*s * float64(time.Second)))
}

// caseSubject names the case's resource, or its ID when unknown.
func caseSubject(v *reportView, c sre.Case) string {
	res := evidence.Safe(c.Resource)
	if res == "" {
		return v.caps.Paint(tui.Strong, "incident "+evidence.Safe(c.IncidentID))
	}
	kind, name, _ := strings.Cut(res, "/")
	s := v.caps.Paint(tui.Kind, kind) + " "
	if c.Namespace != "" {
		s += v.caps.Paint(tui.Meta, evidence.Safe(c.Namespace)+"/")
	}
	return s + v.caps.Paint(tui.Strong, name)
}

func observedText(c sre.Case) string {
	switch {
	case c.Observed == nil:
		return "incident record gone"
	case c.Observed.Lifecycle == incidentstore.StatusOpen:
		return "K8G still observes it"
	}
	return "K8G no longer observes it"
}

// limitedCount is matching when --limit showed fewer cases, else 0.
func limitedCount(matching, shown int) int {
	if matching > shown {
		return matching
	}
	return 0
}

// renderCaseList prints the cases shown; matching is how many of the
// cases read match the filters, more than shown when --limit cut them.
func renderCaseList(out io.Writer, cases []sre.Case, matching int, truncated bool) error {
	v := newReportView(out)
	count := fmt.Sprintf("%d %s", len(cases), pluralWord(len(cases), "case", "cases"))
	if matching > len(cases) {
		more := ""
		if truncated {
			more = "at least "
		}
		count = fmt.Sprintf("%d of %s%d cases", len(cases), more, matching)
	}
	v.title("cases list", "", count)
	if len(cases) == 0 {
		v.line("\n   " + v.caps.Paint(tui.Meta, "No cases match. A case starts when 'k8g incidents --db' or 'k8g watch --db' records an incident."))
		return v.flush(out)
	}
	g := v.caps.G()
	for _, c := range cases {
		facts := []string{c.Status}
		if c.Owner != "" {
			facts = append(facts, "owner "+evidence.Safe(c.Owner))
		}
		facts = append(facts, fmt.Sprintf("%d %s", len(c.Episodes), pluralWord(len(c.Episodes), "episode", "episodes")), observedText(c))
		v.line("")
		v.line("   " + v.caps.Paint(caseStatusRole(c.Status), g.Dot) + " " + caseSubject(v, c) + v.caps.Paint(tui.Meta, "  "+strings.Join(facts, v.sep())))
		v.line("     " + v.caps.Paint(tui.Meta, evidence.Safe(c.IncidentID)))
		if len(c.Timeline) > 0 {
			last := c.Timeline[len(c.Timeline)-1]
			v.line("     " + v.caps.Paint(tui.Meta, "last "+evidence.Safe(last.Kind)+" by "+evidence.Safe(last.Actor)+" at "+last.At.Format(caseStamp)))
		}
	}
	if matching > len(cases) {
		v.line("\n   " + v.caps.Paint(tui.Meta, fmt.Sprintf("Showing the %d most recently active; --limit shows up to %d, and --status, --owner, --namespace and --cluster narrow the list.", len(cases), incidentstore.MaxCases)))
	}
	if truncated {
		v.line("\n   " + v.caps.Paint(tui.Meta, fmt.Sprintf("Only the %d most recently active cases were read.", incidentstore.MaxCases)))
	}
	v.line("\n   " + v.caps.Paint(tui.Meta, "Details of one: ") + v.caps.Paint(tui.Keyword, "k8g cases show --db FILE --id ID"))
	return v.flush(out)
}

func renderCase(out io.Writer, c sre.Case) error {
	v := newReportView(out)
	facts := []string{c.Status}
	if c.Owner != "" {
		facts = append(facts, "owner "+evidence.Safe(c.Owner))
	}
	facts = append(facts, observedText(c))
	v.title("cases show", caseSubject(v, c), facts...)
	v.line("   " + v.caps.Paint(tui.Meta, evidence.Safe(c.IncidentID)))

	v.heading("Episodes")
	if len(c.Episodes) == 0 {
		v.wrapped(3, 0, tui.Meta, "None yet: no event starts an episode.")
	}
	for _, ep := range c.Episodes {
		head := fmt.Sprintf("Episode %d", ep.Number)
		v.line("")
		v.line("   " + v.caps.Paint(caseStatusRole(ep.Status), v.caps.G().Dot) + " " + v.caps.Paint(tui.Strong, head) + v.caps.Paint(tui.Meta, "  "+episodeStart(ep)+v.sep()+ep.Status))
		v.block(func(w io.Writer) {
			fmt.Fprintln(w, "STEP\tAT\tAFTER DETECTION")
			fmt.Fprintf(w, "onset (earliest evidence)\t%s\t%s\n", stampOf(ep.Onset), beforeText(ep.Times.DetectSeconds))
			fmt.Fprintf(w, "detected\t%s\t-\n", stampOf(ep.DetectedAt))
			fmt.Fprintf(w, "acknowledged\t%s\t%s\n", stampOf(ep.AcknowledgedAt), afterText(ep.AcknowledgedAt, ep.DetectedAt))
			fmt.Fprintf(w, "first response\t%s\t%s\n", stampOf(ep.FirstResponseAt), secondsText(ep.Times.AcknowledgeSeconds))
			fmt.Fprintf(w, "mitigated\t%s\t%s\n", stampOf(ep.MitigatedAt), secondsText(ep.Times.MitigateSeconds))
			fmt.Fprintf(w, "resolved\t%s\t%s\n", stampOf(ep.ResolvedAt), secondsText(ep.Times.ResolveSeconds))
			fmt.Fprintf(w, "recovered (observed)\t%s\t%s\n", stampOf(ep.RecoveredAt), secondsText(ep.Times.RecoverSeconds))
		})
		if ep.StillObserved {
			v.wrapped(5, 2, tui.Warning, "Resolved while K8G still observed the incident (--still-observed).")
		}
	}

	v.heading("Timeline")
	if len(c.Timeline) == 0 {
		v.wrapped(3, 0, tui.Meta, "No case events yet.")
	}
	for _, e := range c.Timeline {
		who := "observed by K8G"
		if !e.Observed() {
			who = "by " + evidence.Safe(e.Actor)
		}
		line := v.caps.Paint(tui.Meta, e.At.Format(caseStamp)) + "  " + v.caps.Paint(caseKindRole(e.Kind), evidence.Safe(e.Kind)) + "  " + who
		if e.Owner != "" {
			line += v.caps.Paint(tui.Meta, v.sep()+"owner ") + evidence.Safe(e.Owner)
		}
		if e.StillObserved {
			line += v.caps.Paint(tui.Meta, v.sep()+"still observed")
		}
		v.line("   " + line)
		if e.Note != "" {
			v.wrapped(5, 2, tui.Plain, sre.CleanNote(e.Note))
		}
		v.line("     " + v.caps.Paint(tui.Meta, "recorded by "+evidence.Safe(e.RecordedBy)+v.sep()+fmt.Sprintf("seq %d", e.Seq)))
	}
	if c.Truncated {
		v.wrapped(3, 0, tui.Meta, fmt.Sprintf("Only the newest %d events were read; the first episode may be partial.", incidentstore.MaxCaseEvents))
	}
	v.heading("Next")
	var next []string
	for _, cmd := range sre.Allowed(c.Status) {
		next = append(next, v.caps.Paint(tui.Keyword, cmd))
	}
	v.line("   " + v.caps.Paint(tui.Meta, "Allowed now: ") + strings.Join(next, v.caps.Paint(tui.Meta, ", ")) + v.caps.Paint(tui.Meta, "  (k8g cases <command> --db FILE --id ID)"))
	return v.flush(out)
}

func episodeStart(ep sre.Episode) string {
	switch ep.StartedBy {
	case sre.KindDetected:
		return "detected by K8G"
	case sre.KindReopened:
		return "reopened: K8G saw it again"
	case "reopened-by-person":
		return "reopened by a person"
	}
	return "started before case tracking"
}

func beforeText(s *float64) string {
	if s == nil {
		return "-"
	}
	return secondsText(s) + " before"
}

func afterText(t, from *time.Time) string {
	if t == nil || from == nil || t.Before(*from) {
		return "-"
	}
	return humanDuration(t.Sub(*from))
}

func caseKindRole(kind string) tui.Role {
	switch kind {
	case sre.KindDetected, sre.KindReopened:
		return tui.Critical
	case sre.KindAcknowledged:
		return tui.Warning
	case sre.KindMitigated:
		return tui.Info
	case sre.KindResolved, sre.KindRecovered:
		return tui.OK
	}
	return tui.Keyword
}

// caseVerb is the past-tense line of a change.
var caseVerb = map[string]string{
	sre.KindAcknowledged: "Acknowledged", sre.KindMitigated: "Mitigated", sre.KindResolved: "Resolved",
	sre.KindReopened: "Reopened", sre.KindAssigned: "Assigned", sre.KindNoted: "Noted",
}

func renderCaseChange(out io.Writer, ch incidentstore.CaseChange) error {
	e := ch.Event
	caps := tui.Caps{}
	if tw, ok := out.(*tui.Writer); ok {
		caps = tw.Caps()
	}
	var what string
	switch {
	case e.Kind == sre.KindAssigned:
		what = fmt.Sprintf("%s case %s to %s (status %s, unchanged)", caseVerb[e.Kind], evidence.Safe(e.IncidentID), evidence.Safe(e.Owner), ch.To)
	case ch.From == ch.To:
		what = fmt.Sprintf("%s on case %s (status %s, unchanged)", caseVerb[e.Kind], evidence.Safe(e.IncidentID), ch.To)
	default:
		what = fmt.Sprintf("%s case %s: %s %s %s", caseVerb[e.Kind], evidence.Safe(e.IncidentID), ch.From, caps.G().Arrow, ch.To)
	}
	what += fmt.Sprintf(", by %s (recorded by %s).", evidence.Safe(e.Actor), evidence.Safe(e.RecordedBy))
	if e.StillObserved {
		what += " K8G still observes the incident."
	}
	_, err := fmt.Fprintln(out, caps.Paint(tui.OK, caps.G().Check)+" "+what)
	return err
}

func renderCaseMetrics(out io.Writer, m sre.Metrics) error {
	v := newReportView(out)
	window := "all time"
	switch {
	case m.Since != nil && m.Until != nil:
		window = stampOf(m.Since) + " to " + stampOf(m.Until)
	case m.Since != nil:
		window = "since " + stampOf(m.Since)
	case m.Until != nil:
		window = "until " + stampOf(m.Until)
	}
	v.title("cases metrics", window, fmt.Sprintf("%d %s", m.Episodes, pluralWord(m.Episodes, "episode", "episodes")), fmt.Sprintf("%d %s", m.Cases, pluralWord(m.Cases, "case", "cases")))
	v.heading("Response times")
	v.block(func(w io.Writer) {
		fmt.Fprintln(w, "METRIC\tN\tMISSING\tMEAN\tMEDIAN\tP90")
		for _, s := range m.Metrics {
			fmt.Fprintf(w, "%s %s\t%d\t%d\t%s\t%s\t%s\n", s.Metric, strings.ToLower(s.Label), s.N, s.Missing, secondsText(s.MeanSeconds), secondsText(s.MedianSeconds), secondsText(s.P90Seconds))
		}
	})
	v.heading("Definitions")
	for _, s := range m.Metrics {
		v.wrapped(3, 2, tui.Plain, string(s.Metric)+": "+s.Definition+".")
	}
	v.wrapped(3, 2, tui.Meta, "Median: the middle value (mean of the two middle ones for an even count). P90: the ceil(0.9 n)-th smallest value. An episode missing a timestamp is left out of that metric and counted as missing.")
	v.heading("Limits")
	for _, l := range m.Limits {
		v.wrapped(3, 2, tui.Meta, l)
	}
	if m.Truncated {
		v.wrapped(3, 2, tui.Warning, fmt.Sprintf("Only the %d most recently active cases were read.", incidentstore.MaxCases))
	}
	return v.flush(out)
}

func renderCaseVerify(out io.Writer, rep incidentstore.CaseChainReport) error {
	v := newReportView(out)
	g := v.caps.G()
	state := v.caps.Paint(tui.OK, g.Check+" verified")
	if !rep.Verified {
		state = v.caps.Paint(tui.Critical, g.Cross+" broken")
	}
	v.title("cases verify", state, fmt.Sprintf("%d %s", rep.Events, pluralWord(int(rep.Events), "event", "events")))
	if !rep.Verified {
		v.wrapped(3, 2, tui.Critical, fmt.Sprintf("First broken row: seq %d: %s.", rep.FirstBrokenSeq, rep.Problem))
	}
	if rep.AppendOnly {
		v.wrapped(3, 2, tui.Plain, "Append-only triggers are in place.")
	} else {
		v.wrapped(3, 2, tui.Critical, "The triggers on the log are not the ones K8G creates ("+rep.Triggers+"): the file was changed outside K8G.")
	}
	if rep.Head != "" {
		v.wrapped(3, 2, tui.Meta, "Head: "+rep.Head)
	}
	v.wrapped(3, 2, tui.Meta, rep.Limit)
	return v.flush(out)
}

// caseMetrics are the response metrics of the episodes detected in
// [from, to] of cluster and namespace ("" for all): 'k8g cases metrics',
// and the console's SRE screen.
func caseMetrics(ctx context.Context, store *incidentstore.Store, cluster string, namespaces []string, from, to time.Time) (sre.Metrics, error) {
	if len(namespaces) == 0 {
		namespaces = []string{""}
	}
	// Several namespaces: the cases of each, computed together.
	var all []sre.Case
	truncated := false
	for _, ns := range namespaces {
		got, more, err := store.CasesActive(ctx, incidentstore.CaseFilter{Cluster: cluster, Namespace: ns, Since: from, Until: to})
		if err != nil {
			return sre.Metrics{}, fail(1, "cannot read cases: "+evidence.SafeText(err.Error(), 300))
		}
		all, truncated = append(all, got...), truncated || more
	}
	m := sre.Compute(all, from, to)
	m.Truncated = truncated
	return m, nil
}

// metricsNamespaces is the --namespace list of 'cases metrics': one
// namespace or several, comma-separated.
func metricsNamespaces(v string) ([]string, error) {
	if strings.TrimSpace(v) == "" {
		return nil, nil
	}
	ns := domain.SplitNamespaces(v)
	if len(ns) == 0 || len(ns) > domain.MaxNamespaces {
		return nil, fmt.Errorf("--namespace: 1 to %d namespaces, comma-separated", domain.MaxNamespaces)
	}
	for _, n := range ns {
		if len(validation.IsDNS1123Label(n)) > 0 {
			return nil, fmt.Errorf("--namespace: %q is not a namespace name", evidence.Safe(n))
		}
	}
	return ns, nil
}
