package cli

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/extanalyzer"
	"github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/learn"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/learnedplugin"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/routine"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/local"
)

func learnCommand(out io.Writer, output *string, decl *learnedDecl) *cobra.Command {
	root := &cobra.Command{Use: "learn", Short: "Learn this cluster's routines into a learned pack (a durable directory of generations, independent of --db) and inspect it",
		Long: `Learn what is normal for this cluster from its own Prometheus history:
the hours when something repeats, such as restarts every workday at 07:00
or Pods scaling up when the day starts. The result is a learned pack that
scan and watch use (with --learned-pack) to mark a finding that happens at
a routine hour, so an expected spike is told apart from a new problem.

A learned pack is a directory of numbered generations kept apart from the
incidents database, so trimming or resetting a --db file loses nothing
that was learned. Every change (build, edit, pause, resume, delete,
rollback) writes a new generation, and any change can be undone.

Learning only adds context and advisory findings: it never hides a
finding, lowers a severity or picks a remediation. Prometheus is only
read. Packs can be signed ('k8g learn keygen', then --sign-key); a signed
pack is never written unsigned unless you declare --sign-key off. Readers
can require a trusted signature (--trust here, --learned-trust on scan
and watch).

See docs/learning.md.`,
		Example: `# Preview what 8 weeks of restart history would teach; writes nothing
k8g learn build --dry-run --timezone America/Sao_Paulo \
  --prometheus-endpoint http://localhost:9090 \
  --series 'restarts=sum(increase(kube_pod_container_status_restarts_total[1h]))'
# Learn the same series and write a new, unsigned generation
k8g learn build --dir ~/k8g-learned/prod --sign-key off \
  --timezone America/Sao_Paulo --prometheus-endpoint http://localhost:9090 \
  --series 'restarts=sum(increase(kube_pod_container_status_restarts_total[1h]))'
# See what the pack in use contains
k8g learn show --dir ~/k8g-learned/prod
# Scan with the pack, so findings at routine hours are marked as such
k8g scan -A --learned-pack ~/k8g-learned/prod`}
	root.AddCommand(learnBuildCommand(out, output, decl), learnShowCommand(out, output, decl), learnListCommand(out, output, decl),
		learnEntriesCommand(out, decl, "pause", "Stop using learned entries until they are resumed",
			`Pause learned entries: they stay in the pack, but scan, watch and
'k8g learn serve' stop using them until 'k8g learn resume'. Use it to set
one routine or rule aside quickly without losing it.`, (*learn.Draft).Pause),
		learnEntriesCommand(out, decl, "resume", "Use paused learned entries again",
			`Resume learned entries that 'k8g learn pause' set aside, so scan,
watch and 'k8g learn serve' use them again.`, (*learn.Draft).Resume),
		learnEntriesCommand(out, decl, "delete", "Remove learned entries from the next generation",
			`Delete learned entries from the next generation. Older generations
still contain them, so 'k8g learn rollback' can bring them back; to set an
entry aside only for a while, use 'k8g learn pause' instead.`, (*learn.Draft).Delete),
		learnEditCommand(out, output, decl), learnRollbackCommand(out, decl), learnServeCommand(decl), learnKeygenCommand(out))
	return root
}

func learnBuildCommand(out io.Writer, output *string, decl *learnedDecl) *cobra.Command {
	src := &routineSource{}
	mf := &modelFlags{}
	var dir, signKey string
	var trust []string
	var holdoutDays, learnDays, keep, maxSeries int
	var reorganize bool
	var dryRun bool
	var until string
	var explainsFlags []string
	cmd := &cobra.Command{Use: "build", Short: "Learn routines from Prometheus history into a new generation",
		Long: `Read the history of each --series from Prometheus, learn the hours of
the week when it is routinely active, and write the routines that hold up
as a new generation of the pack in --dir.

A routine is kept only if it passes a walk-forward test: it is learned
from the weeks before each held-out window (--holdout-days) and must hold
on the newest window and on most of the others. Every decision is stored
in the pack with its numbers. Use --dry-run to see the result without
writing, and add --until to backtest an earlier date.

Prometheus is only read. A time zone (--timezone, or TZ) is required so
every reader judges the same hours. An optional model can write a note
naming each routine: it sees only computed statistics, never resource
names, Secrets or logs, and never decides what is kept.

See docs/learning.md.`,
		Example: `# Preview the routines of pod restarts over 8 weeks; writes nothing
k8g learn build --dry-run --timezone America/Sao_Paulo \
  --prometheus-endpoint http://localhost:9090 \
  --series 'restarts=sum(increase(kube_pod_container_status_restarts_total[1h]))'
# Write a signed generation; mark restart findings seen at routine hours
k8g learn build --dir ~/k8g-learned/prod --sign-key ~/.k8g/learn.key \
  --timezone America/Sao_Paulo --prometheus-endpoint http://localhost:9090 \
  --series 'restarts=sum(increase(kube_pod_container_status_restarts_total[1h]))' \
  --explains restarts=behavior.restart
# Read 90 days from a multi-tenant Mimir (tenant header)
k8g learn build --dir ~/k8g-learned/prod --sign-key off --days 90 \
  --prometheus-endpoint https://mimir.example.com/prometheus \
  --prometheus-header 'X-Scope-OrgID: prod' --timezone America/Sao_Paulo \
  --series 'cpu=sum(rate(container_cpu_usage_seconds_total[1h]))'
# Backtest: what would learning have kept on 1 December?
k8g learn build --dry-run --until 2026-12-01T00:00:00Z \
  --timezone America/Sao_Paulo --prometheus-endpoint http://localhost:9090 \
  --series 'restarts=sum(increase(kube_pod_container_status_restarts_total[1h]))'`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			defer mf.setup.close()
			if dir == "" && !dryRun {
				return fail(2, "requires --dir (the learned pack directory) or --dry-run")
			}
			if keep < learn.MinKeep || keep > learn.MaxKeep {
				return fail(2, fmt.Sprintf("--keep must be %d..%d", learn.MinKeep, learn.MaxKeep))
			}
			// Resolved before reading history, so a bad key fails fast.
			var signer learn.Signer
			var trusted []ed25519.PublicKey
			if !dryRun {
				var err error
				if signer, err = decl.signer(cmd.Context(), signKey); err != nil {
					return err
				}
				if trusted, err = decl.trusted(cmd.Context(), "--trust", trust); err != nil {
					return err
				}
			}
			queries, loc, client, err := src.validate()
			if err != nil {
				return err
			}
			end := time.Now()
			if until != "" {
				if !dryRun {
					return fail(2, "--until is for --dry-run backtests: a pack always learns up to now")
				}
				if end, err = time.Parse(time.RFC3339, until); err != nil || end.After(time.Now()) {
					return fail(2, "--until must be an RFC 3339 time in the past")
				}
			}
			if learnDays < 7 || learnDays+holdoutDays > src.days {
				return fail(2, "--learn-days must be at least 7, and --learn-days plus --holdout-days at most --days")
			}
			plan := learn.Plan{Days: src.days, HoldoutDays: holdoutDays, LearnDays: learnDays, Location: loc, Now: end, MaxSeries: maxSeries}
			explains := map[string][]string{}
			for _, e := range explainsFlags {
				name, prefix, ok := strings.Cut(e, "=")
				if !ok || !routine.ExplainsPattern.MatchString(prefix) || len(explains[name]) >= routine.MaxExplains {
					return fail(2, "each --explains must be series=rule-prefix, e.g. restarts=behavior.restart, at most 8 per series")
				}
				explains[name] = append(explains[name], prefix)
			}
			for _, q := range queries {
				plan.Queries = append(plan.Queries, learn.Query{Name: q.name, Query: q.query, Explains: explains[q.name]})
				delete(explains, q.name)
			}
			for name := range explains {
				return fail(2, "--explains names a series that is not in --series: "+name)
			}
			if mf.cliFlags.name != "" {
				return fail(2, "learn names routines with a model server or hosted provider only, not --model-cli")
			}
			if mf.model != "" || mf.conn.provider != "" || mf.endpoint != "" {
				if mf.model == "" {
					return fail(2, "a model for notes requires --model")
				}
				a, err := mf.advisorFor(mf.flagSpec(), mf.model, mf.requestTimeout(), "--model-timeout")
				if err != nil {
					return fail(2, "model: "+err.Error())
				}
				plan.Namer, plan.NamerSystem, plan.NamerModel = a, knowledge.RoutineSystemPrompt(), mf.model
				plan.NamerProvider, plan.NamerTemplate = mf.conn.provider, knowledge.Version()
				plan.Reorganize, plan.ReorganizeSystem = reorganize, knowledge.ReorganizeSystemPrompt()
			}
			res, err := learn.Run(cmd.Context(), promFetcher(client), plan)
			if err != nil {
				return fail(1, err.Error())
			}
			written, gen := "", 0
			var paused []string
			if !dryRun && len(res.Routines.Series) > 0 {
				release, err := lockPack(cmd.Context(), dir, true)
				if err != nil {
					return err
				}
				defer release()
				next, n, err := learn.NextDir(dir)
				if err != nil {
					return fail(1, "--dir: "+storageError(err))
				}
				by := actor()
				var rules []byte
				var entries []string
				prev, skipped, err := learn.Source(dir, time.Now(), signer.Keys(trusted))
				logSkipped(cmd.Context(), dir, skipped)
				if err != nil && !errors.Is(err, learn.ErrNoGeneration) {
					return fail(1, err.Error())
				}
				if err == nil {
					if err := signer.Check(prev); err != nil {
						return fail(2, err.Error())
					}
					// Rules, the change history, people's notes and pauses
					// outlive a rebuild of the routines.
					res.Provenance.Changes = prev.Provenance.Changes
					paused = keptPaused(prev.Manifest.Paused, res)
					for _, n := range prev.Provenance.Notes {
						if n.Provider == learn.OperatorProvider {
							res.Provenance.Notes = append(res.Provenance.Notes, n)
						}
					}
					if prev.RulesFile != nil {
						if rules, err = json.MarshalIndent(prev.RulesFile, "", "  "); err != nil {
							return fail(1, err.Error())
						}
					}
					entries = prev.Rules.IDs()
				}
				for _, s := range res.Routines.Series {
					entries = append(entries, "routine:"+strings.ToLower(s.Name))
				}
				learn.Fit(&res.Provenance, entries)
				learn.Record(&res.Provenance, time.Now(), by, fmt.Sprintf("built from %d days of history (%d series kept)", src.days, len(res.Routines.Series)), n)
				err = learnedpack.Write(next, learnedpack.Contents{Generation: n, K8GVersion: Version, CreatedAt: time.Now(), Rules: rules, Routines: res.Routines, Provenance: res.Provenance, Paused: paused, Keep: keep, Signer: signer.Key})
				if err != nil {
					return packWriteFailed(cmd.Context(), next, err)
				}
				written, gen = next, n
				logx.From(cmd.Context()).Named("learn").Infof("learned pack %s changed by %s: built generation %d", dir, by, n)
				warnLimits(cmd.Context(), dir)
				pruneGenerations(cmd.Context(), dir, keep, signer.Keys(trusted))
			}
			return printLearn(out, *output, res, loc, written, gen, holdoutDays)
		}}
	src.register(cmd)
	cmd.Flags().Lookup("days").DefValue = "56"
	_ = cmd.Flags().Set("days", "56")
	mf.registerConnection(cmd, "Optional model endpoint for notes naming each routine; it sees only statistics, never names", "Model that writes the notes")
	cmd.Flags().DurationVar(&mf.timeout, "model-timeout", 30*time.Second, "Time limit for one note request to the model")
	cmd.Flags().StringVar(&dir, "dir", "", "Learned pack directory; each build adds a generation and never overwrites an older one")
	cmd.Flags().IntVar(&holdoutDays, "holdout-days", 7, "Days in each held-out window a routine must hold on before it is kept")
	cmd.Flags().IntVar(&learnDays, "learn-days", learn.DefaultLearnDays, "Most recent days each routine is learned from; the rest of --days is used for testing")
	cmd.Flags().IntVar(&keep, "keep", learn.DefaultKeep, "Generations to keep in --dir after a successful write (at least 2, so one is a fallback)")
	cmd.Flags().IntVar(&maxSeries, "max-series", routine.MaxSeries, "Most series one generation keeps; past it the least useful series are left out")
	registerSignKey(cmd, &signKey)
	registerTrust(cmd, &trust)
	cmd.Flags().BoolVar(&reorganize, "model-reorganize", true, "With --model, let the model break near-ties at the --max-series cut; it never overrides the gates")
	cmd.Flags().StringArrayVar(&explainsFlags, "explains", nil, "Repeatable series=rule-prefix, e.g. restarts=behavior.restart: mark those findings at routine hours")
	cmd.Flags().StringVar(&until, "until", "", "With --dry-run, end the history at this RFC 3339 time instead of now, to backtest")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Learn and judge, print the result, write nothing")
	return cmd
}

// packWriteFailed logs a failed write where the administrator sees it,
// with what to do, and returns the command error.
func packWriteFailed(ctx context.Context, dir string, err error) error {
	log := logx.From(ctx).Named("learn")
	if errors.Is(err, learnedpack.ErrNoSpace) {
		log.Errorf("learned pack %s not written: disk full, over quota or over a file size limit (%v); nothing partial was left and the previous generation is still in use; free space in that file system, lower --keep or --max-series, or point --dir elsewhere", dir, err)
		return fail(1, "learned pack not written: "+err.Error())
	}
	log.Errorf("learned pack %s not written: %v; the previous generation is still in use", dir, err)
	return fail(1, "learned pack not written: "+err.Error())
}

func promFetcher(c *prometheus.Client) learn.Fetcher {
	return func(ctx context.Context, query string, start, end time.Time) ([]routine.Point, error) {
		// learn.Run names the series in its errors; the query is all
		// fetchHourly needs here.
		return fetchHourly(ctx, c, namedQuery{query: query}, start, end)
	}
}

func printLearn(out io.Writer, output string, res learn.Result, loc *time.Location, dir string, gen, holdoutDays int) error {
	if output == "json" || output == "yaml" {
		return writeStructured(out, output, struct {
			Generation int                    `json:"generation,omitempty"`
			Dir        string                 `json:"dir,omitempty"`
			Outcomes   []learn.Outcome        `json:"outcomes"`
			Provenance learnedpack.Provenance `json:"provenance"`
		}{gen, dir, res.Outcomes, res.Provenance})
	}
	fmt.Fprintf(out, "Routines learned from %s to %s (%s); each held-out window of %d day(s) judged the routines learned before it\n", res.Routines.From.In(loc).Format("2006-01-02"), res.Routines.To.In(loc).Format("2006-01-02"), loc, holdoutDays)
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "SERIES\tKEPT\tWINDOWS HELD\tEXPLAINED\tABOVE\tMISSED\tNO ROUTINE\tREASON")
	outcomes := outcomeRows(res.Outcomes)
	for _, o := range outcomes {
		kept := "no"
		if o.Kept {
			kept = "yes"
		}
		h := o.Holdout
		fmt.Fprintf(w, "%s\t%s\t%d/%d\t%d\t%d\t%d\t%d\t%s\n", o.Series, kept, o.Held, o.Folds, h.Explained, h.Above, h.Below, h.Unexplained, o.Reason)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, o := range outcomes {
		if !o.Kept {
			continue
		}
		fmt.Fprintf(out, "\n%s\n", o.Series)
		for _, r := range o.Routines {
			fmt.Fprintln(out, "  "+r)
		}
		if o.Note != "" {
			fmt.Fprintln(out, "  AI note (unverified): "+o.Note)
		}
	}
	for _, r := range res.Provenance.Reorganized {
		fmt.Fprintln(out, "Reorganized: "+r)
	}
	switch {
	case dir != "":
		fmt.Fprintf(out, "\nWrote generation %d to %s\n", gen, dir)
	case len(res.Routines.Series) == 0:
		fmt.Fprintln(out, "\nNothing held on the holdout: no generation written")
	default:
		fmt.Fprintln(out, "\nDry run: nothing written")
	}
	return nil
}

func learnShowCommand(out io.Writer, output *string, decl *learnedDecl) *cobra.Command {
	var dir string
	var trust []string
	cmd := &cobra.Command{Use: "show", Short: "Show the routines, rules and notes of the pack in use",
		Long: `Show the generation of a learned pack that scan and watch would use
now: its routines (the hours each series is usually active), learned
rules, notes from people and models, paused entries, the change history
and how full each limit is.

Only generations that pass --trust (or learned.verify in --config) are
considered. Use 'k8g learn list' to see every generation.

See docs/learning.md.`,
		Example: `# Show the pack in use
k8g learn show --dir ~/k8g-learned/prod
# Show it as JSON, accepting only generations signed by a trusted key
k8g learn show --dir ~/k8g-learned/prod --trust ~/.k8g/learn.key.pub -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if dir == "" {
				return fail(2, "requires --dir")
			}
			trusted, err := decl.trusted(cmd.Context(), "--trust", trust)
			if err != nil {
				return err
			}
			p, skipped, err := learn.CurrentTrusted(dir, time.Now(), trusted)
			// Skipped generations go to the log, so structured output stays
			// parseable; they are also listed in it.
			logSkipped(cmd.Context(), dir, skipped)
			if err != nil {
				return fail(1, err.Error())
			}
			sigState, keyID := signatureState(p, trusted)
			if keyID == "-" {
				keyID = ""
			}
			if *output == "json" || *output == "yaml" {
				type skip struct {
					Generation int    `json:"generation"`
					Reason     string `json:"reason"`
				}
				var skips []skip
				for _, s := range skipped {
					skips = append(skips, skip{s.Generation, s.Err.Error()})
				}
				return writeStructured(out, *output, struct {
					Manifest   learnedpack.Manifest   `json:"manifest"`
					Rules      []string               `json:"rules"`
					Routines   *routine.File          `json:"routines,omitempty"`
					Provenance learnedpack.Provenance `json:"provenance"`
					Limits     []learn.Use            `json:"limits"`
					Signature  string                 `json:"signature"`
					KeyID      string                 `json:"keyId,omitempty"`
					Skipped    []skip                 `json:"skipped,omitempty"`
				}{p.Manifest, p.Rules.IDs(), p.Routines, p.Provenance, learn.Usage(p), sigState, keyID, skips})
			}
			fmt.Fprintf(out, "Generation %d, written %s by K8G %s\n", p.Manifest.Generation, p.Manifest.CreatedAt.Format(time.RFC3339), p.Manifest.K8GVersion)
			if keyID != "" {
				fmt.Fprintf(out, "Signature: %s (key %s)\n", sigState, keyID)
			} else {
				fmt.Fprintf(out, "Signature: %s\n", sigState)
			}
			if ids := p.Rules.IDs(); len(ids) > 0 {
				fmt.Fprintln(out, "Rules: "+strings.Join(sortedRows(ids, strings.Compare), ", "))
			}
			if p.Routines != nil {
				loc, _ := p.Routines.Location()
				if err := printRoutines(out, "text", *p.Routines, loc); err != nil {
					return err
				}
			}
			for _, n := range sortedRows(p.Provenance.Notes, func(a, b learnedpack.Note) int { return cmp.Compare(a.Entry, b.Entry) }) {
				if n.Provider == learn.OperatorProvider {
					fmt.Fprintf(out, "Note on %s (by a person): %s\n", n.Entry, n.Text)
				} else {
					fmt.Fprintf(out, "AI note on %s (model %s, unverified): %s\n", n.Entry, n.Model, n.Text)
				}
			}
			if len(p.Manifest.Paused) > 0 {
				fmt.Fprintln(out, "Paused: "+strings.Join(sortedRows(p.Manifest.Paused, strings.Compare), ", "))
			}
			if len(p.Provenance.Changes) > 0 {
				fmt.Fprintln(out)
				w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
				fmt.Fprintln(w, "CHANGED AT\tBY\tGENERATION\tCHANGE")
				for _, c := range changeRows(p.Provenance.Changes, 20) {
					fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", c.At.UTC().Format(time.RFC3339), c.By, c.Generation, c.Action)
				}
				if err := w.Flush(); err != nil {
					return err
				}
			}
			for _, r := range p.Provenance.Reorganized {
				fmt.Fprintln(out, "Reorganized: "+r)
			}
			fmt.Fprintln(out)
			if err := printLimits(out, learn.Usage(p)); err != nil {
				return err
			}
			fmt.Fprintln(out, "Turn it off with --learned off or K8G_LEARNED=off; leave one entry out with --learned-disable")
			return nil
		}}
	cmd.Flags().StringVar(&dir, "dir", "", "Learned pack directory")
	registerTrust(cmd, &trust)
	return cmd
}

// learnEntriesCommand is pause, resume or delete: each writes the next
// generation with the change.
func learnEntriesCommand(out io.Writer, decl *learnedDecl, use, short, long string, apply func(*learn.Draft, []string) error) *cobra.Command {
	var dir, signKey string
	var trust []string
	cmd := &cobra.Command{Use: use + " ENTRY...", Short: short,
		Long: long + `

An ENTRY is a rule ID (local.<name>) or routine:<series>, as
'k8g learn show' lists them. The change is written as a new generation
of the pack, signed with --sign-key when signing is on.

See docs/learning.md.`,
		Example: "# " + strings.ToUpper(use[:1]) + use[1:] + " the restarts routine\n" +
			"k8g learn " + use + " --dir ~/k8g-learned/prod routine:restarts\n" +
			"# " + strings.ToUpper(use[:1]) + use[1:] + " a learned rule and a routine at once\n" +
			"k8g learn " + use + " --dir ~/k8g-learned/prod \\\n  local.payments-config-pending routine:restarts",
		Args: cobra.RangeArgs(1, 64), RunE: func(cmd *cobra.Command, args []string) error {
			for _, a := range args {
				if !learnedpack.EntryPattern.MatchString(a) {
					return fail(2, "invalid entry "+a+": use local.<name> or routine:<series>")
				}
			}
			return deriveGeneration(cmd.Context(), out, decl, dir, signKey, trust, use, func(d *learn.Draft) error { return apply(d, args) })
		}}
	cmd.Flags().StringVar(&dir, "dir", "", "Learned pack directory")
	registerSignKey(cmd, &signKey)
	registerTrust(cmd, &trust)
	return cmd
}

// deriveGeneration applies change to the generation in use and writes the
// result as the next one.
func deriveGeneration(ctx context.Context, out io.Writer, decl *learnedDecl, dir, signKey string, trust []string, what string, change func(*learn.Draft) error) error {
	if dir == "" {
		return fail(2, "requires --dir")
	}
	signer, err := decl.signer(ctx, signKey)
	if err != nil {
		return err
	}
	trusted, err := decl.trusted(ctx, "--trust", trust)
	if err != nil {
		return err
	}
	release, err := lockPack(ctx, dir, false)
	if err != nil {
		return err
	}
	defer release()
	now := time.Now()
	p, skipped, err := learn.Source(dir, now, signer.Keys(trusted))
	logSkipped(ctx, dir, skipped)
	if err != nil {
		return fail(1, err.Error())
	}
	if err := signer.Check(p); err != nil {
		return fail(2, err.Error())
	}
	d := learn.DraftOf(p)
	if err := change(d); err != nil {
		return fail(2, err.Error())
	}
	by := actor()
	n, err := learn.Commit(dir, d, by, Version, now, signer)
	if err != nil {
		if errors.Is(err, learnedpack.ErrNoSpace) {
			return packWriteFailed(ctx, dir, err)
		}
		return fail(1, err.Error())
	}
	for _, a := range d.Actions {
		logx.From(ctx).Named("learn").Infof("learned pack %s changed by %s: %s (generation %d)", dir, by, a, n)
	}
	pruneGenerations(ctx, dir, p.Manifest.Keep, signer.Keys(trusted))
	warnLimits(ctx, dir)
	fmt.Fprintf(out, "Wrote generation %d to %s (%s, from generation %d); undo with 'k8g learn rollback --dir %s --to %d'\n", n, dir, what, p.Manifest.Generation, dir, p.Manifest.Generation)
	return nil
}

func learnEditCommand(out io.Writer, output *string, decl *learnedDecl) *cobra.Command {
	var dir, rulesFile, signKey string
	var trust []string
	var notes, positive, healthy []string
	var minPositive int
	cmd := &cobra.Command{Use: "edit", Short: "Add gated rules or set notes on learned entries",
		Long: `Add local rules to a learned pack, or write a person's note on an
entry. The change is written as a new generation.

Rules from --rules must first pass the same replay gate as 'k8g rules
check': each rule must fire in at least --min-positive of the --positive
bundles (saved snapshots of the problem) and in none of the --healthy
ones. A rule with the same ID as a learned one replaces it.

A note (--note ENTRY=text) is free text a person attaches to a routine or
rule, for example why it exists; empty text removes it.

See docs/learning.md and docs/local-rules.md.`,
		Example: `# Add the rules of a file that fire on both broken snapshots only
k8g learn edit --dir ~/k8g-learned/prod --rules rules.json \
  --positive broken-1.json --positive broken-2.json --healthy ok-1.json
# Explain a routine for the next person on call
k8g learn edit --dir ~/k8g-learned/prod \
  --note 'routine:restarts=nightly batch restarts workers at 02:00'`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if rulesFile == "" && len(notes) == 0 {
				return fail(2, "requires --rules or --note")
			}
			var rules *localrules.File
			if rulesFile != "" {
				if len(positive) == 0 || len(healthy) == 0 || len(positive)+len(healthy) > maxGateBundles {
					return fail(2, "--rules requires --positive and --healthy bundles (at most 200 in all): a learned rule must pass the replay gate")
				}
				// Read once: the bytes gated are the bytes stored.
				now := time.Now()
				raw, err := localrules.ReadFile(rulesFile)
				if err != nil {
					return fail(2, "invalid --rules: "+err.Error())
				}
				s, err := localrules.Parse(raw, now)
				if err != nil {
					return fail(2, "invalid --rules: "+err.Error())
				}
				pos, err := loadGateBundles(positive)
				if err != nil {
					return err
				}
				ok, err := loadGateBundles(healthy)
				if err != nil {
					return err
				}
				g := s.Check(pos, ok, minPositive, now)
				if !g.Passed {
					for _, r := range g.Rules {
						if !r.Passed {
							fmt.Fprintf(out, "%s: %s\n", r.ID, r.Reason)
						}
					}
					return fail(3, "the rules did not pass the replay gate; nothing was written")
				}
				rules = new(localrules.File)
				if err := json.Unmarshal(raw, rules); err != nil {
					return fail(2, err.Error())
				}
			}
			return deriveGeneration(cmd.Context(), out, decl, dir, signKey, trust, "edit", func(d *learn.Draft) error {
				if rules != nil {
					if err := d.PutRules(*rules); err != nil {
						return err
					}
				}
				for _, n := range notes {
					entry, text, ok := strings.Cut(n, "=")
					if !ok || !learnedpack.EntryPattern.MatchString(entry) {
						return errors.New("--note must be ENTRY=text")
					}
					if err := d.Annotate(entry, text); err != nil {
						return err
					}
				}
				return nil
			})
		}}
	cmd.Flags().StringVar(&dir, "dir", "", "Learned pack directory")
	cmd.Flags().StringVar(&rulesFile, "rules", "", "Rules file ("+localrules.SchemaVersion+") to add; a rule with the same ID replaces the learned one")
	cmd.Flags().StringArrayVar(&positive, "positive", nil, "Repeatable: a saved bundle of the problem; required with --rules")
	cmd.Flags().StringArrayVar(&healthy, "healthy", nil, "Repeatable: a saved bundle of the cluster working normally; no rule may fire in it")
	cmd.Flags().IntVar(&minPositive, "min-positive", 2, "How many --positive bundles each rule must fire in")
	cmd.Flags().StringArrayVar(&notes, "note", nil, "Repeatable ENTRY=text: a person's note on an entry; empty text removes the note")
	registerSignKey(cmd, &signKey)
	registerTrust(cmd, &trust)
	return cmd
}

func learnRollbackCommand(out io.Writer, decl *learnedDecl) *cobra.Command {
	var dir, signKey string
	var trust []string
	var to int
	cmd := &cobra.Command{Use: "rollback", Short: "Restore an older generation as the next one",
		Long: `Copy the content of an older generation (--to) into a new generation,
which then is the one in use. Nothing is deleted, so a rollback can itself
be undone; the command prints how.

Use 'k8g learn list' to find the generation to restore.

See docs/learning.md.`,
		Example: `# See the generations, then restore generation 3
k8g learn list --dir ~/k8g-learned/prod
k8g learn rollback --dir ~/k8g-learned/prod --to 3`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if dir == "" || to < 1 {
				return fail(2, "requires --dir and --to")
			}
			signer, err := decl.signer(cmd.Context(), signKey)
			if err != nil {
				return err
			}
			trusted, err := decl.trusted(cmd.Context(), "--trust", trust)
			if err != nil {
				return err
			}
			release, err := lockPack(cmd.Context(), dir, false)
			if err != nil {
				return err
			}
			defer release()
			by := actor()
			// The generation in use now, which undoing restores.
			var before int
			if src, _, err := learn.Source(dir, time.Now(), signer.Keys(trusted)); err == nil {
				before = src.Manifest.Generation
			}
			n, err := learn.Rollback(dir, to, by, Version, time.Now(), signer, trusted)
			if err != nil {
				if errors.Is(err, learnedpack.ErrNoSpace) {
					return packWriteFailed(cmd.Context(), dir, err)
				}
				return fail(1, err.Error())
			}
			logx.From(cmd.Context()).Named("learn").Infof("learned pack %s changed by %s: rolled back to generation %d (generation %d)", dir, by, to, n)
			if cur, _, err := learn.Current(dir, time.Now()); err == nil {
				pruneGenerations(cmd.Context(), dir, cur.Manifest.Keep, signer.Keys(trusted))
			}
			fmt.Fprintf(out, "Wrote generation %d to %s (rollback, the content of generation %d); undo with 'k8g learn rollback --dir %s --to %d'\n", n, dir, to, dir, before)
			return nil
		}}
	cmd.Flags().StringVar(&dir, "dir", "", "Learned pack directory")
	cmd.Flags().IntVar(&to, "to", 0, "Generation number to restore, as 'k8g learn list' shows it")
	registerSignKey(cmd, &signKey)
	registerTrust(cmd, &trust)
	return cmd
}

func learnListCommand(out io.Writer, output *string, decl *learnedDecl) *cobra.Command {
	var dir string
	var trust []string
	cmd := &cobra.Command{Use: "list", Short: "List a pack's generations and which one is in use",
		Long: `List every generation in a learned pack directory with when it was
written, how many rules, series and paused entries it holds, its
signature and whether it is the one in use. A generation that fails to
read is marked unreadable, and one not signed by a --trust key is marked
skipped.

See docs/learning.md.`,
		Example: `# List the generations of a pack
k8g learn list --dir ~/k8g-learned/prod
# Check which generations a trusted key signed
k8g learn list --dir ~/k8g-learned/prod --trust ~/.k8g/learn.key.pub`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if dir == "" {
				return fail(2, "requires --dir")
			}
			now := time.Now()
			gens, err := learn.Generations(dir)
			if err != nil {
				return fail(1, err.Error())
			}
			trusted, err := decl.trusted(cmd.Context(), "--trust", trust)
			if err != nil {
				return err
			}
			current, _, _ := learn.CurrentTrusted(dir, now, trusted)
			type row struct {
				Generation int       `json:"generation"`
				Written    time.Time `json:"written,omitzero"`
				Rules      int       `json:"rules"`
				Series     int       `json:"routineSeries"`
				Paused     int       `json:"paused"`
				Signature  string    `json:"signature"`
				KeyID      string    `json:"keyId,omitempty"`
				State      string    `json:"state"`
			}
			var rows []row
			for _, g := range gens {
				p, err := learnedpack.Read(g.Dir, now)
				if err != nil {
					rows = append(rows, row{Generation: g.Number, Signature: "-", State: "unreadable"})
					logx.From(cmd.Context()).Named("learn").Warnf("generation %d in %s is unreadable: %v", g.Number, dir, err)
					continue
				}
				r := row{Generation: g.Number, Written: p.Manifest.CreatedAt.UTC(), Rules: p.Rules.Len(), Paused: len(p.Manifest.Paused), State: "-"}
				if p.Routines != nil {
					r.Series = len(p.Routines.Series)
				}
				r.Signature, r.KeyID = signatureState(p, trusted)
				switch {
				case current != nil && current.Manifest.Generation == g.Number:
					r.State = "current"
				case r.Signature == "untrusted":
					// Readers that trust these keys never use it.
					r.State = "skipped"
				}
				rows = append(rows, r)
			}
			if *output == "json" || *output == "yaml" {
				for i := range rows {
					if rows[i].KeyID == "-" {
						rows[i].KeyID = ""
					}
				}
				return writeStructured(out, *output, struct {
					Dir         string `json:"dir"`
					Generations []row  `json:"generations"`
				}{dir, rows})
			}
			w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "GENERATION\tWRITTEN\tRULES\tROUTINE SERIES\tPAUSED\tSIGNATURE\tKEY\tSTATE")
			for _, r := range rows {
				written, key := "-", r.KeyID
				if !r.Written.IsZero() {
					written = r.Written.Format(time.RFC3339)
				}
				if key == "" {
					key = "-"
				}
				if r.State == "unreadable" {
					fmt.Fprintf(w, "%d\t-\t-\t-\t-\t-\t-\tunreadable\n", r.Generation)
					continue
				}
				fmt.Fprintf(w, "%d\t%s\t%d\t%d\t%d\t%s\t%s\t%s\n", r.Generation, written, r.Rules, r.Series, r.Paused, r.Signature, key, r.State)
			}
			return w.Flush()
		}}
	cmd.Flags().StringVar(&dir, "dir", "", "Learned pack directory")
	registerTrust(cmd, &trust)
	return cmd
}

// actor names who runs this command for the change history: the OS
// account, and the host it runs on.
func actor() string {
	name := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		name += "@" + h
	}
	return name
}

// keptPaused carries pauses over to a rebuilt generation, for the
// routine entries it still has.
func keptPaused(paused []string, res learn.Result) []string {
	var out []string
	for _, p := range paused {
		if name, ok := strings.CutPrefix(p, "routine:"); ok {
			if _, found := res.Routines.Find(name); !found {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

// pruneGenerations keeps the newest keep generations (the default when
// 0) and logs what it removed.
func pruneGenerations(ctx context.Context, dir string, keep int, keys []ed25519.PublicKey) {
	if keep == 0 {
		keep = learn.DefaultKeep
	}
	log := logx.From(ctx).Named("learn")
	removed, err := learn.Prune(dir, keep, time.Now(), keys)
	if err != nil {
		log.Warnf("could not remove old generations in %s: %v", dir, err)
	}
	for _, r := range removed {
		log.Infof("removed %s from %s (keeping the newest %d generations)", r, dir, keep)
	}
}

func learnServeCommand(decl *learnedDecl) *cobra.Command {
	var dirs, disabled, trust []string
	var listen string
	var reload time.Duration
	cmd := &cobra.Command{Use: "serve", Short: "Serve learned packs to K8G instances over gRPC",
		Long: `Serve one or more learned packs as an external analyzer, so every K8G
instance watching a cluster uses the same learning without a copy of the
pack. Learned rules come back as advisory findings and routines as
context; scan and watch connect to it with --external-analyzer
learned=<address>.

It is read-only and local only: it listens on a Unix socket or a loopback
address (never a network address), reads packs and nothing else, and
never calls a model or the cluster. It looks for a new generation on every
reload (--reload) and keeps serving the previous one if a new one fails
to read.

See docs/learning.md.`,
		Example: `# Serve two packs on a Unix socket shared with a sidecar
k8g learn serve --dir /packs/prod --dir /packs/payments \
  --listen unix:///run/k8g/learned.sock
# Use it from watch
k8g watch -A --external-analyzer learned=unix:///run/k8g/learned.sock
# Serve on loopback, leaving one routine out
k8g learn serve --dir ~/k8g-learned/prod --listen 127.0.0.1:9443 \
  --disable routine:restarts`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if len(dirs) == 0 || listen == "" {
				return fail(2, "requires --dir and --listen")
			}
			if len(dirs) > maxLearnedPacks {
				return fail(2, fmt.Sprintf("at most %d --dir", maxLearnedPacks))
			}
			if reload < time.Second || reload > time.Hour {
				return fail(2, "--reload must be 1s..1h")
			}
			if err := learnedplugin.CheckAddress(listen); err != nil {
				return fail(2, err.Error())
			}
			log := logx.From(cmd.Context()).Named("learn-serve")
			trusted, err := decl.trusted(cmd.Context(), "--trust", trust)
			if err != nil {
				return err
			}
			trust := "off"
			if len(trusted) > 0 {
				trust = fmt.Sprintf("%d key(s) required", len(trusted))
			}
			disabledField := "none"
			if len(disabled) > 0 {
				disabledField = strings.Join(disabled, ", ")
			}
			fields := []logx.Field{logx.F("listen", listen), logx.F("packs", strings.Join(dirs, ", ")), logx.F("disabled", disabledField), logx.F("trust", trust), logx.F("reload", reload)}
			return runLogged(cmd, log, "learn serve", fields, func() error {
				srv, err := learnedplugin.New(learnedplugin.Options{Dirs: dirs, Disabled: disabled, Trusted: trusted, Reload: reload, Version: Version, Log: log})
				if err != nil {
					return fail(1, err.Error())
				}
				ln, err := learnedplugin.Listen(listen)
				if err != nil {
					return fail(1, err.Error())
				}
				gs := grpc.NewServer(
					grpc.Creds(local.NewCredentials()),
					grpc.MaxRecvMsgSize(extanalyzer.MaxSendBytes),
					grpc.MaxSendMsgSize(extanalyzer.MaxRecvBytes),
					grpc.MaxConcurrentStreams(16),
					grpc.ConnectionTimeout(10*time.Second),
				)
				analyzerpb.RegisterAnalyzerServer(gs, srv)
				go func() {
					<-cmd.Context().Done()
					gs.GracefulStop()
				}()
				log.Infof("serving %d learned pack(s) on %s; K8G uses it with --external-analyzer %s=%s, and --learned off skips it", len(dirs), ln.Addr(), learnedplugin.Name, listen)
				if err := gs.Serve(ln); err != nil {
					return fail(1, err.Error())
				}
				return nil
			})
		}}
	cmd.Flags().StringArrayVar(&dirs, "dir", nil, "Repeatable: a learned pack directory to serve")
	cmd.Flags().StringVar(&listen, "listen", "", "Address to listen on: unix:///absolute/path.sock or a loopback host:port, never a network one")
	cmd.Flags().StringArrayVar(&disabled, "disable", nil, "Repeatable: an entry not to serve, a rule ID (local.<name>) or routine:<series>")
	registerTrust(cmd, &trust)
	cmd.Flags().DurationVar(&reload, "reload", learnedplugin.DefaultReload, "How often to look for a new generation (1s..1h); a bad one leaves the previous in use")
	return cmd
}

// printLimits shows how full each limit of a pack is. Past a limit the
// next write reorganizes the pack (see 'k8g learn build --max-series').
func printLimits(out io.Writer, uses []learn.Use) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "LIMIT\tUSED\tMAX\tSTATE")
	for _, u := range limitRows(uses) {
		fmt.Fprintf(w, "%s\t%d\t%d\t%s\n", u.Item, u.Used, u.Limit, limitState(u))
	}
	return w.Flush()
}

// limitState is full at the limit, near from learn.NearShare of it and ok
// below.
func limitState(u learn.Use) string {
	switch {
	case u.Used >= u.Limit:
		return "full"
	case u.Near():
		return "near"
	}
	return "ok"
}

// limitRows lists limits with room first, as doctor lists working checks,
// then full and near ones; by name within each.
func limitRows(uses []learn.Use) []learn.Use {
	return sortedRows(uses, func(a, b learn.Use) int {
		return cmp.Or(cmp.Compare(rankOf(limitState(a), "ok", "full", "near"), rankOf(limitState(b), "ok", "full", "near")), cmp.Compare(a.Item, b.Item))
	})
}

// outcomeRows lists the series whose routines were kept first, then by
// series name.
func outcomeRows(outcomes []learn.Outcome) []learn.Outcome {
	rank := func(o learn.Outcome) int {
		if o.Kept {
			return 0
		}
		return 1
	}
	return sortedRows(outcomes, func(a, b learn.Outcome) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.Series, b.Series))
	})
}

// changeRows is the newest n changes of a pack's history, newest first.
func changeRows(changes []learnedpack.Change, n int) []learnedpack.Change {
	if len(changes) > n {
		changes = changes[len(changes)-n:]
	}
	rows := slices.Clone(changes)
	// Reversed first so that changes recorded at the same instant list the
	// last recorded first.
	slices.Reverse(rows)
	slices.SortStableFunc(rows, func(a, b learnedpack.Change) int {
		return cmp.Or(b.At.Compare(a.At), cmp.Compare(b.Generation, a.Generation))
	})
	return rows
}

// warnLimits logs, for whoever runs K8G, the limits a pack just written
// is close to.
func warnLimits(ctx context.Context, dir string) {
	p, _, err := learn.Current(dir, time.Now())
	if err != nil {
		return
	}
	for _, u := range learn.Usage(p) {
		if u.Near() {
			logx.From(ctx).Named("learn").Warnf("learned pack %s generation %d uses %d of %d %s: past the limit the next write drops the least useful entries (see 'k8g learn show --dir %s')", dir, p.Manifest.Generation, u.Used, u.Limit, u.Item, dir)
		}
	}
}

// registerSignKey adds --sign-key to a command that writes generations.
func registerSignKey(cmd *cobra.Command, signKey *string) {
	cmd.Flags().StringVar(signKey, "sign-key", "", "Key from 'k8g learn keygen' that signs the new generation, or off; must match learned.signing in --config")
}

func learnKeygenCommand(out io.Writer) *cobra.Command {
	var path string
	cmd := &cobra.Command{Use: "keygen", Short: "Create a key pair for signing learned packs",
		Long: `Create an Ed25519 key pair for signing learned packs. The private key
is written owner-only (0600) and is what --sign-key uses on the commands
that write generations. The public key is written beside it as .pub: give
it to readers (--learned-trust on scan and watch, --trust on learn
commands, or trustedKeys in --config). Existing files are never
overwritten.

See docs/learning.md.`,
		Example: `# Create ~/.k8g/learn.key and ~/.k8g/learn.key.pub
k8g learn keygen --out ~/.k8g/learn.key`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if path == "" {
				return fail(2, "requires --out")
			}
			pub, err := learnedpack.GenerateKey(path)
			if err != nil {
				return fail(1, err.Error())
			}
			logx.From(cmd.Context()).Named("learn").Infof("learned pack signing key %s created by %s at %s", learnedpack.KeyID(pub), actor(), path)
			fmt.Fprintf(out, "Key %s\nPrivate key: %s (keep it private; sign with --sign-key)\nPublic key:  %s.pub (give it to readers: --learned-trust on scan and watch, --trust on learn commands, or trustedKeys in --config)\n", learnedpack.KeyID(pub), path, path)
			return nil
		}}
	cmd.Flags().StringVar(&path, "out", "", "Path of the new private key; the public key goes beside it as .pub (neither may exist)")
	return cmd
}

// registerTrust adds --trust to a command that reads generations.
func registerTrust(cmd *cobra.Command, trust *[]string) {
	cmd.Flags().StringArrayVar(trust, "trust", nil, "Repeatable public key file: use only generations it signed, or off; must match learned.verify in --config")
}

// logSkipped warns about the generations a command passed over.
func logSkipped(ctx context.Context, dir string, skipped []learn.Skipped) {
	for _, s := range skipped {
		logx.From(ctx).Named("learn").Warnf("learned pack generation %d in %s skipped: %v", s.Generation, dir, s.Err)
	}
}

// lockPack takes the pack's writer lock, saying so when it has to wait for
// another writer; create is for writers that may start a pack.
func lockPack(ctx context.Context, dir string, create bool) (func(), error) {
	release, err := learn.Lock(ctx, dir, 0, create)
	if err == nil {
		return release, nil
	}
	if !errors.Is(err, learn.ErrLocked) {
		return nil, fail(1, err.Error())
	}
	logx.From(ctx).Named("learn").Infof("waiting up to %s for another k8g learn command writing %s", learn.LockWait, dir)
	if release, err = learn.Lock(ctx, dir, learn.LockWait, create); err != nil {
		return nil, fail(1, err.Error())
	}
	return release, nil
}
