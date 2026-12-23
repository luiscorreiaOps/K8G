package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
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

func learnCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "learn", Short: "Learn this cluster's routines into a learned pack (a durable directory of generations, independent of --db) and inspect it"}
	root.AddCommand(learnBuildCommand(out, output), learnShowCommand(out, output), learnListCommand(out),
		learnEntriesCommand(out, "pause", "Pause learned entries: they stay in the pack but are not used until resumed", (*learn.Draft).Pause),
		learnEntriesCommand(out, "resume", "Resume paused learned entries", (*learn.Draft).Resume),
		learnEntriesCommand(out, "delete", "Delete learned entries from the next generation (older generations keep them for rollback)", (*learn.Draft).Delete),
		learnEditCommand(out, output), learnRollbackCommand(out), learnServeCommand())
	return root
}

func learnBuildCommand(out io.Writer, output *string) *cobra.Command {
	src := &routineSource{}
	mf := &modelFlags{}
	var dir string
	var holdoutDays, learnDays, keep, maxSeries int
	var reorganize bool
	var dryRun bool
	var until string
	var explainsFlags []string
	cmd := &cobra.Command{Use: "build", Short: "Learn hourly routines from history, keep those that hold on the most recent --holdout-days, and write them as a new pack generation", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		defer mf.setup.close()
		if dir == "" && !dryRun {
			return fail(2, "requires --dir (the learned pack directory) or --dry-run")
		}
		if keep < learn.MinKeep || keep > learn.MaxKeep {
			return fail(2, fmt.Sprintf("--keep must be %d..%d", learn.MinKeep, learn.MaxKeep))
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
			next, n, err := learn.NextDir(dir)
			if err != nil {
				return fail(1, "--dir: "+storageError(err))
			}
			by := actor()
			var rules []byte
			var entries []string
			if prev, _, err := learn.Current(dir, time.Now()); err == nil {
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
			err = learnedpack.Write(next, learnedpack.Contents{Generation: n, K8GVersion: Version, CreatedAt: time.Now(), Rules: rules, Routines: res.Routines, Provenance: res.Provenance, Paused: paused, Keep: keep})
			if err != nil {
				return packWriteFailed(cmd.Context(), next, err)
			}
			written, gen = next, n
			logx.From(cmd.Context()).Named("learn").Infof("learned pack %s changed by %s: built generation %d", dir, by, n)
			warnLimits(cmd.Context(), dir)
			pruneGenerations(cmd.Context(), dir, keep)
		}
		return printLearn(out, *output, res, loc, written, gen, holdoutDays)
	}}
	src.register(cmd)
	cmd.Flags().Lookup("days").DefValue = "56"
	_ = cmd.Flags().Set("days", "56")
	mf.registerConnection(cmd, "Optional model for notes that name each learned routine (e.g. a hosted provider with --model-provider); it sees only the computed routine statistics, never resource names, and never decides what is kept", "Model that writes the notes")
	cmd.Flags().DurationVar(&mf.timeout, "model-timeout", 30*time.Second, "Timeout of one note request")
	cmd.Flags().StringVar(&dir, "dir", "", "Learned pack directory: a new generation gen-NNNNNN is written inside it, owner-only, never overwriting an older one")
	cmd.Flags().IntVar(&holdoutDays, "holdout-days", 7, "Length of each held-out window: routines learned from the --learn-days before it must hold on it")
	cmd.Flags().IntVar(&learnDays, "learn-days", learn.DefaultLearnDays, "Recent days a routine is learned from, so learning follows the company as it changes; the rest of --days becomes more held-out windows (walk-forward)")
	cmd.Flags().IntVar(&keep, "keep", learn.DefaultKeep, "Generations to keep in --dir; older ones are removed after a successful write (at least 2, so the previous one stays as a fallback)")
	cmd.Flags().IntVar(&maxSeries, "max-series", routine.MaxSeries, "Most series a generation keeps; past it the series that explained the fewest held-out hours are left out")
	cmd.Flags().BoolVar(&reorganize, "model-reorganize", true, "With --model, past --max-series let the model order the near-tied series at the cut (within 25% of its usefulness); it can never keep a weaker series nor drop a clearly stronger one, and every choice is listed under Reorganized")
	cmd.Flags().StringArrayVar(&explainsFlags, "explains", nil, "Repeatable series=rule-prefix: findings of matching rules (e.g. restarts=behavior.restart or restarts=pod.crash) that come at one of the series' routine hours are marked as such in scan and watch reports; never hidden or lowered")
	cmd.Flags().StringVar(&until, "until", "", "With --dry-run: end the window at this RFC 3339 time instead of now, to backtest how learning would have done earlier")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Learn and judge, print the result, write nothing")
	return cmd
}

// packWriteFailed logs a failed write where the administrator sees it,
// with what to do, and returns the command error.
func packWriteFailed(ctx context.Context, dir string, err error) error {
	log := logx.From(ctx).Named("learn")
	if errors.Is(err, learnedpack.ErrNoSpace) {
		log.Errorf("learned pack not written, disk full, over quota or over a file size limit: %v. Nothing partial was left and the previous generation is still in use. Free space in that file system, lower --keep or --max-series, or point --dir elsewhere", err)
		return fail(1, "learned pack not written: "+err.Error())
	}
	log.Errorf("learned pack %s not written: %v; the previous generation is still in use", dir, err)
	return fail(1, "learned pack not written: "+err.Error())
}

func promFetcher(c *prometheus.Client) learn.Fetcher {
	return func(ctx context.Context, query string, start, end time.Time) ([]routine.Point, error) {
		return fetchHourly(ctx, c, namedQuery{query: query, name: "series"}, start, end)
	}
}

func printLearn(out io.Writer, output string, res learn.Result, loc *time.Location, dir string, gen, holdoutDays int) error {
	if output == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Generation int                    `json:"generation,omitempty"`
			Dir        string                 `json:"dir,omitempty"`
			Outcomes   []learn.Outcome        `json:"outcomes"`
			Provenance learnedpack.Provenance `json:"provenance"`
		}{gen, dir, res.Outcomes, res.Provenance})
	}
	fmt.Fprintf(out, "Routines learned from %s to %s (%s); each held-out window of %d day(s) judged the routines learned before it\n", res.Routines.From.In(loc).Format("2006-01-02"), res.Routines.To.In(loc).Format("2006-01-02"), loc, holdoutDays)
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "SERIES\tKEPT\tWINDOWS HELD\tEXPLAINED\tABOVE\tMISSED\tNO ROUTINE\tREASON")
	for _, o := range res.Outcomes {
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
	for _, o := range res.Outcomes {
		if !o.Kept {
			continue
		}
		fmt.Fprintf(out, "\n%s\n", o.Series)
		for _, r := range o.Routines {
			fmt.Fprintln(out, "  "+r)
		}
		if o.Note != "" {
			fmt.Fprintln(out, "  model note (unverified): "+o.Note)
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

func learnShowCommand(out io.Writer, output *string) *cobra.Command {
	var dir string
	cmd := &cobra.Command{Use: "show", Short: "Show the generation of a learned pack in use: its routines, rules, notes and gates", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if dir == "" {
			return fail(2, "requires --dir")
		}
		p, skipped, err := learn.Current(dir, time.Now())
		for _, s := range skipped {
			fmt.Fprintf(out, "Generation %d skipped: %v\n", s.Generation, s.Err)
		}
		if err != nil {
			return fail(1, err.Error())
		}
		if *output == "json" {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(struct {
				Manifest   learnedpack.Manifest   `json:"manifest"`
				Rules      []string               `json:"rules"`
				Routines   *routine.File          `json:"routines,omitempty"`
				Provenance learnedpack.Provenance `json:"provenance"`
				Limits     []learn.Use            `json:"limits"`
			}{p.Manifest, p.Rules.IDs(), p.Routines, p.Provenance, learn.Usage(p)})
		}
		fmt.Fprintf(out, "Generation %d, written %s by K8G %s\n", p.Manifest.Generation, p.Manifest.CreatedAt.Format(time.RFC3339), p.Manifest.K8GVersion)
		if ids := p.Rules.IDs(); len(ids) > 0 {
			fmt.Fprintln(out, "Rules: "+strings.Join(ids, ", "))
		}
		if p.Routines != nil {
			loc, _ := p.Routines.Location()
			if err := printRoutines(out, "text", *p.Routines, loc); err != nil {
				return err
			}
		}
		for _, n := range p.Provenance.Notes {
			fmt.Fprintf(out, "Note on %s (model %s, unverified): %s\n", n.Entry, n.Model, n.Text)
		}
		if len(p.Manifest.Paused) > 0 {
			fmt.Fprintln(out, "Paused: "+strings.Join(p.Manifest.Paused, ", "))
		}
		if len(p.Provenance.Changes) > 0 {
			fmt.Fprintln(out)
			w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "CHANGED AT\tBY\tGENERATION\tCHANGE")
			changes := p.Provenance.Changes
			if len(changes) > 20 {
				changes = changes[len(changes)-20:]
			}
			for _, c := range changes {
				fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", c.At.Local().Format("2006-01-02 15:04"), c.By, c.Generation, c.Action)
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
	return cmd
}

// learnEntriesCommand is pause, resume or delete: each writes the next
// generation with the change.
func learnEntriesCommand(out io.Writer, use, short string, apply func(*learn.Draft, []string) error) *cobra.Command {
	var dir string
	cmd := &cobra.Command{Use: use + " ENTRY...", Short: short + "; an entry is a rule ID (local.<name>) or routine:<series>, as 'k8g learn show' lists them", Args: cobra.RangeArgs(1, 64), RunE: func(cmd *cobra.Command, args []string) error {
		for _, a := range args {
			if !learnedpack.EntryPattern.MatchString(a) {
				return fail(2, "invalid entry "+a+": use local.<name> or routine:<series>")
			}
		}
		return deriveGeneration(cmd.Context(), out, dir, use, func(d *learn.Draft) error { return apply(d, args) })
	}}
	cmd.Flags().StringVar(&dir, "dir", "", "Learned pack directory")
	return cmd
}

// deriveGeneration applies change to the generation in use and writes the
// result as the next one.
func deriveGeneration(ctx context.Context, out io.Writer, dir, what string, change func(*learn.Draft) error) error {
	if dir == "" {
		return fail(2, "requires --dir")
	}
	now := time.Now()
	p, _, err := learn.Current(dir, now)
	if err != nil {
		return fail(1, err.Error())
	}
	d := learn.DraftOf(p)
	if err := change(d); err != nil {
		return fail(2, err.Error())
	}
	by := actor()
	n, err := learn.Commit(dir, d, by, Version, now)
	if err != nil {
		if errors.Is(err, learnedpack.ErrNoSpace) {
			return packWriteFailed(ctx, dir, err)
		}
		return fail(1, err.Error())
	}
	for _, a := range d.Actions {
		logx.From(ctx).Named("learn").Infof("learned pack %s changed by %s: %s (generation %d)", dir, by, a, n)
	}
	pruneGenerations(ctx, dir, p.Manifest.Keep)
	warnLimits(ctx, dir)
	fmt.Fprintf(out, "%s: wrote generation %d from generation %d; undo with 'k8g learn rollback --dir %s --to %d'\n", what, n, p.Manifest.Generation, dir, p.Manifest.Generation)
	return nil
}

func learnEditCommand(out io.Writer, output *string) *cobra.Command {
	var dir, rulesFile string
	var notes, positive, healthy []string
	var minPositive int
	cmd := &cobra.Command{Use: "edit", Short: "Add or replace learned rules from a rules file that passes the replay gate, or set a person's note on an entry", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if rulesFile == "" && len(notes) == 0 {
			return fail(2, "requires --rules or --note")
		}
		var rules *localrules.File
		if rulesFile != "" {
			if len(positive) == 0 || len(healthy) == 0 || len(positive)+len(healthy) > maxGateBundles {
				return fail(2, "--rules requires --positive and --healthy bundles (at most 200 in all): a learned rule must pass the replay gate")
			}
			now := time.Now()
			s, err := localrules.Load(rulesFile, now)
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
				return fail(1, "the rules did not pass the replay gate; nothing was written")
			}
			raw, err := os.ReadFile(rulesFile)
			if err != nil {
				return fail(2, err.Error())
			}
			rules = new(localrules.File)
			if err := json.Unmarshal(raw, rules); err != nil {
				return fail(2, err.Error())
			}
		}
		return deriveGeneration(cmd.Context(), out, dir, "edit", func(d *learn.Draft) error {
			if rules != nil {
				d.PutRules(*rules)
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
	cmd.Flags().StringVar(&rulesFile, "rules", "", "Rules file ("+localrules.SchemaVersion+") whose rules are added, or replace learned rules with the same ID")
	cmd.Flags().StringArrayVar(&positive, "positive", nil, "Repeatable: a saved bundle of the problem the rules describe")
	cmd.Flags().StringArrayVar(&healthy, "healthy", nil, "Repeatable: a saved bundle of the cluster working normally")
	cmd.Flags().IntVar(&minPositive, "min-positive", 2, "Positive bundles each rule must fire in")
	cmd.Flags().StringArrayVar(&notes, "note", nil, "Repeatable ENTRY=text: a person's note on an entry (empty text removes it)")
	return cmd
}

func learnRollbackCommand(out io.Writer) *cobra.Command {
	var dir string
	var to int
	cmd := &cobra.Command{Use: "rollback", Short: "Write an older generation's content as the next generation (a rollback is itself undoable)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if dir == "" || to < 1 {
			return fail(2, "requires --dir and --to")
		}
		by := actor()
		n, err := learn.Rollback(dir, to, by, Version, time.Now())
		if err != nil {
			if errors.Is(err, learnedpack.ErrNoSpace) {
				return packWriteFailed(cmd.Context(), dir, err)
			}
			return fail(1, err.Error())
		}
		logx.From(cmd.Context()).Named("learn").Infof("learned pack %s changed by %s: rolled back to generation %d (generation %d)", dir, by, to, n)
		if cur, _, err := learn.Current(dir, time.Now()); err == nil {
			pruneGenerations(cmd.Context(), dir, cur.Manifest.Keep)
		}
		fmt.Fprintf(out, "rolled back: generation %d now has the content of generation %d\n", n, to)
		return nil
	}}
	cmd.Flags().StringVar(&dir, "dir", "", "Learned pack directory")
	cmd.Flags().IntVar(&to, "to", 0, "Generation whose content to restore")
	return cmd
}

func learnListCommand(out io.Writer) *cobra.Command {
	var dir string
	cmd := &cobra.Command{Use: "list", Short: "List the generations of a learned pack directory and which one is current (in use)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if dir == "" {
			return fail(2, "requires --dir")
		}
		now := time.Now()
		gens, err := learn.Generations(dir)
		if err != nil {
			return fail(1, err.Error())
		}
		current, _, _ := learn.Current(dir, now)
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "GENERATION\tWRITTEN\tRULES\tROUTINE SERIES\tPAUSED\tSTATE")
		for _, g := range gens {
			p, err := learnedpack.Read(g.Dir, now)
			if err != nil {
				fmt.Fprintf(w, "%d\t-\t-\t-\t-\tunreadable\n", g.Number)
				logx.From(cmd.Context()).Named("learn").Warnf("generation %d in %s is unreadable: %v", g.Number, dir, err)
				continue
			}
			series, state := 0, ""
			if p.Routines != nil {
				series = len(p.Routines.Series)
			}
			if current != nil && current.Manifest.Generation == g.Number {
				state = "current"
			}
			fmt.Fprintf(w, "%d\t%s\t%d\t%d\t%d\t%s\n", g.Number, p.Manifest.CreatedAt.Format(time.RFC3339), p.Rules.Len(), series, len(p.Manifest.Paused), state)
		}
		return w.Flush()
	}}
	cmd.Flags().StringVar(&dir, "dir", "", "Learned pack directory")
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
func pruneGenerations(ctx context.Context, dir string, keep int) {
	if keep == 0 {
		keep = learn.DefaultKeep
	}
	log := logx.From(ctx).Named("learn")
	removed, err := learn.Prune(dir, keep)
	if err != nil {
		log.Warnf("could not remove old generations in %s: %v", dir, err)
	}
	for _, r := range removed {
		log.Infof("removed %s from %s (keeping the newest %d generations)", r, dir, keep)
	}
}

func learnServeCommand() *cobra.Command {
	var dirs, disabled []string
	var listen string
	var reload time.Duration
	cmd := &cobra.Command{Use: "serve", Short: "Serve learned packs to K8G instances as an external analyzer over gRPC: rules as advisory findings and routines as context; read-only, local only", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if len(dirs) == 0 || listen == "" {
			return fail(2, "requires --dir and --listen")
		}
		if len(dirs) > maxLearnedPacks {
			return fail(2, fmt.Sprintf("at most %d --dir", maxLearnedPacks))
		}
		if reload < time.Second || reload > time.Hour {
			return fail(2, "--reload must be 1s..1h")
		}
		log := logx.From(cmd.Context()).Named("learn-serve")
		srv, err := learnedplugin.New(learnedplugin.Options{Dirs: dirs, Disabled: disabled, Reload: reload, Version: Version, Log: log})
		if err != nil {
			return fail(1, err.Error())
		}
		ln, err := learnedplugin.Listen(listen)
		if err != nil {
			return fail(2, err.Error())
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
		log.Infof("serving %d learned pack(s) on %s; K8G uses it with --external-analyzer %s=%s, and --learned off skips it", len(dirs), listen, learnedplugin.Name, listen)
		if err := gs.Serve(ln); err != nil {
			return fail(1, err.Error())
		}
		log.Infof("stopped")
		return nil
	}}
	cmd.Flags().StringArrayVar(&dirs, "dir", nil, "Repeatable: a learned pack directory to serve")
	cmd.Flags().StringVar(&listen, "listen", "", "unix:///absolute/path.sock (for a sidecar sharing the directory) or a loopback host:port; never a network address")
	cmd.Flags().StringArrayVar(&disabled, "disable", nil, "Repeatable: a learned entry not to serve, a rule ID or routine:<series>")
	cmd.Flags().DurationVar(&reload, "reload", learnedplugin.DefaultReload, "How often to look for a new generation; a pack that fails to read keeps the previous one in use")
	return cmd
}

// printLimits shows how full each limit of a pack is. Past a limit the
// next write reorganizes the pack (see 'k8g learn build --max-series').
func printLimits(out io.Writer, uses []learn.Use) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "LIMIT	USED	MAX	STATE")
	for _, u := range uses {
		state := "ok"
		if u.Used >= u.Limit {
			state = "full"
		} else if u.Near() {
			state = "near"
		}
		fmt.Fprintf(w, "%s\t%d\t%d\t%s\n", u.Item, u.Used, u.Limit, state)
	}
	return w.Flush()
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
