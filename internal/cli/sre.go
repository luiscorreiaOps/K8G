package cli

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	"github.com/luiscorreiaOps/K8G/internal/sre/promsli"
)

// sreReadTimeout bounds every read of one 'k8g slo' or 'k8g sla' run.
const sreReadTimeout = 2 * time.Minute

// sreFlags are the flags of 'k8g slo' and 'k8g sla': where the
// declarations, the Prometheus SLIs and the cases are. Every SLO and SLA
// rule lives in internal/sre; this parses, reads and hands over.
type sreFlags struct {
	file          string
	prometheusURL string
	headerFile    string
	headers       []string
	db            string
	at            string
	plain         plaintextCredentials
}

func (f *sreFlags) register(cmd *cobra.Command) {
	f.registerOn(cmd.PersistentFlags(), true)
}

// registerOn adds the flags to p; withDB false leaves --db to a command
// that has its own.
func (f *sreFlags) registerOn(p *pflag.FlagSet, withDB bool) {
	p.StringVar(&f.file, "sre-file", "", "SLO and SLA declarations file (JSON or YAML, apiVersion "+sre.DeclarationsVersion+"); --config's sre section may declare them instead, never the same ones")
	p.StringVar(&f.prometheusURL, "prometheus-url", "", "Prometheus base URL for ratio and latency SLIs; must agree with prometheus.url when that is declared")
	p.StringVar(&f.headerFile, "header-file", "", usageQueryHeaderFile+"; must agree with prometheus.headerFile when that is declared")
	p.StringArrayVar(&f.headers, "header", nil, usageQueryHeader)
	if withDB {
		p.StringVar(&f.db, "db", "", "SQLite file of 'k8g cases', for incident SLIs and SLA response times")
	}
	p.StringVar(&f.at, "at", "", "Evaluate as of this time (RFC 3339) instead of now")
	f.plain.register(p)
}

// now is --at, or the current time.
func (f *sreFlags) now() (time.Time, error) {
	if f.at == "" {
		return time.Now().UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, f.at)
	if err != nil {
		return time.Time{}, fail(2, "--at must be an RFC 3339 time, such as 2026-12-01T00:00:00Z")
	}
	return t.UTC(), nil
}

// declarations resolves the declarations of --config and --sre-file.
func (f *sreFlags) declarations(cfg *config.Config) (sre.Declarations, error) {
	var file *sre.Declarations
	fileSource := "--sre-file"
	if f.file != "" {
		raw, err := config.ReadTrusted(f.file, sre.MaxDeclarationBytes)
		if err != nil {
			return sre.Declarations{}, fail(2, "cannot read --sre-file: "+evidence.SafeText(err.Error(), 300))
		}
		d, err := sre.ParseDeclarations(raw, "--sre-file "+evidence.Safe(f.file))
		if err != nil {
			return sre.Declarations{}, fail(2, err.Error())
		}
		file = &d
		fileSource = "--sre-file " + evidence.Safe(f.file)
	}
	cfgSource := "--config"
	var fromCfg *sre.Declarations
	if cfg != nil {
		fromCfg = cfg.SRE
		if cfg.Source != "" {
			cfgSource = "--config " + evidence.Safe(cfg.Source)
		}
	}
	d, err := sre.Resolve(fromCfg, cfgSource, file, fileSource)
	if err != nil {
		return d, fail(2, err.Error())
	}
	return d, nil
}

// sreRuntime reads SLI data for one run: a Prometheus client built once,
// the cases read once per scope.
type sreRuntime struct {
	flags *sreFlags
	cmd   *cobra.Command
	cfg   *config.Config
	decl  sre.Declarations
	prom  *prometheus.Client
	store *incidentstore.Store
	cases map[[2]string]casesRead
}

type casesRead struct {
	cases     []sre.Case
	truncated bool
}

func (f *sreFlags) runtime(cmd *cobra.Command, cfg *config.Config, decl sre.Declarations) *sreRuntime {
	return &sreRuntime{flags: f, cmd: cmd, cfg: cfg, decl: decl, cases: map[[2]string]casesRead{}}
}

func (r *sreRuntime) close() {
	if r.store != nil {
		_ = r.store.Close()
	}
}

// needs opens what the SLOs and SLAs named will read: Prometheus for a
// ratio or latency SLI, --db for an incident SLI or a response commitment.
func (r *sreRuntime) needs(slos []sre.SLO, response bool) error {
	prom, db := false, response
	for _, s := range slos {
		switch s.SLI.Kind() {
		case sre.SLIIncidents:
			db = true
		default:
			prom = true
		}
	}
	if prom {
		if err := r.openPrometheus(); err != nil {
			return err
		}
	}
	if db {
		if r.flags.db == "" {
			return fail(2, "incident SLIs and SLA response times read --db, the file of 'k8g cases'")
		}
		// A mistyped --db must not become an empty database that reads
		// as "no incidents": the SLO would be met and the SLA kept.
		store, err := openExistingStore(r.flags.db, "'"+r.cmd.CommandPath()+"'")
		if err != nil {
			return err
		}
		r.store = store
	}
	return nil
}

// openPrometheus builds the client from --prometheus-url and the declared
// prometheus source. When both name a URL or a header file they must
// agree; credentials follow the rules of 'k8g query'.
func (r *sreRuntime) openPrometheus() error {
	f := r.flags
	src := r.decl.Prometheus
	url, headerFile := f.prometheusURL, f.headerFile
	if src != nil {
		if url != "" && url != src.URL {
			return fail(2, "--prometheus-url conflicts with the declared prometheus.url: neither overrides the other, so change one of them")
		}
		if headerFile != "" && src.HeaderFile != "" && headerFile != src.HeaderFile {
			return fail(2, "--header-file conflicts with the declared prometheus.headerFile: neither overrides the other, so change one of them")
		}
		url = src.URL
		if headerFile == "" {
			headerFile = src.HeaderFile
		}
	}
	if url == "" {
		return fail(2, "ratio and latency SLIs read Prometheus: pass --prometheus-url or declare prometheus.url")
	}
	if err := sre.ValidPrometheusURL(url); err != nil {
		return fail(2, err.Error())
	}
	client, err := prometheus.New(url, src.RequestTimeout())
	if err != nil {
		return fail(2, err.Error())
	}
	if client.Headers, err = parseHeaders(f.headers, headerFile); err != nil {
		return fail(2, err.Error())
	}
	if err := f.plain.check(r.cmd, r.cfg, logFor(r.cmd, "sre"), url, "a credential header", hasCredentialHeader(client.Headers)); err != nil {
		return err
	}
	r.prom = client
	return nil
}

// read returns the SLI data of s over fetch at now, or a message saying
// why it could not be read (never a credential: errors from the backend
// pass through the client's cleaning).
func (r *sreRuntime) read(ctx context.Context, s sre.SLO, fetch sre.Interval, now time.Time) (sre.SLIData, string) {
	if s.SLI.Incidents != nil {
		i := s.SLI.Incidents
		got, err := r.readCases(ctx, i.Cluster, i.Namespace)
		if err != nil {
			return sre.SLIData{}, "cannot read cases: " + evidence.SafeText(err.Error(), 300)
		}
		d := sre.IncidentData(*i, got.cases, got.truncated, fetch, now)
		if i.Cluster != "" && len(got.cases) == 0 {
			known, err := r.store.List(ctx, incidentstore.ListFilter{Cluster: i.Cluster, Limit: 1})
			if err != nil {
				return sre.SLIData{}, "cannot read incidents: " + evidence.SafeText(err.Error(), 300)
			}
			d.Quality.UnknownCluster = len(known) == 0
		}
		return d, ""
	}
	d, err := promsli.Read(ctx, r.prom, s.SLI, fetch)
	if err != nil {
		return d, "cannot read the SLI from Prometheus: " + evidence.SafeText(err.Error(), 400)
	}
	return d, ""
}

func (r *sreRuntime) readCases(ctx context.Context, cluster, namespace string) (casesRead, error) {
	key := [2]string{cluster, namespace}
	if got, ok := r.cases[key]; ok {
		return got, nil
	}
	cases, truncated, err := r.store.ListCases(ctx, incidentstore.CaseFilter{Cluster: cluster, Namespace: namespace})
	if err != nil {
		return casesRead{}, err
	}
	got := casesRead{cases, truncated}
	r.cases[key] = got
	return got, nil
}

// selectSLOs returns the SLOs named, or all of them.
func selectSLOs(d sre.Declarations, names []string) ([]sre.SLO, error) {
	if len(names) == 0 {
		if len(d.SLOs) == 0 {
			return nil, fail(3, "no SLO is declared: add slos to --sre-file or to the sre section of --config (docs/sre.md)")
		}
		return d.SLOs, nil
	}
	var out []sre.SLO
	for _, n := range names {
		s, ok := d.FindSLO(n)
		if !ok {
			return nil, fail(3, fmt.Sprintf("no SLO named %q is declared; 'k8g slo list' shows them", evidence.Safe(n)))
		}
		out = append(out, s)
	}
	return out, nil
}

// evaluateSLOs reads and evaluates each SLO at now.
func (r *sreRuntime) evaluateSLOs(ctx context.Context, slos []sre.SLO, now time.Time) sre.SLOReport {
	rep := sre.SLOReport{SchemaVersion: sre.SLOReportVersion, EvaluatedAt: now, SLOs: []sre.SLOStatus{}, Limits: sre.SLOLimits}
	ctx, cancel := context.WithTimeout(ctx, sreReadTimeout)
	defer cancel()
	for _, s := range slos {
		d, msg := r.read(ctx, s, s.FetchRange(now), now)
		st := sre.EvaluateSLO(s, d, now)
		if msg != "" {
			st = sre.EvaluateSLO(s, sre.SLIData{Kind: s.SLI.Kind(), Step: s.SLI.Step(), Start: d.Start}, now)
			st.State, st.Error = sre.StateNoData, msg
		}
		rep.SLOs = append(rep.SLOs, st)
	}
	return rep
}

// evaluateSLA reads what a needs over period p and evaluates it at now.
func (r *sreRuntime) evaluateSLA(ctx context.Context, a sre.SLA, p sre.Period, now time.Time) sre.SLAStatus {
	ctx, cancel := context.WithTimeout(ctx, sreReadTimeout)
	defer cancel()
	in := sre.SLAInput{SLOs: map[string]sre.SLO{}, Data: map[string]sre.SLIData{}, Errors: map[string]string{}}
	eff := a.Effective(p)
	for _, c := range a.Availability {
		for _, name := range c.SLOs {
			if _, done := in.SLOs[name]; done {
				continue
			}
			s, _ := r.decl.FindSLO(name)
			in.SLOs[name] = s
			_, fetch := sre.SLAWindow(sre.Period{Start: eff.From, End: eff.To}, now, s.SLI.Step())
			if !fetch.To.After(fetch.From) {
				continue
			}
			d, msg := r.read(ctx, s, fetch, now)
			in.Data[name] = d
			if msg != "" {
				in.Errors[name] = msg
			}
		}
	}
	if a.Response != nil {
		got, err := r.readCases(ctx, a.Response.Scope.Cluster, a.Response.Scope.Namespace)
		if err != nil {
			st := sre.EvaluateSLA(a, p, in, now)
			st.State = sre.SLAUnknown
			return st
		}
		in.Cases, in.CasesTruncated = got.cases, got.truncated
	}
	return sre.EvaluateSLA(a, p, in, now)
}

// referencedSLOs are the SLOs the SLAs reference, once each.
func referencedSLOs(d sre.Declarations, slas []sre.SLA) []sre.SLO {
	var out []sre.SLO
	var seen []string
	for _, a := range slas {
		for _, c := range a.Availability {
			for _, n := range c.SLOs {
				if slices.Contains(seen, n) {
					continue
				}
				seen = append(seen, n)
				if s, ok := d.FindSLO(n); ok {
					out = append(out, s)
				}
			}
		}
	}
	return out
}
