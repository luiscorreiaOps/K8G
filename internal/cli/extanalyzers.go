package cli

import (
	"context"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/extanalyzer"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/spf13/cobra"
)

// externalAnalyzerFlags configures internal/extanalyzer for the commands
// that analyze a snapshot (scan, diagnose, investigate, replay, incidents
// and watch).
type externalAnalyzerFlags struct {
	grpc, exec, uids          []string
	timeout                   time.Duration
	maxFindings, concurrency  int
	maxSeverity               string
	caFile, certFile, keyFile string
	localRules                string
	learned                   learnedFlags
}

func (f *externalAnalyzerFlags) register(cmd *cobra.Command) {
	fs := cmd.Flags()
	fs.StringArrayVar(&f.grpc, "external-analyzer", nil, "Repeatable name=target: call an external gRPC analyzer (protocol k8g.analyzer.v1alpha1) with the collected, minimized evidence of the kinds it declares. target is unix:///path.sock (a sidecar sharing a socket directory) or host:port, which requires --external-analyzer-ca unless it is a loopback address. Findings are reported as ext.<name>.<rule> and never select runbooks or remediation; see docs/external-analyzers.md")
	fs.StringArrayVar(&f.uids, "external-analyzer-uid", nil, "Repeatable name=UID: the UID that must own the unix:// socket of --external-analyzer name and, on Linux, run the process serving it (checked on every connection with SO_PEERCRED). Without it the socket must be owned by you or root and sit in a directory group and others cannot write. Use it when the analyzer runs as another user, such as a sidecar with its own runAsUser")
	fs.StringArrayVar(&f.exec, "external-analyzer-exec", nil, "Repeatable name=/absolute/path: run a local program as an external analyzer (no shell, empty environment, fresh temporary working directory; request JSON on stdin, response JSON on stdout). This executes code with your OS privileges, like --allow-exec-auth: the file and its directory must be owned by you or root and not group- or world-writable, and so must every directory above them unless it is sticky like /tmp; K8G runs the resolved path it checked, not whatever the configured path names later")
	fs.DurationVar(&f.timeout, "external-analyzer-timeout", extanalyzer.DefaultTimeout, "Deadline of each external analyzer call (1s..60s); an analyzer that misses it is reported as unavailable coverage")
	fs.IntVar(&f.maxFindings, "external-analyzer-max-findings", extanalyzer.DefaultMaxFindings, "Maximum findings accepted from each external analyzer per analysis (1..1000)")
	fs.StringVar(&f.maxSeverity, "external-analyzer-max-severity", "critical", "Highest severity an external finding may have: info, warning or critical; higher severities are lowered to it")
	fs.IntVar(&f.concurrency, "external-analyzer-concurrency", extanalyzer.DefaultConcurrency, "How many external analyzers run at once (1..16)")
	fs.StringVar(&f.caFile, "external-analyzer-ca", "", "PEM CA bundle that verifies non-loopback --external-analyzer host:port targets (TLS is required for them)")
	fs.StringVar(&f.certFile, "external-analyzer-cert", "", "Optional PEM client certificate for TLS external analyzers; requires --external-analyzer-key")
	fs.StringVar(&f.keyFile, "external-analyzer-key", "", "PEM private key of --external-analyzer-cert")
	f.learned.register(fs)
	fs.StringVar(&f.localRules, "local-rules", "", "Local declarative rules file ("+localrules.SchemaVersion+"): checks for this cluster that add advisory local.<name> findings, at most warning, never sent to models or used for runbooks or remediation; see docs/local-rules.md. Must not be writable by group or others")
}

// rules loads --local-rules and the rules of the learned pack; nil with
// neither.
func (f *externalAnalyzerFlags) rules(ctx context.Context) (*localrules.Set, error) {
	var hand *localrules.Set
	if f.localRules != "" {
		s, err := localrules.Load(f.localRules, time.Now())
		if err != nil {
			return nil, fail(2, "invalid --local-rules: "+err.Error())
		}
		hand = s
	}
	learned, err := f.learned.rules(ctx)
	if err != nil {
		return nil, err
	}
	s, err := localrules.Merge(hand, learned)
	if err != nil {
		return nil, fail(2, "--local-rules and the learned pack: "+err.Error())
	}
	return s, nil
}

// build returns nil when no analyzer is configured.
func (f *externalAnalyzerFlags) build() (*extanalyzer.Runner, error) {
	var specs []extanalyzer.Spec
	for _, transport := range []struct {
		name   string
		values []string
	}{{extanalyzer.TransportGRPC, f.grpc}, {extanalyzer.TransportExec, f.exec}} {
		for _, v := range transport.values {
			s, err := extanalyzer.ParseSpec(transport.name, v)
			if err != nil {
				return nil, fail(2, err.Error())
			}
			specs = append(specs, s)
		}
	}
	if err := applyPeerUIDs(specs, f.uids); err != nil {
		return nil, err
	}
	if f.concurrency < 1 || f.concurrency > extanalyzer.MaxAnalyzers {
		return nil, fail(2, "--external-analyzer-concurrency must be between 1 and 16")
	}
	if f.timeout < extanalyzer.MinTimeout || f.timeout > extanalyzer.MaxTimeout {
		return nil, fail(2, "--external-analyzer-timeout must be between 1s and 60s")
	}
	if f.maxFindings < 1 || f.maxFindings > extanalyzer.MaxFindingsLimit {
		return nil, fail(2, "--external-analyzer-max-findings must be between 1 and 1000")
	}
	if len(specs) == 0 && (f.caFile != "" || f.certFile != "" || f.keyFile != "") {
		return nil, fail(2, "--external-analyzer-ca/--external-analyzer-cert/--external-analyzer-key require --external-analyzer")
	}
	// --learned off also skips analyzers that serve a learned pack
	// ('k8g learn serve').
	off, _, err := f.learned.off()
	if err != nil {
		return nil, err
	}
	r, err := extanalyzer.New(specs, extanalyzer.Options{Timeout: f.timeout, MaxFindings: f.maxFindings, MaxSeverity: f.maxSeverity, Concurrency: f.concurrency, CAFile: f.caFile, CertFile: f.certFile, KeyFile: f.keyFile, SkipLearned: off})
	if err != nil {
		return nil, fail(2, err.Error())
	}
	return r, nil
}

// applyPeerUIDs sets the --external-analyzer-uid of each named gRPC
// analyzer. A UID for a name that is not configured, given twice or for a
// target other than unix:// is an error, never ignored.
func applyPeerUIDs(specs []extanalyzer.Spec, values []string) error {
	seen := map[string]bool{}
	for _, v := range values {
		name, uid, err := extanalyzer.ParsePeerUID(v)
		if err != nil {
			return fail(2, "--external-analyzer-uid: "+err.Error())
		}
		if seen[name] {
			return fail(2, "--external-analyzer-uid: "+name+" is given twice")
		}
		seen[name] = true
		found := false
		for i := range specs {
			if specs[i].Name != name {
				continue
			}
			found = true
			if specs[i].Transport != extanalyzer.TransportGRPC || !strings.HasPrefix(specs[i].Target, "unix://") {
				return fail(2, "--external-analyzer-uid: "+name+" is not a unix:// --external-analyzer")
			}
			specs[i].PeerUID = &uid
		}
		if !found {
			return fail(2, "--external-analyzer-uid: "+name+" is not a configured --external-analyzer")
		}
	}
	return nil
}

// externalScope tells analyzers the target of diagnose and investigate.
func externalScope(cmd *cobra.Command, args []string) extanalyzer.Scope {
	if (cmd.Name() == "diagnose" || cmd.Name() == "investigate") && len(args) == 1 {
		return extanalyzer.Scope{Target: args[0]}
	}
	return extanalyzer.Scope{}
}

// withoutExternalFindings drops findings from external analyzers, whose
// text and rule IDs come from programs outside K8G, before findings feed
// model prompts or retrieval queries (the planner applies the same rule).
func withoutExternalFindings(findings []domain.Finding) []domain.Finding {
	out := make([]domain.Finding, 0, len(findings))
	for _, f := range findings {
		if !strings.HasPrefix(f.Analyzer, extanalyzer.RulePrefix) {
			out = append(out, f)
		}
	}
	return out
}
