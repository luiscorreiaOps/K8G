package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/extanalyzer"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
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
	// declaredSeverity is the resolved --external-analyzer-max-severity
	// (flag or config), "" when neither declares it; set by build.
	declaredSeverity string
}

// resolveMaxSeverity resolves --external-analyzer-max-severity against the
// externalAnalyzers.maxSeverity of --config. Both may declare it; when
// both do and differ, the command stops, so neither silently overrides
// the other.
func (f *externalAnalyzerFlags) resolveMaxSeverity() (string, error) {
	switch f.maxSeverity {
	case "", "info", "warning", "critical":
	default:
		return "", fail(2, "--external-analyzer-max-severity must be info, warning or critical")
	}
	var fromFile, source string
	if d := f.learned.decl; d != nil && d.cfg != nil && d.cfg.ExternalAnalyzers != nil {
		fromFile, source = d.cfg.ExternalAnalyzers.MaxSeverity, d.source()
	}
	if f.maxSeverity != "" && fromFile != "" && f.maxSeverity != fromFile {
		return "", fail(2, fmt.Sprintf("--external-analyzer-max-severity %s conflicts with externalAnalyzers.maxSeverity %s in %s: neither overrides the other, so change one of them", f.maxSeverity, fromFile, source))
	}
	if f.maxSeverity != "" {
		return f.maxSeverity, nil
	}
	return fromFile, nil
}

// advisoryCap is the declared cap for domain.Report.AdvisorySeverityCap:
// "" (warning) unless the operator declared one.
func (f *externalAnalyzerFlags) advisoryCap() string { return f.declaredSeverity }

func (f *externalAnalyzerFlags) register(cmd *cobra.Command) {
	fs := cmd.Flags()
	fs.StringArrayVar(&f.grpc, "external-analyzer", nil, "External analyzer to call, repeatable: name=unix:///a.sock or name=host:port; non-loopback needs --external-analyzer-ca")
	fs.StringArrayVar(&f.uids, "external-analyzer-uid", nil, "UID that must own and serve an analyzer's unix socket, repeatable: name=UID (for a sidecar running as another user)")
	fs.StringArrayVar(&f.exec, "external-analyzer-exec", nil, "Local program to run as an analyzer, repeatable: name=/absolute/path; runs with your privileges, so it must be owned by you or root and writable by no one else")
	fs.DurationVar(&f.timeout, "external-analyzer-timeout", extanalyzer.DefaultTimeout, "Time limit for each external analyzer call (1s-60s); a miss shows as missing coverage")
	fs.IntVar(&f.maxFindings, "external-analyzer-max-findings", extanalyzer.DefaultMaxFindings, "Most findings accepted from each external analyzer (1-1000)")
	fs.StringVar(&f.maxSeverity, "external-analyzer-max-severity", "", "Highest severity an external finding may have and advisory findings may give an incident (info, warning or critical); unset: findings keep theirs, incidents count them at most as warning")
	fs.IntVar(&f.concurrency, "external-analyzer-concurrency", extanalyzer.DefaultConcurrency, "How many external analyzers run at once (1-16)")
	fs.StringVar(&f.caFile, "external-analyzer-ca", "", "PEM CA bundle that verifies non-loopback --external-analyzer targets, which always use TLS")
	fs.StringVar(&f.certFile, "external-analyzer-cert", "", "PEM client certificate for TLS external analyzers; needs --external-analyzer-key")
	fs.StringVar(&f.keyFile, "external-analyzer-key", "", "PEM private key for --external-analyzer-cert")
	f.learned.register(fs)
	fs.StringVar(&f.localRules, "local-rules", "", "Rules file with your own checks; adds advisory findings (at most warning); must not be writable by others")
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
	severity, err := f.resolveMaxSeverity()
	if err != nil {
		return nil, err
	}
	f.declaredSeverity = severity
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
	r, err := extanalyzer.New(specs, extanalyzer.Options{Timeout: f.timeout, MaxFindings: f.maxFindings, MaxSeverity: severity, Concurrency: f.concurrency, CAFile: f.caFile, CertFile: f.certFile, KeyFile: f.keyFile, SkipLearned: off})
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

// withoutExternalFindings drops advisory findings, from external analyzers
// and local rules, whose text and rule IDs are written outside K8G, before
// findings feed model prompts or retrieval queries (the planner applies
// the same rule, runbook.Advisory).
func withoutExternalFindings(findings []domain.Finding) []domain.Finding {
	out := make([]domain.Finding, 0, len(findings))
	for _, f := range findings {
		if !runbook.Advisory(f.Analyzer) {
			out = append(out, f)
		}
	}
	return out
}

// failOnTriggered reports whether finding trips --fail-on. With warning
// any finding does; with critical a finding whose severity, counted as
// domain.EffectiveSeverity (an advisory finding at most at capDeclared,
// warning when nothing is declared), is critical.
func failOnTriggered(failOn string, finding domain.Finding, capDeclared string) bool {
	switch failOn {
	case "warning":
		return true
	case "critical":
		return domain.EffectiveSeverity(finding, capDeclared) == "critical"
	}
	return false
}
