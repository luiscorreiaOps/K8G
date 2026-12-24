package cli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/extanalyzer"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/learn"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
)

// learnedStaleAfter is the age from which doctor warns that a learned pack
// generation was not rebuilt: the chart rebuilds it weekly.
const learnedStaleAfter = 30 * 24 * time.Hour

// checkLocalRules loads --local-rules with the same owner and syntax checks
// as a scan and, when the cluster was collected, evaluates the rules on it
// so expired rules and rules pinned to another cluster show up before a
// scan silently skips them.
func checkLocalRules(path string, b *domain.Bundle, now time.Time) doctorCheck {
	c := doctorCheck{Name: "local-rules"}
	if path == "" {
		c.Status, c.Detail = doctorNotConfigured, "--local-rules not set"
		return c
	}
	s, err := localrules.Load(path, now)
	if err != nil {
		c.Status, c.Detail = doctorFail, err.Error()
		c.Fix = "Fix the file named above: it must be a " + localrules.SchemaVersion + " rules file owned by you or root and not writable by group or others; 'k8g rules check --rules <file>' shows each rule's replay result."
		return c
	}
	c.Status, c.Detail = doctorOK, fmt.Sprintf("%s: %d rule(s)", path, s.Len())
	if b == nil {
		c.Detail += "; not evaluated (needs cluster-connection)"
		return c
	}
	r := s.Evaluate(*b, "complete", now)
	fired := 0
	for _, n := range r.Fired {
		fired += n
	}
	c.Detail += fmt.Sprintf("; on this cluster %d finding(s)", fired)
	var problems []string
	if len(r.Expired) > 0 {
		problems = append(problems, fmt.Sprintf("%d expired (%s)", len(r.Expired), short(r.Expired)))
	}
	if r.OtherCluster {
		problems = append(problems, "every rule is pinned to another cluster")
	} else if len(r.PinnedElsewhere) > 0 {
		problems = append(problems, fmt.Sprintf("%d pinned to another cluster (%s)", len(r.PinnedElsewhere), short(r.PinnedElsewhere)))
	}
	if len(problems) > 0 {
		c.Status = doctorWarn
		c.Detail += "; " + strings.Join(problems, "; ")
		c.Fix = "Expired rules and rules pinned to another cluster are skipped by every scan. Renew or remove expired rules, and pin rules with the cluster identity this cluster reports ('k8g scan -o json' shows it under cluster)."
	}
	return c
}

// checkLearnedPacks reads every --learned-pack the way a scan does (trust,
// skipped generations) and reports each pack's generation, age, signature,
// limits and rules pinned to another cluster.
func checkLearnedPacks(ctx context.Context, l *learnedFlags, b *domain.Bundle, now time.Time) []doctorCheck {
	if len(l.dirs) == 0 {
		return []doctorCheck{{Name: "learned-pack", Status: doctorNotConfigured, Detail: "--learned-pack not set"}}
	}
	if len(l.dirs) > maxLearnedPacks {
		return []doctorCheck{{Name: "learned-pack", Status: doctorFail, Detail: fmt.Sprintf("at most %d --learned-pack", maxLearnedPacks)}}
	}
	off, why, err := l.off()
	if err != nil {
		return []doctorCheck{{Name: "learned-pack", Status: doctorFail, Detail: err.Error()}}
	}
	if off {
		return []doctorCheck{{Name: "learned-pack", Status: doctorOK, Detail: "turned off by " + why + "; scans run plain K8G"}}
	}
	trusted, err := l.decl.trusted(ctx, "--learned-trust", l.trust)
	if err != nil {
		return []doctorCheck{{Name: "learned-pack", Status: doctorFail, Detail: err.Error(), Fix: "Fix the trust declaration: --learned-trust and learned.verify in --config must agree, and each public key file must be owned by you or root."}}
	}
	var out []doctorCheck
	for _, dir := range l.dirs {
		out = append(out, checkLearnedPack(dir, trusted, b, now))
	}
	return out
}

func checkLearnedPack(dir string, trusted []ed25519.PublicKey, b *domain.Bundle, now time.Time) doctorCheck {
	c := doctorCheck{Name: "learned-pack"}
	p, skipped, err := learn.CurrentTrusted(dir, now, trusted)
	if err != nil {
		c.Status, c.Detail = doctorFail, dir+": "+err.Error()
		c.Fix = "Build the pack with 'k8g learn build --dir " + dir + "', or roll back to a generation that reads with 'k8g learn rollback'; with --learned-trust only generations signed by a trusted key are used."
		return c
	}
	series := 0
	if p.Routines != nil {
		series = len(p.Routines.Series)
	}
	sig, key := signatureState(p, trusted)
	age := now.Sub(p.Manifest.CreatedAt).Round(time.Hour)
	c.Status = doctorOK
	c.Detail = fmt.Sprintf("%s: generation %d, %s old, %s %s; %d rule(s), %d routine series, %d paused", dir, p.Manifest.Generation, age, sig, key, p.Rules.Len(), series, len(p.Manifest.Paused))
	var problems, fixes []string
	if len(skipped) > 0 {
		var gens []string
		for _, s := range skipped {
			gens = append(gens, fmt.Sprint(s.Generation))
		}
		problems = append(problems, "newer generation(s) "+strings.Join(gens, ", ")+" skipped")
		fixes = append(fixes, "a newer generation was skipped because it does not verify or does not read; see 'k8g learn list --dir "+dir+"'")
	}
	if age > learnedStaleAfter {
		problems = append(problems, "not rebuilt for "+age.String())
		fixes = append(fixes, "rebuild it ('k8g learn build', or check the chart's learn CronJob) so routines follow the cluster's current behavior")
	}
	for _, u := range learn.Usage(p) {
		if u.Near() {
			problems = append(problems, fmt.Sprintf("%d of %d %s", u.Used, u.Limit, u.Item))
			fixes = append(fixes, "near a limit the next write drops the least useful entries; review them with 'k8g learn show --dir "+dir+"'")
		}
	}
	if b != nil && p.Rules.Len() > 0 {
		r := p.Rules.Evaluate(*b, "complete", now)
		if len(r.PinnedElsewhere) > 0 {
			problems = append(problems, fmt.Sprintf("%d rule(s) pinned to another cluster", len(r.PinnedElsewhere)))
			fixes = append(fixes, "this pack was learned on another cluster; give each cluster its own pack")
		}
	}
	if len(problems) > 0 {
		c.Status = doctorWarn
		c.Detail += "; " + strings.Join(problems, "; ")
		c.Fix = strings.Join(dedupe(fixes), "; ")
	}
	return c
}

// checkExternalAnalyzers describes every configured external analyzer
// through the same transport, peer and protocol checks as a scan, without
// sending evidence.
func checkExternalAnalyzers(ctx context.Context, f *externalAnalyzerFlags) []doctorCheck {
	if len(f.grpc)+len(f.exec) == 0 {
		return []doctorCheck{{Name: "external-analyzers", Status: doctorNotConfigured, Detail: "--external-analyzer/--external-analyzer-exec not set"}}
	}
	r, err := f.build()
	if err != nil {
		return []doctorCheck{{Name: "external-analyzers", Status: doctorFail, Detail: err.Error(), Fix: "Fix the --external-analyzer flags named above; see docs/external-analyzers.md."}}
	}
	defer r.Close()
	var out []doctorCheck
	for _, h := range r.Probe(ctx) {
		c := doctorCheck{Name: "external-analyzer/" + h.Name}
		if h.Err != nil {
			c.Status, c.Detail = doctorFail, h.Reason+": "+h.Err.Error()
			c.Fix = analyzerFix(h)
			out = append(out, c)
			continue
		}
		c.Status = doctorOK
		c.Detail = fmt.Sprintf("%s %s, %d kind(s)", h.Transport, h.Version, h.Kinds)
		if len(h.Capabilities) > 0 {
			c.Detail += ", " + strings.Join(h.Capabilities, ", ")
		}
		if len(h.Ignored) > 0 {
			c.Status = doctorWarn
			c.Detail += "; declares " + strings.Join(h.Ignored, ", ") + ", which only the analyzer named " + extanalyzer.LearnedAnalyzerName + " may use"
			c.Fix = "Name the analyzer that serves a learned pack '" + extanalyzer.LearnedAnalyzerName + "', or drop those capabilities from this one; until then its routine context is ignored."
		}
		out = append(out, c)
	}
	return out
}

func analyzerFix(h extanalyzer.Health) string {
	switch {
	case strings.HasSuffix(h.Reason, "untrusted-peer"):
		return "The socket or the process serving it does not belong to the expected account. Declare the analyzer's UID with --external-analyzer-uid " + h.Name + "=<uid> (the chart does this), and keep the socket's directory private to that account."
	case strings.HasSuffix(h.Reason, "protocol-mismatch"):
		return "The analyzer does not speak protocol " + extanalyzer.ProtocolVersion + "; upgrade it or K8G."
	case strings.HasSuffix(h.Reason, "timeout"):
		return "The analyzer did not answer Describe in time; check that it is running, or raise --external-analyzer-timeout."
	case h.Transport == extanalyzer.TransportExec:
		return "Check that the program exists, is executable, and that it and every directory above it are owned by you or root and not writable by others."
	default:
		return "Check that the analyzer is running and listening on the configured target; for a sidecar, look at its container logs."
	}
}

// checkIncidentsDB opens an existing incident store read-only in spirit:
// it never creates the file and never changes its mode, it reports.
func checkIncidentsDB(path string) doctorCheck {
	c := doctorCheck{Name: "incidents-db"}
	if path == "" {
		c.Status, c.Detail = doctorNotConfigured, "--incidents-db not set"
		return c
	}
	st, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		c.Status, c.Detail = doctorWarn, path+" does not exist yet"
		c.Fix = "K8G creates it (mode 0600) the first time a command runs with --db " + path + "; check the path if one should already exist."
		return c
	case err != nil:
		c.Status, c.Detail = doctorFail, err.Error()
		return c
	case !st.Mode().IsRegular():
		c.Status, c.Detail = doctorFail, path+" is not a regular file"
		c.Fix = "Point --incidents-db at the SQLite file itself, not a link or directory."
		return c
	case runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0:
		c.Status, c.Detail = doctorWarn, fmt.Sprintf("%s has mode %04o: other accounts can read or change incidents, notes and the notification outbox", path, st.Mode().Perm())
		c.Fix = "Run chmod 600 " + path + " (K8G also makes it private the next time it opens it)."
		return c
	}
	s, err := incidentstore.Open(path)
	if err != nil {
		c.Status, c.Detail = doctorFail, err.Error()
		return c
	}
	defer s.Close()
	ctx := context.Background()
	pending, err := s.ListOutbox(ctx, incidentstore.OutboxFilter{Status: incidentstore.OutboxPending, Limit: 1000})
	if err != nil {
		c.Status, c.Detail = doctorFail, "cannot read the notification outbox: "+err.Error()
		return c
	}
	dead, err := s.ListOutbox(ctx, incidentstore.OutboxFilter{Status: incidentstore.OutboxDead, Limit: 1000})
	if err != nil {
		c.Status, c.Detail = doctorFail, "cannot read the notification outbox: "+err.Error()
		return c
	}
	size := ""
	if used, err := s.UsedBytes(ctx); err == nil {
		size = fmt.Sprintf("%s, ", humanBytes(used))
	}
	c.Status = doctorOK
	c.Detail = fmt.Sprintf("%sopened and schema-checked; outbox: %d pending, %d dead-lettered", size, len(pending), len(dead))
	if len(dead) > 0 {
		c.Status = doctorWarn
		c.Detail += " (see 'k8g outbox list --status dead')"
	}
	return c
}

// short lists up to three names.
func short(names []string) string {
	if len(names) <= 3 {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:3], ", ") + fmt.Sprintf(", +%d", len(names)-3)
}

func dedupe(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
