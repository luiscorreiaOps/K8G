package cli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/learn"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/spf13/pflag"
)

// learnedOffEnv turns every learned pack off without editing a command
// line or a manifest: the quickest way to see whether learning caused a
// change.
const learnedOffEnv = "K8G_LEARNED"

// maxLearnedPacks bounds --learned-pack.
const maxLearnedPacks = 16

// learnedFlags read learned packs (ADR 0003) into scan and watch.
type learnedFlags struct {
	dirs    []string
	mode    string
	disable []string
	trust   []string
	decl    *learnedDecl

	loaded bool
	packs  []*learnedpack.Pack
}

func (l *learnedFlags) register(fs *pflag.FlagSet) {
	fs.StringArrayVar(&l.dirs, "learned-pack", nil, "Repeatable: a directory written by 'k8g learn build' (one per team, cluster or subject); the newest generation of each that verifies adds what K8G learned (advisory local rules, hourly routines). An entry may appear in only one pack. Turn them all off with --learned off or "+learnedOffEnv+"=off to compare with plain K8G")
	fs.StringVar(&l.mode, "learned", "on", "on or off: off ignores every --learned-pack and skips external analyzers that serve a learned pack ('k8g learn serve'), exactly as if none were given (also "+learnedOffEnv+"=off)")
	fs.StringArrayVar(&l.trust, "learned-trust", nil, "Repeatable: a public key file ('k8g learn keygen'); only pack generations signed by one of them are used, an unsigned or foreign newer one is skipped with a warning. off declares no check. Must agree with learned.verify in --config when both are set")
	fs.StringArrayVar(&l.disable, "learned-disable", nil, "Repeatable: one learned entry to leave out for this run, a rule ID (local.<name>) or routine:<series>; to pause it for everyone use 'k8g learn pause'")
}

// off reports whether learning is turned off, and why.
func (l *learnedFlags) off() (bool, string, error) {
	switch l.mode {
	case "on":
	case "off":
		return true, "--learned off", nil
	default:
		return false, "", fail(2, "--learned must be on or off")
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv(learnedOffEnv))); v == "off" || v == "0" || v == "false" {
		return true, learnedOffEnv + "=" + v, nil
	}
	return false, "", nil
}

// load reads every pack once; nil when none is configured or learning is
// off.
func (l *learnedFlags) load(ctx context.Context) ([]*learnedpack.Pack, error) {
	if l.loaded {
		return l.packs, nil
	}
	l.loaded = true
	if len(l.dirs) == 0 {
		if len(l.disable) > 0 || len(l.trust) > 0 {
			return nil, fail(2, "--learned-disable and --learned-trust require --learned-pack")
		}
		return nil, nil
	}
	if len(l.dirs) > maxLearnedPacks {
		return nil, fail(2, fmt.Sprintf("at most %d --learned-pack", maxLearnedPacks))
	}
	off, why, err := l.off()
	if err != nil {
		return nil, err
	}
	log := logx.From(ctx).Named("learned")
	if off {
		log.Infof("learned packs turned off by %s: running plain K8G", why)
		return nil, nil
	}
	trusted, err := l.decl.trusted(ctx, "--learned-trust", l.trust)
	if err != nil {
		return nil, err
	}
	for _, dir := range l.dirs {
		p, skipped, err := learn.CurrentTrusted(dir, time.Now(), trusted)
		for _, s := range skipped {
			log.Warnf("learned pack generation %d in %s skipped: %v", s.Generation, dir, s.Err)
		}
		if err != nil {
			return nil, fail(2, "--learned-pack "+dir+": "+err.Error())
		}
		series := 0
		if p.Routines != nil {
			series = len(p.Routines.Series)
		}
		sig, key := signatureState(p, trusted)
		log.Infof("learned pack %s generation %d (%s, %s %s): %d rule(s), %d routine series, %d paused; compare with --learned off", dir, p.Manifest.Generation, p.Manifest.CreatedAt.Format(time.RFC3339), sig, key, p.Rules.Len(), series, len(p.Manifest.Paused))
		l.packs = append(l.packs, p)
	}
	return l.packs, nil
}

// rules are the rules of every pack minus paused entries and
// --learned-disable.
func (l *learnedFlags) rules(ctx context.Context) (*localrules.Set, error) {
	packs, err := l.load(ctx)
	if err != nil || len(packs) == 0 {
		return nil, err
	}
	s, missing, err := learn.Rules(packs, l.disable)
	if len(missing) > 0 {
		return nil, fail(2, "--learned-disable: not in any learned pack: "+strings.Join(missing, ", "))
	}
	if err != nil {
		return nil, fail(2, "--learned-pack: "+err.Error())
	}
	return s, nil
}

// annotate marks findings that came during a learned routine hour.
func (l *learnedFlags) annotate(ctx context.Context, r *domain.Report, at time.Time) {
	packs, err := l.load(ctx)
	if err != nil || len(packs) == 0 {
		return
	}
	if n := learn.Annotate(r, packs, l.disable, at); n > 0 {
		logx.From(ctx).Named("learned").Infof("%d finding(s) came during a learned routine hour", n)
	}
}
