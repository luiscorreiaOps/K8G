package cli

import (
	"context"
	"fmt"
	"os"
	"slices"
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

	loaded bool
	packs  []*learnedpack.Pack
}

func (l *learnedFlags) register(fs *pflag.FlagSet) {
	fs.StringArrayVar(&l.dirs, "learned-pack", nil, "Repeatable: a directory written by 'k8g learn build' (one per team, cluster or subject); the newest generation of each that verifies adds what K8G learned (advisory local rules, hourly routines). An entry may appear in only one pack. Turn them all off with --learned off or "+learnedOffEnv+"=off to compare with plain K8G")
	fs.StringVar(&l.mode, "learned", "on", "on or off: off ignores every --learned-pack, exactly as if none were given (also "+learnedOffEnv+"=off)")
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
		if len(l.disable) > 0 {
			return nil, fail(2, "--learned-disable requires --learned-pack")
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
	for _, dir := range l.dirs {
		p, skipped, err := learn.Current(dir, time.Now())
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
		log.Infof("learned pack %s generation %d (%s): %d rule(s), %d routine series, %d paused; compare with --learned off", dir, p.Manifest.Generation, p.Manifest.CreatedAt.Format(time.RFC3339), p.Rules.Len(), series, len(p.Manifest.Paused))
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
	found := map[string]bool{}
	var sets []*localrules.Set
	for _, p := range packs {
		var drop []string
		for _, id := range p.Rules.IDs() {
			if slices.Contains(l.disable, id) {
				found[id] = true
				drop = append(drop, id)
			} else if p.Manifest.IsPaused(id) {
				drop = append(drop, id)
			}
		}
		if p.Routines != nil {
			for _, s := range p.Routines.Series {
				if e := "routine:" + strings.ToLower(s.Name); slices.Contains(l.disable, e) {
					found[e] = true
				}
			}
		}
		s, _ := p.Rules.Without(drop)
		sets = append(sets, s)
	}
	var missing []string
	for _, id := range l.disable {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		return nil, fail(2, "--learned-disable: not in any learned pack: "+strings.Join(missing, ", "))
	}
	s, err := localrules.Merge(sets...)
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
