package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/ranking"
	"github.com/spf13/pflag"
)

// rankingEventKeyFlag names the global flag declaring the ranking event
// log's HMAC key.
const rankingEventKeyFlag = "ranking-event-key"

type rankingDeclKey struct{}

// rankingDecl is this run's declaration for the learned ranking state: the
// event key (from the flag or the config file; they must agree) and the
// config file's ranking section.
type rankingDecl struct {
	// keyPath is the absolute key path, or "" for none; keyOff records an
	// explicit "off".
	keyPath   string
	keyOff    bool
	keySource string
	file      *config.Ranking
	source    string
}

// resolveRankingDecl combines --ranking-event-key with the config file.
// When both declare a key and it differs, the command stops: neither
// overrides the other.
func resolveRankingDecl(flagValue string, flagSet bool, cfg *config.Config) (*rankingDecl, error) {
	d := &rankingDecl{file: cfg.Ranking, source: cfg.Source}
	norm := func(v string) (string, error) {
		if v == "" || v == "off" {
			return v, nil
		}
		return filepath.Abs(v)
	}
	if flagSet && flagValue == "" {
		return nil, fail(2, "--"+rankingEventKeyFlag+" needs a key file or off")
	}
	fromFlag, err := norm(flagValue)
	if err != nil {
		return nil, fail(2, "--"+rankingEventKeyFlag+": "+err.Error())
	}
	fromFile := ""
	if cfg.Ranking != nil {
		fromFile = cfg.Ranking.EventKey
		if fromFile != "off" && fromFile != "" {
			fromFile = filepath.Clean(fromFile)
		}
	}
	decl, source := fromFlag, "--"+rankingEventKeyFlag
	switch {
	case fromFlag != "" && fromFile != "" && fromFlag != fromFile:
		return nil, fail(2, fmt.Sprintf("--%s %s conflicts with ranking.eventKey of %s (%s): neither overrides the other, so change one of them", rankingEventKeyFlag, flagValue, cfg.Source, fromFile))
	case fromFlag == "" && fromFile != "":
		decl, source = fromFile, "config "+cfg.Source
	}
	d.keySource = source
	if decl == "off" {
		d.keyOff = true
	} else {
		d.keyPath = decl
	}
	return d, nil
}

func withRankingDecl(ctx context.Context, d *rankingDecl) context.Context {
	return context.WithValue(ctx, rankingDeclKey{}, d)
}

// rankingDeclFrom returns the run's declaration; an empty one (no key, no
// config) when the command was built without the root command.
func rankingDeclFrom(ctx context.Context) *rankingDecl {
	if ctx != nil {
		if d, ok := ctx.Value(rankingDeclKey{}).(*rankingDecl); ok && d != nil {
			return d
		}
	}
	return &rankingDecl{}
}

// applyRankingKey reads the declared event key, if any, and sets it on
// store. The key must be a private file of at least
// incidentstore.MinRankingEventKeyBytes bytes, outside the database.
func applyRankingKey(ctx context.Context, store *incidentstore.Store) error {
	d := rankingDeclFrom(ctx)
	log := logx.From(ctx).Named("ranking")
	if d.keyOff {
		log.Debugf("ranking event log MACs are not checked, as declared by %s", d.keySource)
		return store.SetRankingEventKey(nil)
	}
	if d.keyPath == "" {
		return store.SetRankingEventKey(nil)
	}
	if db, err := filepath.Abs(store.Path()); err == nil {
		for _, companion := range []string{db, db + "-wal", db + "-shm", db + "-journal"} {
			if d.keyPath == companion {
				return fail(2, "the ranking event key must be kept outside the database it protects")
			}
		}
	}
	key, err := readPrivateSecret(d.keyPath)
	if err != nil {
		return fail(2, fmt.Sprintf("ranking event key %s (declared by %s): %s", d.keyPath, d.keySource, err))
	}
	if len(key) < incidentstore.MinRankingEventKeyBytes {
		return fail(2, fmt.Sprintf("ranking event key %s must hold at least %d characters, for example from 'head -c 32 /dev/urandom | base64'", d.keyPath, incidentstore.MinRankingEventKeyBytes))
	}
	log.Debugf("ranking event log authenticated with the key declared by %s", d.keySource)
	return store.SetRankingEventKey([]byte(key))
}

// applyScoringRankingKey is applyRankingKey for the commands that score
// with the active model (incidents, watch and mcp with --ranking, ranking
// explain). When the log carries MACs and no key was declared, scoring
// checks only the hash chain; that is said in a warning rather than done
// silently. An explicit off declares it on purpose and is not warned about.
func applyScoringRankingKey(ctx context.Context, store *incidentstore.Store) error {
	if err := applyRankingKey(ctx, store); err != nil {
		return err
	}
	warnUncheckedRankingMACs(ctx, store)
	return nil
}

// warnUncheckedRankingMACs logs the warning of applyScoringRankingKey for
// a store whose key was already applied.
func warnUncheckedRankingMACs(ctx context.Context, store *incidentstore.Store) {
	d := rankingDeclFrom(ctx)
	if d.keyOff || d.keyPath != "" {
		return
	}
	log := logx.From(ctx).Named("ranking")
	unchecked, err := store.RankingMACsUnchecked(ctx)
	if err != nil {
		log.Debugf("cannot tell whether the ranking event log carries MACs: %v", err)
		return
	}
	if unchecked {
		log.WarnEvery("macs-unchecked", "the ranking event log is authenticated with a key, but no key was declared, so its MACs were not checked (only its hash chain). Declare the key with --%s <file> or ranking.eventKey in --config, or declare --%s off to accept that", rankingEventKeyFlag, rankingEventKeyFlag)
	}
}

// rankingGuardFlags are the label-provenance defenses of training: they
// apply to 'ranking train' and to 'watch --ranking'. Every one also has a
// field in the config file's ranking section; a flag that declares
// something else than the file is an error.
type rankingGuardFlags struct {
	prefix      string
	actorShare  string
	burstWindow string
	minActors   int
	minSources  int
}

func (g *rankingGuardFlags) name(n string) string { return g.prefix + n }

func (g *rankingGuardFlags) register(fs *pflag.FlagSet, prefix string) {
	g.prefix = prefix
	defaults := ranking.DefaultGuards()
	gates := ranking.DefaultGates()
	fs.StringVar(&g.actorShare, g.name("actor-share"), "", fmt.Sprintf("Cap one label actor, and actors new within the burst window together, at this share of operator label weight (%g..%g, or off; default %g)", ranking.MinActorShare, ranking.MaxActorShare, defaults.ActorShare))
	fs.StringVar(&g.burstWindow, g.name("burst-window"), "", fmt.Sprintf("Hold automatic promotion when more operator labels arrived in this window than before it (%s..%s, or off; default %s)", ranking.MinBurstWindow, ranking.MaxBurstWindow, defaults.BurstWindow))
	fs.IntVar(&g.minActors, g.name("min-actors"), gates.MinActors, fmt.Sprintf("Fewest distinct actors operator labels must come from for a promotion (1..%d)", ranking.MaxMinActors))
	fs.IntVar(&g.minSources, g.name("min-sources"), gates.MinSources, fmt.Sprintf("Fewest distinct label sources (operator, remediation-verified, quick-auto-resolve) for a promotion (1..%d)", ranking.MaxMinSources))
}

// apply resolves the flags with the config file into guards and gates.
func (g *rankingGuardFlags) apply(ctx context.Context, fs *pflag.FlagSet, guards *ranking.GuardConfig, gates *ranking.Gates) error {
	d := rankingDeclFrom(ctx)
	var file config.Ranking
	if d.file != nil {
		file = *d.file
	}
	conflict := func(flag, field, flagValue, fileValue string) error {
		return fail(2, fmt.Sprintf("--%s %s conflicts with ranking.%s of %s (%s): neither overrides the other, so change one of them", flag, flagValue, field, d.source, fileValue))
	}
	share, err := pick(g.actorShare, string(file.ActorShare), normalizeShare)
	if err != nil {
		if errors.Is(err, errConflict) {
			return conflict(g.name("actor-share"), "actorShare", g.actorShare, string(file.ActorShare))
		}
		return fail(2, "--"+g.name("actor-share")+": "+err.Error())
	}
	switch share {
	case "":
	case "off":
		guards.ActorShare = 0
	default:
		guards.ActorShare, _ = strconv.ParseFloat(share, 64)
	}
	window, err := pick(g.burstWindow, file.BurstWindow, normalizeWindow)
	if err != nil {
		if errors.Is(err, errConflict) {
			return conflict(g.name("burst-window"), "burstWindow", g.burstWindow, file.BurstWindow)
		}
		return fail(2, "--"+g.name("burst-window")+": "+err.Error())
	}
	switch window {
	case "":
	case "off":
		guards.BurstWindow = 0
	default:
		guards.BurstWindow, _ = time.ParseDuration(window)
	}
	for _, n := range []struct {
		flag, field string
		value       int
		fileValue   int
		dst         *int
	}{
		{g.name("min-actors"), "minActors", g.minActors, file.MinActors, &gates.MinActors},
		{g.name("min-sources"), "minSources", g.minSources, file.MinSources, &gates.MinSources},
	} {
		changed := fs.Changed(n.flag)
		switch {
		case changed && n.fileValue != 0 && n.value != n.fileValue:
			return conflict(n.flag, n.field, strconv.Itoa(n.value), strconv.Itoa(n.fileValue))
		case changed:
			*n.dst = n.value
		case n.fileValue != 0:
			*n.dst = n.fileValue
		}
	}
	if err := guards.Validate(); err != nil {
		return fail(2, err.Error())
	}
	if err := gates.Validate(); err != nil {
		return fail(2, err.Error())
	}
	return nil
}

var errConflict = errors.New("conflict")

// pick normalizes a flag value and a file value and returns the declared
// one; both declared and different is errConflict.
func pick(flagValue, fileValue string, normalize func(string) (string, error)) (string, error) {
	f, err := normalize(flagValue)
	if err != nil {
		return "", err
	}
	c, err := normalize(fileValue)
	if err != nil {
		return "", err
	}
	switch {
	case f != "" && c != "" && f != c:
		return "", errConflict
	case f != "":
		return f, nil
	}
	return c, nil
}

func normalizeShare(v string) (string, error) {
	if v == "" || v == "off" {
		return v, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return "", fmt.Errorf("%q is not a number or off", v)
	}
	return strconv.FormatFloat(f, 'g', -1, 64), nil
}

func normalizeWindow(v string) (string, error) {
	if v == "" || v == "off" {
		return v, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return "", fmt.Errorf("%q is not a duration or off", v)
	}
	return d.String(), nil
}
