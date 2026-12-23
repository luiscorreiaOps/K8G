package learn

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
)

// A store is a directory of pack generations named gen-000001, gen-000002
// and so on. The newest generation that reads cleanly is the one in use;
// a damaged newer one is reported and skipped, so a bad write never takes
// learning away.

var generationName = regexp.MustCompile(`^gen-([0-9]{6})$`)

// Limits of a store.
const (
	MinKeep     = 2
	MaxKeep     = 50
	DefaultKeep = 5
	maxGen      = 999999
)

// Generation is one generation directory.
type Generation struct {
	Number int
	Dir    string
}

// Generations lists root's generation directories, newest first.
func Generations(root string) ([]Generation, error) {
	if err := learnedpack.CheckDir(root); err != nil {
		return nil, fmt.Errorf("learned pack directory %s: %w", root, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []Generation
	for _, e := range entries {
		m := generationName.FindStringSubmatch(e.Name())
		if m == nil || !e.IsDir() {
			continue
		}
		n, _ := strconv.Atoi(m[1])
		out = append(out, Generation{n, filepath.Join(root, e.Name())})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number > out[j].Number })
	return out, nil
}

// Skipped is a generation Current could not use.
type Skipped struct {
	Generation int
	Err        error
}

// Current reads the newest generation that verifies; skipped lists the
// newer ones it could not read and why.
func Current(root string, now time.Time) (*learnedpack.Pack, []Skipped, error) {
	gens, err := Generations(root)
	if err != nil {
		return nil, nil, err
	}
	var skipped []Skipped
	for _, g := range gens {
		p, err := learnedpack.Read(g.Dir, now)
		if err == nil {
			if p.Manifest.Generation != g.Number {
				skipped = append(skipped, Skipped{g.Number, errors.New("its manifest names another generation")})
				continue
			}
			return p, skipped, nil
		}
		skipped = append(skipped, Skipped{g.Number, err})
	}
	return nil, skipped, errors.New("no readable learned pack generation")
}

// NextDir is the directory of the generation after the newest one.
func NextDir(root string) (string, int, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", 0, err
	}
	gens, err := Generations(root)
	if err != nil {
		return "", 0, err
	}
	n := 1
	if len(gens) > 0 {
		n = gens[0].Number + 1
	}
	if n > maxGen {
		return "", 0, errors.New("generation numbers exhausted; start a new directory")
	}
	return filepath.Join(root, fmt.Sprintf("gen-%06d", n)), n, nil
}

// Prune removes the oldest generations beyond keep (at least MinKeep, so
// the previous generation always remains to fall back on) and any
// leftover temporary directory of an interrupted write. It returns what it
// removed.
func Prune(root string, keep int) ([]string, error) {
	keep = min(max(keep, MinKeep), MaxKeep)
	gens, err := Generations(root)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, g := range gens[min(keep, len(gens)):] {
		if err := os.RemoveAll(g.Dir); err != nil {
			return removed, err
		}
		removed = append(removed, filepath.Base(g.Dir))
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return removed, err
	}
	for _, e := range entries {
		if tmpName.MatchString(e.Name()) {
			if err := os.RemoveAll(filepath.Join(root, e.Name())); err != nil {
				return removed, err
			}
			removed = append(removed, e.Name())
		}
	}
	return removed, nil
}

var tmpName = regexp.MustCompile(`^\.gen-[0-9]{6}\.tmp-[0-9]+$`)
