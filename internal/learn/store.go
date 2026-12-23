package learn

import (
	"crypto/ed25519"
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

// ErrNoGeneration means a directory has no generation that can be used.
var ErrNoGeneration = errors.New("no readable learned pack generation")

// Skipped is a generation Current could not use.
type Skipped struct {
	Generation int
	Err        error
}

// Current reads the newest generation that verifies; skipped lists the
// newer ones it could not read and why.
func Current(root string, now time.Time) (*learnedpack.Pack, []Skipped, error) {
	return CurrentTrusted(root, now, nil)
}

// CurrentTrusted is Current that, with trusted keys, also skips the
// generations that are not signed by one of them: an unsigned or
// foreign generation never becomes the one in use.
func CurrentTrusted(root string, now time.Time, trusted []ed25519.PublicKey) (*learnedpack.Pack, []Skipped, error) {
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
			if err := p.Verify(trusted); err != nil {
				skipped = append(skipped, Skipped{g.Number, err})
				continue
			}
			return p, skipped, nil
		}
		skipped = append(skipped, Skipped{g.Number, err})
	}
	return nil, skipped, ErrNoGeneration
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
// the previous generation always remains to fall back on) and leftover
// temporary directories of interrupted writes older than staleTemp. It
// never removes the newest generation that reads, nor, for each of keys
// (the trusted keys and the writer's own), the newest generation whose
// signature verifies with it: a reader that trusts only that key keeps a
// generation to use however many unsigned or foreign ones follow. A key ID
// alone is not trusted, since anyone who can write the directory can copy
// it. It returns what it removed.
func Prune(root string, keep int, now time.Time, keys []ed25519.PublicKey) ([]string, error) {
	keep = min(max(keep, MinKeep), MaxKeep)
	gens, err := Generations(root)
	if err != nil {
		return nil, err
	}
	protect := map[int]bool{}
	readable, verified := false, make([]bool, len(keys))
	for _, g := range gens {
		p, err := learnedpack.Read(g.Dir, now)
		if err != nil {
			continue
		}
		if !readable {
			readable, protect[g.Number] = true, true
		}
		for i, k := range keys {
			if !verified[i] && p.Verify([]ed25519.PublicKey{k}) == nil {
				verified[i], protect[g.Number] = true, true
			}
		}
	}
	var removed []string
	for _, g := range gens[min(keep, len(gens)):] {
		if protect[g.Number] {
			continue
		}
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
		if !tmpName.MatchString(e.Name()) {
			continue
		}
		// A recent one may belong to a writer still filling it.
		if info, err := e.Info(); err != nil || now.Sub(info.ModTime()) < staleTemp {
			continue
		}
		if err := os.RemoveAll(filepath.Join(root, e.Name())); err != nil {
			return removed, err
		}
		removed = append(removed, e.Name())
	}
	return removed, nil
}

// staleTemp is how old an interrupted write's temporary directory must be
// before Prune removes it.
const staleTemp = 15 * time.Minute

// Source returns the generation a writer derives the next one from. With
// keys (the trusted keys plus the writer's own signing key), only a
// generation that verifies with one of them qualifies: a newer unsigned or
// foreign generation is skipped, so a planted generation is never carried
// forward under a trusted signature. A directory whose generations are
// signed, but none by these keys, is refused. A pack never signed before
// may be signed for the first time.
func Source(root string, now time.Time, keys []ed25519.PublicKey) (*learnedpack.Pack, []Skipped, error) {
	if len(keys) == 0 {
		return Current(root, now)
	}
	p, skipped, err := CurrentTrusted(root, now, keys)
	if err == nil {
		return p, skipped, nil
	}
	gens, gerr := Generations(root)
	if gerr != nil {
		return nil, nil, gerr
	}
	for _, g := range gens {
		if q, err := learnedpack.Read(g.Dir, now); err == nil && q.Signature != nil {
			return nil, skipped, fmt.Errorf("generation %d is signed by key %s, which is not trusted here, and no generation verifies with the trusted keys: nothing is derived from it", g.Number, q.Signature.KeyID)
		}
		// A signed generation that no longer reads still means the pack
		// was signed: damaging it must not make the pack look new.
		if _, err := os.Lstat(filepath.Join(g.Dir, learnedpack.SignatureFile)); err == nil {
			return nil, skipped, fmt.Errorf("generation %d has a signature but does not read, and no generation verifies with the trusted keys: nothing is derived from it", g.Number)
		}
	}
	return Current(root, now)
}

var tmpName = regexp.MustCompile(`^\.gen-[0-9]{6}\.tmp-[0-9]+$`)
