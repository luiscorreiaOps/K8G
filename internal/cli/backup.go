package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/backup"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/learn"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/luiscorreiaOps/K8G/internal/store"
)

// backupSources are the files a backup holds, by kind; empty ones are
// left out.
type backupSources struct {
	console, cli, models, rules, db string
	learned                         []string
}

// learnedFile is the only shape of a file inside a learned pack directory
// that a backup holds or restores: a generation's own files.
var learnedFile = regexp.MustCompile(`^gen-[0-9]{6}/(manifest\.json|rules\.json|routines\.json|provenance\.json|manifest\.sig)$`)

// sqliteHeader starts every SQLite database file.
var sqliteHeader = []byte("SQLite format 3\x00")

// homeDir is the user's home directory, or "" when unknown.
func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Clean(h)
}

// toOrigin writes an absolute path as "~/..." under the home directory,
// so a backup restores into another home.
func toOrigin(abs string) string {
	if h := homeDir(); h != "" {
		if rel, err := filepath.Rel(h, abs); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
			return "~/" + filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(abs)
}

// readSource reads one regular file of at most max bytes, refusing a
// link, another account's file and one others can write.
func readSource(path string, max int64) ([]byte, error) {
	raw, _, err := readBoundedFile(path, max, false)
	return raw, err
}

// collectBackup reads and checks every source: a file that its own
// command would refuse is not backed up either.
func collectBackup(src backupSources, now time.Time) ([]backup.File, error) {
	var files []backup.File
	add := func(kind backup.Kind, path, name string, check func(string) error) error {
		if path == "" {
			return nil
		}
		abs, err := filepath.Abs(expandHome(path))
		if err != nil {
			return err
		}
		if _, err := os.Lstat(abs); errors.Is(err, fs.ErrNotExist) && kind == backup.KindConsole {
			return nil
		}
		if err := check(abs); err != nil {
			return fmt.Errorf("%s %s: %w", kind, path, err)
		}
		max := backup.DefaultLimits.MaxEntry
		if kind == backup.KindDB {
			max = backup.DefaultLimits.MaxDB
		}
		data, err := readSource(abs, max)
		if err != nil {
			return fmt.Errorf("%s %s: %w", kind, path, err)
		}
		files = append(files, backup.File{Entry: backup.Entry{Kind: kind, Name: string(kind) + "/" + name, Origin: toOrigin(abs)}, Data: data})
		return nil
	}
	if err := add(backup.KindConsole, src.console, "console.json", func(p string) error { _, _, err := consolecfg.Load(p); return err }); err != nil {
		return nil, err
	}
	if err := add(backup.KindCLI, src.cli, "config.json", func(p string) error { _, err := config.Load(p); return err }); err != nil {
		return nil, err
	}
	if err := add(backup.KindModels, src.models, "models.json", func(p string) error { _, err := loadModelsConfig(p); return err }); err != nil {
		return nil, err
	}
	if err := add(backup.KindRules, src.rules, "rules"+filepath.Ext(src.rules), func(p string) error { _, err := localrules.Load(p, now); return err }); err != nil {
		return nil, err
	}
	for i, dir := range src.learned {
		abs, err := filepath.Abs(expandHome(dir))
		if err != nil {
			return nil, err
		}
		if _, _, err := learn.Current(abs, now); err != nil {
			return nil, fmt.Errorf("learned pack %s: %w", dir, err)
		}
		err = filepath.WalkDir(abs, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(abs, p)
			rel = filepath.ToSlash(rel)
			switch {
			case d.Type()&fs.ModeSymlink != 0:
				return fmt.Errorf("%s is a link; a backup holds only regular files", p)
			case d.IsDir() || rel == learn.LockFile:
				return nil
			case !learnedFile.MatchString(rel):
				// Only a generation's own files are part of the pack.
				return nil
			}
			data, err := readSource(p, learnedpack.MaxPackBytes)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			files = append(files, backup.File{Entry: backup.Entry{Kind: backup.KindLearned, Name: fmt.Sprintf("learned/%d/%s", i+1, rel), Origin: toOrigin(p), Group: toOrigin(abs)}, Data: data})
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("learned pack %s: %w", dir, err)
		}
	}
	if src.db != "" {
		if st, err := os.Stat(expandHome(src.db) + "-wal"); err == nil && st.Size() > 0 {
			return nil, fmt.Errorf("incidents database %s has writes not yet in the file (%s-wal): stop the k8g process using it, then export again", src.db, src.db)
		}
		if err := add(backup.KindDB, src.db, "incidents.db", checkSQLiteFile); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func checkSQLiteFile(p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, len(sqliteHeader))
	if _, err := io.ReadFull(f, head); err != nil || !bytes.Equal(head, sqliteHeader) {
		return errors.New("not an SQLite database")
	}
	return nil
}

// writeBackup writes the archive to out, a new file (never replacing
// one) with mode 0600.
func writeBackup(out string, files []backup.File, key []byte) (backup.Manifest, error) {
	m := backup.Manifest{K8GVersion: Version, CreatedAt: time.Now().UTC(), Actor: actor()}
	var buf bytes.Buffer
	if err := backup.Encode(&buf, m, files, key); err != nil {
		return m, err
	}
	m.Format = backup.Format
	for _, f := range files {
		m.Entries = append(m.Entries, f.Entry)
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return m, fmt.Errorf("%s exists; a backup never replaces a file", out)
		}
		return m, err
	}
	if _, err = f.Write(buf.Bytes()); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(out)
	}
	return m, err
}

// auditBackup records an export or import: who, which kinds and paths
// with their checksums, never their content.
func auditBackup(dir, event, archive string, entries []backup.Entry) error {
	e := consolecfg.Entry{Actor: actor(), Event: event, Target: evidence.Safe(archive), Via: "cli"}
	for _, x := range entries {
		e.Files = append(e.Files, consolecfg.FileRecord{Kind: string(x.Kind), Path: x.Origin, SHA256: x.SHA256})
	}
	return consolecfg.Append(filepath.Join(dir, "backup-audit.log"), e)
}

// restoreItem is one entry of an import plan.
type restoreItem struct {
	backup.File
	// target is where the entry goes; base is the directory it was
	// placed under (home, --dest, or a directory a flag named), from
	// which every directory down to target must be a real one.
	target, base string
	// action is create, replace or unchanged; summary says how it differs.
	action, summary string
}

// restorePlaces are where an import may write. console is the console
// settings file. dest, when set, receives every other entry under its
// archive name. db and learned are places the user named for the
// incidents database and the learned packs (by pack number, from 1).
type restorePlaces struct {
	console, dest, db string
	learned           []string
	// home is the home directory; k8gDir is K8G's own config directory
	// (<user config dir>/k8g), the only hidden directory an entry may
	// return to without a flag.
	home, k8gDir string
}

// defaultRestorePlaces fills home and k8gDir from the environment.
func defaultRestorePlaces(console string) restorePlaces {
	p := restorePlaces{console: console, home: homeDir()}
	if dir, err := os.UserConfigDir(); err == nil {
		p.k8gDir = filepath.Join(filepath.Clean(dir), "k8g")
	}
	return p
}

// importPlan decides where each entry goes and checks it with its
// owner's own validation, on a private staging copy, before anything is
// written.
func importPlan(files []backup.File, only []backup.Kind, places restorePlaces, now time.Time) ([]restoreItem, []string, error) {
	stage, err := os.MkdirTemp("", "k8g-import-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(stage)
	var items []restoreItem
	groups := map[string]string{}
	for _, f := range files {
		if len(only) > 0 && !slices.Contains(only, f.Kind) {
			continue
		}
		target, base, err := restoreTarget(f.Entry, places)
		if err != nil {
			return nil, nil, err
		}
		staged := filepath.Join(stage, filepath.FromSlash(f.Name))
		if err := os.MkdirAll(filepath.Dir(staged), 0o700); err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(staged, f.Data, 0o600); err != nil {
			return nil, nil, err
		}
		if f.Kind == backup.KindLearned {
			rel := strings.TrimPrefix(f.Origin, strings.TrimSuffix(f.Group, "/")+"/")
			groups[filepath.Join(stage, filepath.FromSlash(path2dir(f.Name, rel)))] = f.Name
		}
		var check error
		switch f.Kind {
		case backup.KindConsole:
			_, _, check = consolecfg.Load(staged)
		case backup.KindCLI:
			_, check = config.Load(staged)
		case backup.KindModels:
			_, check = loadModelsConfig(staged)
		case backup.KindRules:
			_, check = localrules.Load(staged, now)
		case backup.KindDB:
			if check = checkSQLiteFile(staged); check == nil {
				var s *incidentstore.Store
				if s, check = incidentstore.Open(staged); check == nil {
					check = s.Close()
				}
			}
		}
		if check != nil {
			return nil, nil, fmt.Errorf("entry %s (%s) does not pass its checks: %w", f.Name, f.Kind, check)
		}
		it := planItem(f, target)
		it.base = base
		items = append(items, it)
	}
	for dir, name := range groups {
		if _, _, err := learn.Current(dir, now); err != nil {
			return nil, nil, fmt.Errorf("learned pack of %s does not pass its checks: %w", name, err)
		}
	}
	return items, secretsToProvide(items), nil
}

// path2dir is the staged learned pack root of an archive name whose
// path inside the pack is rel.
func path2dir(name, rel string) string {
	return strings.TrimSuffix(strings.TrimSuffix(name, rel), "/")
}

// learnedPackPath splits a learned entry into its pack number (from 1)
// and its path inside the pack, and refuses any other file.
func learnedPackPath(e backup.Entry) (int, string, error) {
	rel := strings.TrimPrefix(e.Origin, strings.TrimSuffix(e.Group, "/")+"/")
	num, inName, ok := strings.Cut(strings.TrimPrefix(e.Name, "learned/"), "/")
	n := 0
	for _, r := range num {
		if r < '0' || r > '9' || n > 999 {
			ok = false
			break
		}
		n = n*10 + int(r-'0')
	}
	if !ok || n < 1 || num != fmt.Sprint(n) || inName != rel || !learnedFile.MatchString(rel) {
		return 0, "", fmt.Errorf("entry %s is not a file of a learned pack generation", e.Name)
	}
	return n, rel, nil
}

// restoreTarget is where an entry is restored, and the directory it was
// placed under. Every kind has a fixed place:
//
//   - console: the console settings file, always;
//   - cli, models, rules: back where it was under the home directory, or
//     under --dest; it must end in .json (rules also .yaml or .yml);
//   - db: the --incidents-db file, under --dest, or back where it was only
//     when that is inside K8G's own config directory; it must end in .db
//     unless the user named the file;
//   - learned: the --learned-pack directory of its pack, under --dest, or
//     back where it was only inside K8G's own config directory; only a
//     generation's own files.
//
// Below its base no directory may be hidden (a dot name), except inside
// K8G's own config directory, and no directory or target may be a link.
// An archive therefore cannot aim a file at, say, ~/.ssh or a shell
// profile.
func restoreTarget(e backup.Entry, p restorePlaces) (string, string, error) {
	if e.Kind == backup.KindConsole {
		return p.console, filepath.Dir(p.console), nil
	}
	var target, base string
	named := false
	switch {
	case e.Kind == backup.KindDB && p.db != "":
		base, target, named = filepath.Dir(p.db), p.db, true
	case e.Kind == backup.KindLearned && len(p.learned) > 0:
		n, rel, err := learnedPackPath(e)
		if err != nil {
			return "", "", err
		}
		if n > len(p.learned) {
			return "", "", fmt.Errorf("entry %s is in learned pack %d, but only %d --learned-pack directories were named: name one per pack, in order", e.Name, n, len(p.learned))
		}
		base = p.learned[n-1]
		target = filepath.Join(base, filepath.FromSlash(rel))
	case p.dest != "":
		base, target = p.dest, filepath.Join(p.dest, filepath.FromSlash(e.Name))
	default:
		rest, ok := strings.CutPrefix(e.Origin, "~/")
		if !ok || p.home == "" {
			return "", "", fmt.Errorf("entry %s came from %s, outside your home directory: restore it with --dest DIR", e.Name, e.Origin)
		}
		base, target = p.home, filepath.Join(p.home, filepath.FromSlash(rest))
		if (e.Kind == backup.KindDB || e.Kind == backup.KindLearned) && !insideDir(p.k8gDir, target) {
			flag := "--incidents-db FILE"
			if e.Kind == backup.KindLearned {
				flag = "--learned-pack DIR"
			}
			return "", "", fmt.Errorf("entry %s from %s: name its place with %s or --dest DIR (a %s entry returns in place only inside K8G's config directory, %s)", e.Name, e.Origin, flag, e.Kind, p.k8gDir)
		}
	}
	if e.Kind == backup.KindLearned {
		if _, _, err := learnedPackPath(e); err != nil {
			return "", "", err
		}
	}
	ext := strings.ToLower(filepath.Ext(target))
	switch e.Kind {
	case backup.KindCLI, backup.KindModels:
		if ext != ".json" {
			return "", "", fmt.Errorf("entry %s: a %s file must end in .json, not %s", e.Name, e.Kind, filepath.Base(target))
		}
	case backup.KindRules:
		if ext != ".json" && ext != ".yaml" && ext != ".yml" {
			return "", "", fmt.Errorf("entry %s: a rules file must end in .json, .yaml or .yml", e.Name)
		}
	case backup.KindDB:
		if ext != ".db" && !named {
			return "", "", fmt.Errorf("entry %s: an incidents database must end in .db, not %s; name the file with --incidents-db FILE", e.Name, filepath.Base(target))
		}
	}
	if err := checkRestorePath(base, target, p.k8gDir, !named); err != nil {
		return "", "", fmt.Errorf("entry %s: %w", e.Name, err)
	}
	return target, base, nil
}

// insideDir reports whether path is dir or inside it.
func insideDir(dir, path string) bool {
	if dir == "" {
		return false
	}
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// checkRestorePath refuses a target outside base, a hidden directory or
// file below base (when hidden is checked) other than inside k8gDir,
// and a link or non-directory on the way from base to target, or a
// target that exists but is not a regular file.
func checkRestorePath(base, target, k8gDir string, hidden bool) error {
	base, target = filepath.Clean(base), filepath.Clean(target)
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == "." || !insideDir(base, target) {
		return fmt.Errorf("%s is not inside %s", target, base)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if hidden {
		inK8G := insideDir(k8gDir, target) && target != k8gDir
		for i, part := range parts {
			// A hidden name is allowed only on the way to K8G's own
			// config directory, never inside it or anywhere else.
			if strings.HasPrefix(part, ".") && !(inK8G && insideDir(filepath.Join(base, filepath.Join(parts[:i+1]...)), k8gDir)) {
				return fmt.Errorf("refusing to write under a hidden name (%s): only the way to K8G's own config directory (%s) may be hidden", part, k8gDir)
			}
		}
	}
	cur := base
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case st.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("%s is a link; an import never writes through one", cur)
		case i < len(parts)-1 && !st.IsDir():
			return fmt.Errorf("%s is not a directory", cur)
		case i == len(parts)-1 && !st.Mode().IsRegular():
			return fmt.Errorf("%s is not a regular file", cur)
		}
	}
	return nil
}

// sqliteSidecars are the files SQLite keeps beside a database: a -wal
// left there would be replayed over a restored database, showing the old
// rows instead of the backup's.
var sqliteSidecars = []string{"-wal", "-shm"}

// staleSidecars lists the -wal and -shm files beside target.
func staleSidecars(target string) []string {
	var out []string
	for _, side := range sqliteSidecars {
		if _, err := os.Lstat(target + side); err == nil {
			out = append(out, filepath.Base(target+side))
		}
	}
	return out
}

func planItem(f backup.File, target string) restoreItem {
	it := restoreItem{File: f, target: target, action: "create"}
	if f.Kind == backup.KindDB {
		// A -wal or -shm beside the target belongs to the database there
		// now: restoring needs --replace, which moves them aside with it.
		if sides := staleSidecars(target); len(sides) > 0 {
			it.action, it.summary = "replace", "moves aside "+strings.Join(sides, " and ")
			if old, err := os.ReadFile(target); err == nil {
				it.summary = fmt.Sprintf("%d bytes now, %d from the backup; %s", len(old), len(f.Data), it.summary)
			}
			return it
		}
	}
	old, err := os.ReadFile(target)
	if err != nil {
		return it
	}
	if backup.Sum(old) == f.SHA256 {
		it.action, it.summary = "unchanged", "same content"
		return it
	}
	it.action = "replace"
	if f.Kind == backup.KindDB || f.Kind == backup.KindLearned && strings.HasSuffix(f.Name, ".sig") {
		it.summary = fmt.Sprintf("%d bytes now, %d from the backup", len(old), len(f.Data))
		return it
	}
	added, removed := lineDiff(string(old), string(f.Data))
	it.summary = fmt.Sprintf("+%d -%d lines", added, removed)
	return it
}

// lineDiff counts the lines only in b (added) and only in a (removed).
func lineDiff(a, b string) (added, removed int) {
	count := map[string]int{}
	for _, l := range strings.Split(a, "\n") {
		count[l]++
	}
	for _, l := range strings.Split(b, "\n") {
		if count[l] > 0 {
			count[l]--
		} else {
			added++
		}
	}
	for _, n := range count {
		removed += n
	}
	return added, removed
}

// secretsToProvide lists the keys the restored files name but a backup
// never holds.
func secretsToProvide(items []restoreItem) []string {
	var out []string
	note := func(what string) {
		if !slices.Contains(out, what) {
			out = append(out, what)
		}
	}
	keySource := func(owner, env, file string) {
		if env != "" {
			note(fmt.Sprintf("%s: set the environment variable %s to the API key", owner, env))
		}
		if file != "" {
			note(fmt.Sprintf("%s: put the API key in %s (mode 0600, yours)", owner, file))
		}
	}
	for _, it := range items {
		switch it.Kind {
		case backup.KindConsole:
			if s, err := consolecfg.Decode(it.Data); err == nil {
				keySource("console settings", s.AI.APIKeyEnv, s.AI.APIKeyFile)
			}
		case backup.KindModels:
			var cfg modelsConfig
			if decodeStrict(it.Data, &cfg) == nil {
				for _, p := range cfg.Profiles {
					keySource("model profile "+p.Name, p.APIKeyEnv, p.APIKeyFile)
				}
			}
		case backup.KindCLI:
			var c config.Config
			if decodeStrict(it.Data, &c) == nil {
				if c.Learned != nil && c.Learned.SignKey != "" {
					note("learned.signKey: put the private signing key at " + c.Learned.SignKey)
				}
				if c.Learned != nil {
					for _, k := range c.Learned.TrustedKeys {
						note("learned.trustedKeys: put the public key at " + k)
					}
				}
				if c.Ranking != nil && c.Ranking.EventKey != "" && c.Ranking.EventKey != "off" {
					note("ranking.eventKey: put the HMAC key at " + c.Ranking.EventKey)
				}
			}
		}
	}
	return out
}

// applyPlan writes every item that is not unchanged: the old file is
// kept as <name>.bak-<time>, and the new one written atomically, 0600.
func applyPlan(items []restoreItem, now time.Time) error {
	stamp := now.UTC().Format("20060102T150405Z")
	for _, it := range items {
		if it.action == "unchanged" {
			continue
		}
		// Check again just before writing: no link may have appeared on
		// the way from the base to the target since the plan.
		if err := checkRestorePath(it.base, it.target, "", false); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(it.target), 0o700); err != nil {
			return err
		}
		if it.Kind == backup.KindLearned {
			root := filepath.Dir(filepath.Dir(it.target))
			if err := learnedpack.CheckDir(root); err != nil {
				return fmt.Errorf("learned pack directory %s: %w", root, err)
			}
		}
		bakPath := it.target + ".bak-" + stamp
		if it.Kind == backup.KindDB {
			used, err := sqliteInUse(it.target)
			if err != nil {
				return fmt.Errorf("cannot tell whether %s is in use: %w", it.target, err)
			}
			if used {
				return fmt.Errorf("%s is open in another process: stop the k8g process using it, then import again", it.target)
			}
		}
		if it.action == "replace" {
			st, err := os.Lstat(it.target)
			switch {
			case errors.Is(err, fs.ErrNotExist) && it.Kind == backup.KindDB:
				// Only stale -wal or -shm files are there.
			case err != nil:
				return err
			case !st.Mode().IsRegular():
				return fmt.Errorf("%s is not a regular file; nothing was written to it", it.target)
			default:
				old, err := os.ReadFile(it.target)
				if err != nil {
					return err
				}
				bak, err := os.OpenFile(bakPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
				if err != nil {
					return fmt.Errorf("cannot keep the old %s: %w", it.target, err)
				}
				_, err = bak.Write(old)
				if cerr := bak.Close(); err == nil {
					err = cerr
				}
				if err != nil {
					return err
				}
			}
		}
		if it.Kind == backup.KindDB {
			// The old database's -wal and -shm go with its .bak copy, named
			// so SQLite pairs them with it; none is left for the restored
			// file to replay.
			for _, side := range sqliteSidecars {
				if _, err := os.Lstat(it.target + side); err != nil {
					continue
				}
				if err := os.Rename(it.target+side, bakPath+side); err != nil {
					return fmt.Errorf("cannot move %s aside: %w", it.target+side, err)
				}
			}
		}
		if err := consolecfg.WriteAtomic(it.target, it.Data); err != nil {
			return fmt.Errorf("%s: %w", it.target, err)
		}
	}
	return nil
}

func printPlan(w io.Writer, items []restoreItem) {
	for _, it := range items {
		line := fmt.Sprintf("  %-9s %-8s %s", it.action, it.Kind, evidence.Safe(it.target))
		if it.summary != "" {
			line += "  (" + it.summary + ")"
		}
		fmt.Fprintln(w, line)
	}
}

func parseKinds(raw []string) ([]backup.Kind, error) {
	var out []backup.Kind
	for _, r := range raw {
		for _, k := range strings.Split(r, ",") {
			k = strings.ToLower(strings.TrimSpace(k))
			if !backup.Known(backup.Kind(k)) {
				return nil, fmt.Errorf("unknown --only kind %q (console, cli, models, rules, learned or db)", k)
			}
			out = append(out, backup.Kind(k))
		}
	}
	return out, nil
}

func readBackupKey(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	return store.LoadVaultKey(expandHome(path))
}

// readBackup opens and verifies the archive at path.
func readBackup(path, keyFile string) (backup.Manifest, []backup.File, error) {
	key, err := readBackupKey(keyFile)
	if err != nil {
		return backup.Manifest{}, nil, err
	}
	f, err := os.Open(expandHome(path))
	if err != nil {
		return backup.Manifest{}, nil, err
	}
	defer f.Close()
	return backup.Read(f, key, backup.DefaultLimits)
}

// configBackupCommands are 'k8g config export' and 'k8g config import'.
func configBackupCommands(out, errOut io.Writer) []*cobra.Command {
	var src backupSources
	var exportOut, keyFile, consoleFlag string
	var includeDB bool
	export := &cobra.Command{Use: "export", Short: "Write a backup of your K8G settings to a new file",
		Long: `Writes one file holding your K8G settings, to keep them when you change or
reinstall a machine: the console settings, the --config file, the model
profiles (--model-config), a local rules file (--local-rules) and learned
packs (--learned-pack). --include-db adds the incidents database.

A backup never holds a key: not model API keys, key files, the Evidence
Vault key, the ranking event key, tokens or webhook secrets, and nothing
of the lab remediation state (approvals, nonces, audit chain). It keeps
only the names of the variables and the paths of the files that hold
them; 'k8g config import' lists what to provide again.

The file is a tar.gz with a manifest of every entry's kind, origin, size
and SHA-256, created new with mode 0600 (an existing file is never
replaced). It holds endpoints, host names and namespaces: keep it
private, or seal it with --encrypt-key-file and a key from 'k8g store
new-key'. Every export is recorded in backup-audit.log next to the
console settings. See docs/console.md.`,
		Example: `# Console settings, the config file and model profiles
k8g config export --out k8g-backup.tgz --config k8g-config.json --model-config models.json
# Everything, with the incidents database, sealed with a key file
k8g store new-key --file ~/.config/k8g-keys/backup.key
k8g config export --out k8g-backup.tgz --include-db --incidents-db incidents.db \
  --learned-pack ~/k8g/learned --encrypt-key-file ~/.config/k8g-keys/backup.key`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if exportOut == "" {
				return fail(2, "export requires --out")
			}
			if includeDB != (src.db != "") {
				return fail(2, "--include-db and --incidents-db go together: name the database to include")
			}
			key, err := readBackupKey(keyFile)
			if err != nil {
				return fail(2, "--encrypt-key-file: "+err.Error())
			}
			console, err := consoleSettingsPath(consoleFlag)
			if err != nil {
				return fail(2, err.Error())
			}
			s := src
			s.console = console
			if f := cmd.Flag("config"); f != nil {
				s.cli = f.Value.String()
			}
			files, err := collectBackup(s, time.Now())
			if err != nil {
				return fail(2, err.Error())
			}
			if len(files) == 0 {
				return fail(2, "nothing to back up: no console settings yet, and no --config, --model-config, --local-rules, --learned-pack or --incidents-db named")
			}
			if includeDB {
				fmt.Fprintln(errOut, "Warning: the incidents database holds cluster data (resources, events, notes) and can be large; keep the backup private.")
			}
			m, err := writeBackup(expandHome(exportOut), files, key)
			if err != nil {
				return fail(1, "cannot write the backup: "+err.Error())
			}
			if err := auditBackup(filepath.Dir(console), "export", exportOut, m.Entries); err != nil {
				return fail(1, "backup written, but not recorded in the audit log: "+err.Error())
			}
			fmt.Fprintf(out, "Wrote %s (%d entries", exportOut, len(m.Entries))
			if key != nil {
				fmt.Fprint(out, ", encrypted")
			}
			fmt.Fprintln(out, "):")
			for _, e := range m.Entries {
				fmt.Fprintf(out, "  %-8s %s  %d bytes  sha256 %s\n", e.Kind, evidence.Safe(e.Origin), e.Size, e.SHA256[:12])
			}
			if key == nil {
				fmt.Fprintln(out, "It holds endpoints and host names but no keys: keep it private.")
			}
			return nil
		}}
	export.Flags().StringVar(&exportOut, "out", "", "New file to write (required); an existing file is never replaced")
	export.Flags().BoolVar(&includeDB, "include-db", false, "Also back up the incidents database named by --incidents-db (cluster data; can be large)")
	export.Flags().StringVar(&src.db, "incidents-db", "", "Incidents SQLite database, with --include-db")
	export.Flags().StringVar(&src.models, "model-config", "", "Model profiles file to back up")
	export.Flags().StringVar(&src.rules, "local-rules", "", "Local rules file to back up")
	export.Flags().StringArrayVar(&src.learned, "learned-pack", nil, "Learned pack directory to back up, repeatable")
	export.Flags().StringVar(&keyFile, "encrypt-key-file", "", "Seal the backup with this AES-256 key file from 'k8g store new-key'")
	export.Flags().StringVar(&consoleFlag, "console-settings", "", "Console settings file (default: k8g/console.json in your user config directory)")

	var dryRun, replace bool
	var only []string
	var importKey, dest, importConsole, importDB string
	var importLearned []string
	imp := &cobra.Command{Use: "import FILE", Short: "Restore your K8G settings from a backup",
		Long: `Restores a backup written by 'k8g config export'. Nothing is written
until the whole backup checks out: its manifest, every checksum, every
name (no absolute paths, no "..", no links or devices), the bounds on
sizes, and each file against the same checks its own command applies.

It first prints the plan: each file it would create, replace or leave
unchanged, with a summary of the differences. Replacing a file needs
--replace, and the old file is kept as <name>.bak-<time>. --dry-run
prints the plan and writes nothing; --only restores some kinds:
console, cli, models, rules, learned, db.

Each kind restores only to a fixed place, shown in the plan:
  console  the console settings file (--console-settings), always
  cli, models, rules
           back where it was under your home directory, ending in .json
           (rules also .yaml or .yml); a file from elsewhere needs --dest
  db       the file named by --incidents-db; without it, back where it
           was only inside K8G's config directory (k8g/ in your user
           config directory), ending in .db
  learned  the directories named by --learned-pack, one per pack in the
           backup's order; without them, back where it was only inside
           K8G's config directory; only a generation's own files
A database another process has open is never replaced; a -wal or -shm
beside the target needs --replace and moves aside with the old file as
<name>.bak-<time>-wal and -shm.
--dest DIR puts every entry but the console settings under DIR by its
name in the backup. A file is never written under a hidden directory
(other than the way to K8G's config directory), through a link, or over
anything but a regular file.

Afterwards it lists every key the restored files name, which a backup
never holds, and where to put it. Every import is recorded in
backup-audit.log next to the console settings.`,
		Example: `# See what would change
k8g config import k8g-backup.tgz --dry-run
# Restore everything, replacing what differs
k8g config import k8g-backup.tgz --replace
# Restore only the console settings and model profiles
k8g config import k8g-backup.tgz --only console,models
# Put the incidents database and a learned pack where you keep them
k8g config import k8g-backup.tgz --incidents-db ~/k8g/incidents.db --learned-pack ~/k8g/learned`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			kinds, err := parseKinds(only)
			if err != nil {
				return fail(2, err.Error())
			}
			console, err := consoleSettingsPath(importConsole)
			if err != nil {
				return fail(2, err.Error())
			}
			places := defaultRestorePlaces(console)
			abs := func(p string) (string, error) { return filepath.Abs(expandHome(p)) }
			if dest != "" {
				if places.dest, err = abs(dest); err != nil {
					return fail(2, err.Error())
				}
			}
			if importDB != "" {
				if places.db, err = abs(importDB); err != nil {
					return fail(2, err.Error())
				}
			}
			for _, d := range importLearned {
				a, err := abs(d)
				if err != nil {
					return fail(2, err.Error())
				}
				places.learned = append(places.learned, a)
			}
			m, files, err := readBackup(args[0], importKey)
			if err != nil {
				return fail(2, "cannot restore "+args[0]+": "+err.Error())
			}
			now := time.Now()
			items, secrets, err := importPlan(files, kinds, places, now)
			if err != nil {
				return fail(2, "cannot restore "+args[0]+": "+err.Error())
			}
			fmt.Fprintf(out, "Backup of %s by %s (K8G %s, format %d), %d entries:\n", m.CreatedAt.Format(time.RFC3339), evidence.Safe(m.Actor), evidence.Safe(m.K8GVersion), m.Format, len(m.Entries))
			printPlan(out, items)
			replaced := 0
			for _, it := range items {
				if it.action == "replace" {
					replaced++
				}
			}
			switch {
			case dryRun:
				fmt.Fprintln(out, "Dry run: nothing was written.")
				return nil
			case replaced > 0 && !replace:
				return fail(1, fmt.Sprintf("%d file(s) differ from the backup; nothing was written. Pass --replace to replace them (the old files are kept as .bak copies)", replaced))
			}
			if err := applyPlan(items, now); err != nil {
				return fail(1, "restore stopped: "+err.Error())
			}
			var done []backup.Entry
			for _, it := range items {
				e := it.Entry
				e.Origin = toOrigin(it.target)
				done = append(done, e)
			}
			if err := auditBackup(filepath.Dir(console), "import", args[0], done); err != nil {
				return fail(1, "restored, but not recorded in the audit log: "+err.Error())
			}
			fmt.Fprintln(out, "Restored.")
			if len(secrets) > 0 {
				fmt.Fprintln(out, "A backup holds no keys; provide them again:")
				for _, s := range secrets {
					fmt.Fprintln(out, "  - "+evidence.Safe(s))
				}
			}
			return nil
		}}
	imp.Flags().BoolVar(&dryRun, "dry-run", false, "Print the plan and write nothing")
	imp.Flags().BoolVar(&replace, "replace", false, "Replace files that differ from the backup, keeping each old one as <name>.bak-<time>")
	imp.Flags().StringSliceVar(&only, "only", nil, "Restore only these kinds: console, cli, models, rules, learned, db")
	imp.Flags().StringVar(&importKey, "key-file", "", "Key file the backup was sealed with")
	imp.Flags().StringVar(&dest, "dest", "", "Restore every file except the console settings under this directory instead of where it was")
	imp.Flags().StringVar(&importDB, "incidents-db", "", "Restore the incidents database to this file")
	imp.Flags().StringArrayVar(&importLearned, "learned-pack", nil, "Restore a learned pack to this directory, repeatable, one per pack in the backup's order")
	imp.Flags().StringVar(&importConsole, "console-settings", "", "Console settings file to restore to (default: k8g/console.json in your user config directory)")
	return []*cobra.Command{export, imp}
}
