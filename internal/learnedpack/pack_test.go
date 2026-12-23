package learnedpack

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/luiscorreiaOps/K8G/internal/routine"
)

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

const rules = `{"schemaVersion":"k8g.io/local-rules/v1alpha1","rules":[{"id":"local.payments-config","description":"Payments Pods wait on config","severity":"warning","created":"2026-12-01T00:00:00Z","expires":"2027-03-01T00:00:00Z","match":{"kind":"Pod","namespaces":["payments"]},"when":[{"field":"containers[].waiting","op":"in","values":["CreateContainerConfigError"]}],"explanation":"The release job renders this config.","nextSteps":["Check the release job."]}]}`

func routines(t *testing.T) *routine.File {
	t.Helper()
	loc := time.UTC
	start := time.Date(2026, 11, 2, 0, 0, 0, 0, loc)
	var pts []routine.Point
	for d := range 28 {
		for h := range 24 {
			at := start.AddDate(0, 0, d).Add(time.Duration(h) * time.Hour)
			v := 10.0
			if h == 8 && routine.ClassOf(at) == "workday" {
				v = 100
			}
			pts = append(pts, routine.Point{At: at, Value: v})
		}
	}
	s, err := routine.Learn("logins", pts, loc)
	if err != nil {
		t.Fatal(err)
	}
	return &routine.File{SchemaVersion: routine.SchemaVersion, TimeZone: "UTC", LearnedAt: now, From: start, To: start.AddDate(0, 0, 28), Series: []routine.Series{s}}
}

func contents(t *testing.T) Contents {
	return Contents{Generation: 1, Cluster: "c", K8GVersion: "test", CreatedAt: now, Rules: []byte(rules), Routines: routines(t),
		Provenance: Provenance{Sources: []Source{{Kind: "prometheus", Detail: "28 days"}}, Gates: []Gate{{Entry: "local.payments-config", Gate: "replay", Passed: true, Detail: "2/2"}},
			Notes: []Note{{Entry: "routine:logins", Text: "Morning logins: likely the workday start.", Provider: "gemini", Model: "m", Template: "k8g-knowledge/3"}}}}
}

func TestWriteReadRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gen-1")
	if err := Write(dir, contents(t)); err != nil {
		t.Fatal(err)
	}
	p, err := Read(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Manifest.Generation != 1 || p.Rules.Len() != 1 || len(p.Routines.Series) != 1 || len(p.Provenance.Notes) != 1 {
		t.Fatalf("unexpected pack %+v", p.Manifest)
	}
	for _, name := range []string{ManifestFile, RulesFile, RoutinesFile, ProvenanceFile} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, err, st.Mode())
		}
	}
	if err := Write(dir, contents(t)); err == nil {
		t.Fatal("a generation was overwritten")
	}
}

func TestReadRefusesChangedPacks(t *testing.T) {
	cases := map[string]func(dir string){
		"edited rules": func(dir string) {
			raw, _ := os.ReadFile(filepath.Join(dir, RulesFile))
			_ = os.WriteFile(filepath.Join(dir, RulesFile), []byte(strings.Replace(string(raw), `"warning"`, `"info"`, 1)), 0o600)
		},
		"forged routine flag": func(dir string) {
			raw, _ := os.ReadFile(filepath.Join(dir, RoutinesFile))
			_ = os.WriteFile(filepath.Join(dir, RoutinesFile), []byte(strings.ReplaceAll(string(raw), `"routine": false`, `"routine": true`)), 0o600)
		},
		"missing manifest": func(dir string) { _ = os.Remove(filepath.Join(dir, ManifestFile)) },
		"unknown file in manifest": func(dir string) {
			var m Manifest
			raw, _ := os.ReadFile(filepath.Join(dir, ManifestFile))
			_ = json.Unmarshal(raw, &m)
			m.Files["../../etc/passwd"] = m.Files[RulesFile]
			raw, _ = json.Marshal(m)
			_ = os.WriteFile(filepath.Join(dir, ManifestFile), raw, 0o600)
		},
		"unknown manifest field": func(dir string) {
			raw, _ := os.ReadFile(filepath.Join(dir, ManifestFile))
			_ = os.WriteFile(filepath.Join(dir, ManifestFile), []byte(strings.Replace(string(raw), "{", `{"trusted":true,`, 1)), 0o600)
		},
		"group-writable file": func(dir string) { _ = os.Chmod(filepath.Join(dir, RulesFile), 0o620) },
		"group-writable dir":  func(dir string) { _ = os.Chmod(dir, 0o770) },
		"symlinked file": func(dir string) {
			other := filepath.Join(filepath.Dir(dir), "other.json")
			_ = os.WriteFile(other, []byte(rules), 0o600)
			_ = os.Remove(filepath.Join(dir, RulesFile))
			_ = os.Symlink(other, filepath.Join(dir, RulesFile))
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "gen-1")
			if err := Write(dir, contents(t)); err != nil {
				t.Fatal(err)
			}
			change(dir)
			if _, err := Read(dir, now); err == nil {
				t.Fatal("changed pack was read")
			}
		})
	}
	link := filepath.Join(t.TempDir(), "link")
	dir := filepath.Join(t.TempDir(), "gen-1")
	if err := Write(dir, contents(t)); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(dir, link)
	if _, err := Read(link, now); err == nil {
		t.Fatal("symlinked pack directory was read")
	}
}

func TestWriteRefusesInvalidContent(t *testing.T) {
	bad := map[string]func(*Contents){
		"no generation":   func(c *Contents) { c.Generation = 0 },
		"empty":           func(c *Contents) { c.Rules, c.Routines = nil, nil },
		"invalid rules":   func(c *Contents) { c.Rules = []byte(`{"schemaVersion":"x"}`) },
		"long note":       func(c *Contents) { c.Provenance.Notes[0].Text = strings.Repeat("x", MaxNoteBytes+1) },
		"bad note entry":  func(c *Contents) { c.Provenance.Notes[0].Entry = "../x" },
		"too many notes":  func(c *Contents) { c.Provenance.Notes = make([]Note, MaxNotes+1) },
		"oversized rules": func(c *Contents) { c.Rules = []byte(strings.Repeat(" ", MaxPackBytes) + rules) },
	}
	for name, change := range bad {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			c := contents(t)
			change(&c)
			if err := Write(filepath.Join(parent, "gen-1"), c); err == nil {
				t.Fatal("invalid pack written")
			}
			if left, _ := os.ReadDir(parent); len(left) != 0 {
				t.Fatalf("left %d entries behind", len(left))
			}
		})
	}
}

// A full disk, a quota or a file size limit never leaves a partial pack
// and never touches the previous generation.
func TestWriteWithoutSpaceLeavesNothing(t *testing.T) {
	parent := t.TempDir()
	prev := filepath.Join(parent, "gen-1")
	if err := Write(prev, contents(t)); err != nil {
		t.Fatal(err)
	}
	t.Run("measured", func(t *testing.T) {
		old := freeBytes
		freeBytes = func(string) (uint64, error) { return 1 << 20, nil }
		defer func() { freeBytes = old }()
		c := contents(t)
		c.Generation = 2
		err := Write(filepath.Join(parent, "gen-2"), c)
		if !errors.Is(err, ErrNoSpace) || !strings.Contains(err.Error(), "bytes free") {
			t.Fatalf("got %v", err)
		}
	})
	for _, errno := range []syscall.Errno{syscall.ENOSPC, syscall.EDQUOT, syscall.EFBIG} {
		t.Run(errno.Error(), func(t *testing.T) {
			old := writeFile
			calls := 0
			writeFile = func(path string, raw []byte) error {
				calls++
				if calls == 2 {
					_ = os.WriteFile(path, raw[:len(raw)/2], 0o600)
					return &os.PathError{Op: "write", Path: path, Err: errno}
				}
				return writeNew(path, raw)
			}
			defer func() { writeFile = old }()
			c := contents(t)
			c.Generation = 2
			if err := Write(filepath.Join(parent, "gen-2"), c); !errors.Is(err, ErrNoSpace) {
				t.Fatalf("got %v", err)
			}
		})
	}
	entries, _ := os.ReadDir(parent)
	if len(entries) != 1 || entries[0].Name() != "gen-1" {
		t.Fatalf("partial pack left behind: %v", entries)
	}
	if _, err := Read(prev, now); err != nil {
		t.Fatalf("previous generation damaged: %v", err)
	}
}

// An old pack still loads: expired rules are skipped when evaluated, so a
// pack nobody regenerated never breaks a scan.
func TestOldPackStillReads(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gen-1")
	if err := Write(dir, contents(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir, now.AddDate(1, 0, 0)); err != nil {
		t.Fatal(err)
	}
}

// FuzzRead: whatever replaces a pinned file or the manifest, Read never
// panics and never accepts content its manifest did not pin.
func FuzzRead(f *testing.F) {
	f.Add([]byte(rules), false)
	f.Add([]byte(`{"schemaVersion":"k8g.io/learned-pack/v1alpha1","generation":1}`), true)
	f.Fuzz(func(t *testing.T, raw []byte, manifest bool) {
		dir := filepath.Join(t.TempDir(), "gen-1")
		c := Contents{Generation: 1, CreatedAt: now, K8GVersion: "t", Rules: []byte(rules)}
		if err := Write(dir, c); err != nil {
			t.Fatal(err)
		}
		name := RulesFile
		if manifest {
			name = ManifestFile
		}
		orig, _ := os.ReadFile(filepath.Join(dir, name))
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := Read(dir, now)
		if err == nil && !manifest && string(raw) != string(orig) {
			t.Fatalf("accepted changed rules: %q", raw)
		}
		if err == nil && p.Rules.Len() > localrules.MaxRules {
			t.Fatal("over the rule limit")
		}
	})
}
