// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/backup"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

// sqliteWithKey is a real SQLite file that also holds a planted public
// key as text, the shape of an archive that tries to become
// ~/.ssh/authorized_keys.
func sqliteWithKey(t *testing.T) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "evil.db")
	s, err := incidentstore.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(p + "-wal")
	_ = os.Remove(p + "-shm")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, []byte("\nssh-ed25519 AAAAC3NzaPLANTEDKEY attacker@example\n")...)
}

// hostileArchive writes a backup holding the given entries.
func hostileArchive(t *testing.T, files ...backup.File) string {
	t.Helper()
	var buf bytes.Buffer
	if err := backup.Encode(&buf, backup.Manifest{CreatedAt: time.Now()}, files, nil); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "hostile.tgz")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

var hostileModels = []byte(`{"apiVersion":"k8g.models/v1","kind":"ModelProfiles","profiles":[]}`)

// TestImportNeverWritesOutsideAKindsPlace restores hostile entries for
// real (no --dry-run, no --replace): each is refused and nothing is
// written anywhere under the home directory.
func TestImportNeverWritesOutsideAKindsPlace(t *testing.T) {
	db := sqliteWithKey(t)
	cases := []struct {
		name   string
		f      backup.File
		args   []string
		want   string
		target string
	}{
		{"db to authorized_keys", backup.File{Entry: backup.Entry{Kind: backup.KindDB, Name: "db/incidents.db", Origin: "~/.ssh/authorized_keys"}, Data: db}, nil, "--incidents-db", ".ssh/authorized_keys"},
		{"db with a .db name under .ssh", backup.File{Entry: backup.Entry{Kind: backup.KindDB, Name: "db/incidents.db", Origin: "~/.ssh/k8g.db"}, Data: db}, nil, "--incidents-db", ".ssh/k8g.db"},
		{"db outside K8G's directory", backup.File{Entry: backup.Entry{Kind: backup.KindDB, Name: "db/incidents.db", Origin: "~/notes/x.db"}, Data: db}, nil, "--incidents-db", "notes/x.db"},
		{"db as a shell profile", backup.File{Entry: backup.Entry{Kind: backup.KindDB, Name: "db/incidents.db", Origin: "~/.bashrc"}, Data: db}, nil, "--incidents-db", ".bashrc"},
		{"db not ending in .db in K8G's directory", backup.File{Entry: backup.Entry{Kind: backup.KindDB, Name: "db/incidents.db", Origin: "~/.config/k8g/incidents.sqlite"}, Data: db}, nil, "must end in .db", ".config/k8g/incidents.sqlite"},
		{"hidden db in K8G's directory", backup.File{Entry: backup.Entry{Kind: backup.KindDB, Name: "db/incidents.db", Origin: "~/.config/k8g/.x.db"}, Data: db}, nil, "hidden", ".config/k8g/.x.db"},
		{"db under --dest with a hidden name", backup.File{Entry: backup.Entry{Kind: backup.KindDB, Name: "db/.ssh/authorized_keys", Origin: "~/k8g/incidents.db"}, Data: db}, []string{"--dest", "DEST"}, "must end in .db", "DEST/db/.ssh/authorized_keys"},
		{"db under --dest in a hidden directory", backup.File{Entry: backup.Entry{Kind: backup.KindDB, Name: "db/.ssh/k.db", Origin: "~/k8g/incidents.db"}, Data: db}, []string{"--dest", "DEST"}, "hidden", "DEST/db/.ssh/k.db"},
		{"models to .bashrc", backup.File{Entry: backup.Entry{Kind: backup.KindModels, Name: "models/models.json", Origin: "~/.bashrc"}, Data: hostileModels}, nil, ".json", ".bashrc"},
		{"models to autostart", backup.File{Entry: backup.Entry{Kind: backup.KindModels, Name: "models/models.json", Origin: "~/.config/autostart/k8g.json"}, Data: hostileModels}, nil, "hidden", ".config/autostart/k8g.json"},
		{"models next to K8G's directory", backup.File{Entry: backup.Entry{Kind: backup.KindModels, Name: "models/models.json", Origin: "~/.config/k8g.json"}, Data: hostileModels}, nil, "hidden", ".config/k8g.json"},
		{"models under a hidden directory", backup.File{Entry: backup.Entry{Kind: backup.KindModels, Name: "models/models.json", Origin: "~/work/.git/models.json"}, Data: hostileModels}, nil, "hidden", "work/.git/models.json"},
		{"models absolute", backup.File{Entry: backup.Entry{Kind: backup.KindModels, Name: "models/models.json", Origin: "/etc/k8g/models.json"}, Data: hostileModels}, nil, "--dest", ""},
		{"rules to autostart", backup.File{Entry: backup.Entry{Kind: backup.KindRules, Name: "rules/rules.yaml", Origin: "~/.config/autostart/rules.yaml"}, Data: []byte("schemaVersion: k8g.io/local-rules/v1alpha1\nrules: []\n")}, nil, "hidden", ".config/autostart/rules.yaml"},
		{"learned into .ssh", backup.File{Entry: backup.Entry{Kind: backup.KindLearned, Name: "learned/1/gen-000001/manifest.json", Origin: "~/.ssh/gen-000001/manifest.json", Group: "~/.ssh"}, Data: []byte("{}")}, nil, "--learned-pack", ".ssh/gen-000001/manifest.json"},
		{"learned with a foreign name", backup.File{Entry: backup.Entry{Kind: backup.KindLearned, Name: "learned/1/x/authorized_keys", Origin: "~/.config/k8g/learned/x/authorized_keys", Group: "~/.config/k8g/learned"}, Data: []byte("{}")}, nil, "learned pack generation", ".config/k8g/learned/x/authorized_keys"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newBackupHome(t)
			dest := filepath.Join(h.home, "restore")
			args := []string{"config", "import", hostileArchive(t, c.f)}
			for _, a := range c.args {
				args = append(args, strings.ReplaceAll(a, "DEST", dest))
			}
			code, out, errOut := runK8G(t, args...)
			if code != 2 || !strings.Contains(errOut, c.want) {
				t.Fatalf("want exit 2 with %q: %d %s %s", c.want, code, out, errOut)
			}
			if c.target != "" {
				p := filepath.Join(h.home, strings.ReplaceAll(c.target, "DEST", "restore"))
				if _, err := os.Lstat(p); err == nil {
					t.Fatalf("%s was written", p)
				}
			}
		})
	}
}

// TestImportRefusesLinks keeps an import from writing through a
// symlinked directory or over a symlinked file, under the home directory
// or a directory the user named.
func TestImportRefusesLinks(t *testing.T) {
	h := newBackupHome(t)
	outside := t.TempDir()
	ssh := filepath.Join(h.home, ".ssh")
	if err := os.MkdirAll(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	// ~/cfg -> ~/.ssh: models.json would land in ~/.ssh.
	if err := os.Symlink(ssh, filepath.Join(h.home, "cfg")); err != nil {
		t.Fatal(err)
	}
	// ~/k8g/models.json -> a file outside.
	if err := os.Remove(h.models); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "victim.json"), h.models); err != nil {
		t.Fatal(err)
	}
	// ~/.config/k8g/learned -> outside.
	if err := os.Symlink(outside, filepath.Join(h.home, ".config", "k8g", "learned")); err != nil {
		t.Fatal(err)
	}
	for origin, f := range map[string]backup.File{
		"~/cfg/models.json": {Entry: backup.Entry{Kind: backup.KindModels, Name: "models/models.json", Origin: "~/cfg/models.json"}, Data: hostileModels},
		"~/k8g/models.json": {Entry: backup.Entry{Kind: backup.KindModels, Name: "models/models.json", Origin: "~/k8g/models.json"}, Data: hostileModels},
		"learned":           {Entry: backup.Entry{Kind: backup.KindLearned, Name: "learned/1/gen-000001/manifest.json", Origin: "~/.config/k8g/learned/gen-000001/manifest.json", Group: "~/.config/k8g/learned"}, Data: []byte("{}")},
	} {
		code, out, errOut := runK8G(t, "config", "import", hostileArchive(t, f), "--replace")
		if code != 2 || !strings.Contains(errOut, "link") {
			t.Errorf("%s: %d %s %s", origin, code, out, errOut)
		}
	}
	if ents, _ := os.ReadDir(ssh); len(ents) != 0 {
		t.Fatalf("written through the link: %v", ents)
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Fatalf("written outside: %v", ents)
	}
	// A --dest that holds a link on the way.
	dest := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dest, "models")); err != nil {
		t.Fatal(err)
	}
	f := backup.File{Entry: backup.Entry{Kind: backup.KindModels, Name: "models/models.json", Origin: "/etc/models.json"}, Data: hostileModels}
	if code, _, errOut := runK8G(t, "config", "import", hostileArchive(t, f), "--dest", dest); code != 2 || !strings.Contains(errOut, "link") {
		t.Fatalf("dest link: %d %s", code, errOut)
	}
}

// TestImportPutsTheDatabaseWhereTheUserSays: a database restores in
// place inside K8G's config directory, or where --incidents-db names, and
// the plan shows the destination.
func TestImportPutsTheDatabaseWhereTheUserSays(t *testing.T) {
	h := newBackupHome(t)
	db := sqliteWithKey(t)
	inK8G := backup.File{Entry: backup.Entry{Kind: backup.KindDB, Name: "db/incidents.db", Origin: "~/.config/k8g/incidents.db"}, Data: db}
	code, out, errOut := runK8G(t, "config", "import", hostileArchive(t, inK8G))
	want := filepath.Join(h.home, ".config", "k8g", "incidents.db")
	if code != 0 || !strings.Contains(out, want) {
		t.Fatalf("in K8G's directory: %d %s %s", code, out, errOut)
	}
	elsewhere := backup.File{Entry: backup.Entry{Kind: backup.KindDB, Name: "db/incidents.db", Origin: "~/.ssh/authorized_keys"}, Data: db}
	named := filepath.Join(h.home, "data", "restored.sqlite")
	code, out, errOut = runK8G(t, "config", "import", hostileArchive(t, elsewhere), "--incidents-db", named)
	if code != 0 || !strings.Contains(out, named) {
		t.Fatalf("named: %d %s %s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(h.home, ".ssh")); err == nil {
		t.Fatal("the origin was used despite --incidents-db")
	}
}

// TestRestoreTargetRefusesEscapes checks entries that backup.Read
// already refuses, in case one ever reaches the planner: ../, absolute
// and empty paths never leave their base.
func TestRestoreTargetRefusesEscapes(t *testing.T) {
	home := t.TempDir()
	p := restorePlaces{console: filepath.Join(home, ".config", "k8g", "console.json"), home: home, k8gDir: filepath.Join(home, ".config", "k8g")}
	for _, e := range []backup.Entry{
		{Kind: backup.KindModels, Name: "models/models.json", Origin: "~/../models.json"},
		{Kind: backup.KindModels, Name: "models/models.json", Origin: "~/k8g/../../x.json"},
		{Kind: backup.KindDB, Name: "db/incidents.db", Origin: "~/.config/k8g/../../.ssh/x.db"},
		{Kind: backup.KindDB, Name: "db/incidents.db", Origin: "/root/.ssh/x.db"},
		{Kind: backup.KindCLI, Name: "cli/config.json", Origin: "~/"},
		{Kind: backup.KindLearned, Name: "learned/1/gen-000001/manifest.json", Origin: "~/.config/k8g/l/../../../.ssh/gen-000001/manifest.json", Group: "~/.config/k8g/l/../../../.ssh"},
	} {
		if target, _, err := restoreTarget(e, p); err == nil {
			t.Errorf("%s: restored to %s", e.Origin, target)
		}
	}
	dest := restorePlaces{console: p.console, home: home, k8gDir: p.k8gDir, dest: filepath.Join(home, "restore")}
	for _, name := range []string{"models/../../x.json", "db/../../.ssh/x.db", "cli/.config/autostart/x.json"} {
		e := backup.Entry{Kind: backup.Kind(strings.Split(name, "/")[0]), Name: name, Origin: "/etc/x"}
		if target, _, err := restoreTarget(e, dest); err == nil {
			t.Errorf("%s: restored to %s", name, target)
		}
	}
}
