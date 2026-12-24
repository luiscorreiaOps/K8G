package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/backup"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/learn"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/store"
)

// Fake key material planted next to the settings; none of it may reach a
// backup.
const (
	fakeAPIKey    = "sk-fake-api-key-PLANTED-0001"
	fakeKeyFile   = "fake-key-file-PLANTED-0002"
	fakeEventKey  = "fake-ranking-event-key-PLANTED-0003"
	fakeSignKey   = "fake-signing-key-PLANTED-0004"
	fakeNonce     = "fake-remediation-nonce-PLANTED-0005"
	fakeVaultHint = "PLANTED-VAULT"
)

type backupHome struct {
	home, console, cli, models, rules, learned, db, vaultKey string
}

// newBackupHome builds a home directory holding every kind of settings
// file and, beside them, every kind of key a backup must leave out.
func newBackupHome(t *testing.T) backupHome {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("K8G_TEST_PLANTED_KEY", fakeAPIKey)
	h := backupHome{home: home}
	var err error
	if h.console, err = consolecfg.DefaultPath(); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(home, "keys")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(keys, 0o700))
	write := func(p, s string) {
		t.Helper()
		must(os.MkdirAll(filepath.Dir(p), 0o700))
		must(os.WriteFile(p, []byte(s), 0o600))
	}
	write(filepath.Join(keys, "model.key"), fakeKeyFile)
	write(filepath.Join(keys, "event.key"), fakeEventKey)
	write(filepath.Join(keys, "sign.key"), fakeSignKey)
	write(filepath.Join(home, "lab", "state", "nonces.json"), fakeNonce)
	h.vaultKey = filepath.Join(keys, "vault.key")
	must(store.NewVaultKey(h.vaultKey))

	s := consolecfg.Default()
	s.AI.Provider, s.AI.Model, s.AI.APIKeyFile, s.AI.AllowExternal = "gemini", "gemini-3.5-flash-lite", filepath.Join(keys, "model.key"), "on"
	must(consolecfg.Save(h.console, s))

	h.cli = filepath.Join(home, "k8g", "k8g-config.json")
	must(os.MkdirAll(filepath.Dir(h.cli), 0o700))
	must(config.Save(h.cli))
	var c map[string]any
	raw, _ := os.ReadFile(h.cli)
	must(json.Unmarshal(raw, &c))
	c["ranking"] = map[string]any{"eventKey": filepath.Join(keys, "event.key")}
	c["ai"] = map[string]any{"answers": "on-demand"}
	raw, _ = json.MarshalIndent(c, "", "  ")
	must(os.WriteFile(h.cli, raw, 0o600))
	if _, err := config.Load(h.cli); err != nil {
		t.Fatalf("fixture config: %v", err)
	}

	models, _ := os.ReadFile("../../testdata/models-config.json")
	h.models = filepath.Join(home, "k8g", "models.json")
	write(h.models, strings.Replace(string(models), `"GEMINI_API_KEY"`, `"K8G_TEST_PLANTED_KEY"`, 1))

	rules := `{"schemaVersion":"k8g.io/local-rules/v1alpha1","rules":[{"id":"local.pending","description":"Pods waiting","severity":"warning","created":"` + time.Now().UTC().AddDate(0, 0, -1).Format(time.RFC3339) + `","expires":"` + time.Now().UTC().AddDate(0, 0, 90).Format(time.RFC3339) + `","match":{"kind":"Pod"},"when":[{"field":"phase","op":"eq","value":"Pending"}],"explanation":"waits"}]}`
	h.rules = filepath.Join(home, "k8g", "rules.json")
	write(h.rules, rules)

	h.learned = filepath.Join(home, "k8g", "learned")
	must(os.MkdirAll(h.learned, 0o700))
	dir, n, err := learn.NextDir(h.learned)
	must(err)
	must(learnedpack.Write(dir, learnedpack.Contents{Generation: n, CreatedAt: time.Now().UTC(), K8GVersion: "t", Rules: []byte(rules)}))
	write(filepath.Join(h.learned, learn.LockFile), "")

	h.db = filepath.Join(home, "k8g", "incidents.db")
	st, err := incidentstore.Open(h.db)
	must(err)
	must(st.Close())
	_ = os.Remove(h.db + "-wal")
	_ = os.Remove(h.db + "-shm")
	return h
}

func (h backupHome) exportArgs(out string, extra ...string) []string {
	return append([]string{"config", "export", "--out", out, "--config", h.cli, "--model-config", h.models, "--local-rules", h.rules, "--learned-pack", h.learned, "--include-db", "--incidents-db", h.db}, extra...)
}

// snapshotFiles reads every regular file under dir, by relative path.
func snapshotFiles(t *testing.T, dir string, under ...string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, u := range under {
		_ = filepath.WalkDir(filepath.Join(dir, u), func(p string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() && !strings.HasSuffix(p, ".log") && filepath.Base(p) != learn.LockFile {
				rel, _ := filepath.Rel(dir, p)
				out[rel], _ = os.ReadFile(p)
			}
			return nil
		})
	}
	return out
}

func TestConfigExportImportRoundTripIsByteIdentical(t *testing.T) {
	h := newBackupHome(t)
	archive := filepath.Join(t.TempDir(), "k8g-backup.tgz")
	code, out, errOut := runK8G(t, h.exportArgs(archive)...)
	if code != 0 || !strings.Contains(out, "6") && !strings.Contains(errOut, "cluster data") {
		t.Fatalf("export: %d %s %s", code, out, errOut)
	}
	if st, err := os.Stat(archive); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("archive mode: %v", err)
	}
	before := snapshotFiles(t, h.home, ".config/k8g", "k8g")
	if len(before) < 8 {
		t.Fatalf("fixture: %v", len(before))
	}
	raw, _ := os.ReadFile(archive)
	for _, secret := range []string{fakeAPIKey, fakeKeyFile, fakeEventKey, fakeSignKey, fakeNonce} {
		if bytes.Contains(raw, []byte(secret)) || bytes.Contains(gunzip(t, raw), []byte(secret)) {
			t.Fatalf("the backup holds %s", secret)
		}
	}
	vault, _ := os.ReadFile(h.vaultKey)
	if bytes.Contains(gunzip(t, raw), bytes.TrimSpace(vault)) {
		t.Fatal("the backup holds the vault key")
	}
	if code, _, _ := runK8G(t, h.exportArgs(archive)...); code == 0 {
		t.Fatal("an export replaced an existing file")
	}
	// Wipe the settings as a reinstall would.
	for _, d := range []string{".config", "k8g"} {
		if err := os.RemoveAll(filepath.Join(h.home, d)); err != nil {
			t.Fatal(err)
		}
	}
	// The database and the learned pack came from outside K8G's config
	// directory: they go only where the user names.
	code, _, errOut = runK8G(t, "config", "import", archive, "--dry-run")
	if code != 2 || !strings.Contains(errOut, "--learned-pack DIR") && !strings.Contains(errOut, "--incidents-db FILE") {
		t.Fatalf("unnamed places: %d %s", code, errOut)
	}
	places := []string{"--incidents-db", h.db, "--learned-pack", h.learned}
	code, out, errOut = runK8G(t, append([]string{"config", "import", archive, "--dry-run"}, places...)...)
	if code != 0 || !strings.Contains(out, "create") || !strings.Contains(out, "Dry run") {
		t.Fatalf("dry run: %d %s %s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(h.home, "k8g")); err == nil {
		t.Fatal("a dry run wrote files")
	}
	code, out, errOut = runK8G(t, append([]string{"config", "import", archive}, places...)...)
	if code != 0 || !strings.Contains(out, "Restored") {
		t.Fatalf("import: %d %s %s", code, out, errOut)
	}
	for _, want := range []string{"model.key", "K8G_TEST_PLANTED_KEY", "event.key"} {
		if !strings.Contains(out, want) {
			t.Errorf("the import must say to provide %s again:\n%s", want, out)
		}
	}
	after := snapshotFiles(t, h.home, ".config/k8g", "k8g")
	for name, b := range before {
		if !bytes.Equal(after[name], b) {
			t.Errorf("%s differs after the round trip", name)
		}
	}
	if len(after) != len(before) {
		t.Errorf("restored %d files, had %d", len(after), len(before))
	}
	for name := range after {
		if st, _ := os.Stat(filepath.Join(h.home, name)); st.Mode().Perm() != 0o600 {
			t.Errorf("%s restored with mode %v", name, st.Mode())
		}
	}
	audit, err := os.ReadFile(filepath.Join(h.home, ".config", "k8g", "backup-audit.log"))
	if err != nil || !strings.Contains(string(audit), `"event":"import"`) || strings.Contains(string(audit), "gemini-3.5") {
		t.Fatalf("audit: %v %s", err, audit)
	}
}

func gunzip(t *testing.T, raw []byte) []byte {
	t.Helper()
	m, files, err := backup.Read(bytes.NewReader(raw), nil, backup.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	var all bytes.Buffer
	j, _ := json.Marshal(m)
	all.Write(j)
	for _, f := range files {
		all.Write(f.Data)
	}
	return all.Bytes()
}

func TestConfigImportNeedsReplaceAndKeepsTheOldFile(t *testing.T) {
	h := newBackupHome(t)
	archive := filepath.Join(t.TempDir(), "b.tgz")
	if code, _, errOut := runK8G(t, "config", "export", "--out", archive, "--model-config", h.models); code != 0 {
		t.Fatal(errOut)
	}
	if err := consolecfg.Save(h.console, consolecfg.Default()); err != nil {
		t.Fatal(err)
	}
	changed, _ := os.ReadFile(h.console)
	code, out, errOut := runK8G(t, "config", "import", archive)
	if code != 1 || !strings.Contains(errOut, "--replace") || !strings.Contains(out, "replace") || !strings.Contains(out, "lines") {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	if now, _ := os.ReadFile(h.console); !bytes.Equal(now, changed) {
		t.Fatal("refused import wrote the file")
	}
	code, _, errOut = runK8G(t, "config", "import", archive, "--replace", "--only", "console")
	if code != 0 {
		t.Fatal(errOut)
	}
	baks, _ := filepath.Glob(h.console + ".bak-*")
	if len(baks) != 1 {
		t.Fatalf("backups: %v", baks)
	}
	if old, _ := os.ReadFile(baks[0]); !bytes.Equal(old, changed) {
		t.Fatal("the .bak copy is not the old file")
	}
	if code, _, errOut := runK8G(t, "config", "import", archive, "--only", "ssh"); code != 2 || !strings.Contains(errOut, "unknown --only") {
		t.Fatalf("only: %s", errOut)
	}
}

func TestConfigExportSealedWithAStoreKey(t *testing.T) {
	h := newBackupHome(t)
	archive := filepath.Join(t.TempDir(), "b.tgz")
	if code, _, errOut := runK8G(t, "config", "export", "--out", archive, "--model-config", h.models, "--encrypt-key-file", h.vaultKey); code != 0 {
		t.Fatal(errOut)
	}
	raw, _ := os.ReadFile(archive)
	if !backup.Sealed(raw) || bytes.Contains(raw, []byte("gemini")) {
		t.Fatal("not sealed")
	}
	if code, _, errOut := runK8G(t, "config", "import", archive, "--dry-run"); code != 2 || !strings.Contains(errOut, "encrypted") {
		t.Fatalf("no key: %s", errOut)
	}
	if code, out, errOut := runK8G(t, "config", "import", archive, "--dry-run", "--key-file", h.vaultKey); code != 0 || !strings.Contains(out, "unchanged") {
		t.Fatalf("with key: %d %s %s", code, out, errOut)
	}
}

// TestConsoleImportTouchesOnlyTheConsoleSettings restores a full backup
// from the console: only the console settings change.
func TestConsoleImportTouchesOnlyTheConsoleSettings(t *testing.T) {
	h := newBackupHome(t)
	archive := filepath.Join(t.TempDir(), "b.tgz")
	if code, _, errOut := runK8G(t, h.exportArgs(archive)...); code != 0 {
		t.Fatal(errOut)
	}
	// Change everything after the export.
	for _, p := range []string{h.cli, h.models, h.rules} {
		raw, _ := os.ReadFile(p)
		if err := os.WriteFile(p, append(raw, ' '), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := consolecfg.Default()
	s.Display.Glyphs = "ascii"
	if err := consolecfg.Save(h.console, s); err != nil {
		t.Fatal(err)
	}
	others := snapshotFiles(t, h.home, "k8g")
	code, out, errOut := runConsole(t, ",\n"+itoaTest(len(consolecfg.Fields)+4)+"\n"+archive+"\n1\nq\n")
	if code != 0 || !strings.Contains(out, "restored the console settings") || !strings.Contains(out, "k8g config import") {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	got, _, err := consolecfg.Load(h.console)
	if err != nil || got.AI.Model != "gemini-3.5-flash-lite" || got.Display.Glyphs != "" {
		t.Fatalf("console settings: %+v %v", got, err)
	}
	for name, b := range snapshotFiles(t, h.home, "k8g") {
		if !bytes.Equal(others[name], b) {
			t.Errorf("the console import changed %s", name)
		}
	}
	// Export from the console writes a new file.
	out2 := filepath.Join(t.TempDir(), "console.tgz")
	code, out, _ = runConsole(t, ",\n"+itoaTest(len(consolecfg.Fields)+3)+"\n"+out2+"\nq\n")
	if code != 0 || !strings.Contains(out, "wrote") {
		t.Fatalf("console export: %s", out)
	}
	if _, files, err := readBackup(out2, ""); err != nil || len(files) != 1 || files[0].Kind != backup.KindConsole {
		t.Fatalf("console backup: %v %v", err, files)
	}
}

func itoaTest(n int) string {
	return strings.TrimLeft(string([]byte{byte('0' + n/10), byte('0' + n%10)}), "0")
}

// TestImportRefusesTargetsOutsideHome keeps a hostile but well-formed
// archive from aiming files outside the home directory or at hidden
// files.
func TestImportRefusesTargetsOutsideHome(t *testing.T) {
	newBackupHome(t)
	body := []byte(`{"apiVersion":"k8g.models/v1","kind":"ModelProfiles","profiles":[]}`)
	for origin, want := range map[string]string{
		"/etc/k8g/models.json": "--dest",
		"~/.bashrc.json":       "hidden",
		"~/.profile":           "must end in .json",
	} {
		var buf bytes.Buffer
		f := backup.File{Entry: backup.Entry{Kind: backup.KindModels, Name: "models/models.json", Origin: origin}, Data: body}
		if err := backup.Encode(&buf, backup.Manifest{CreatedAt: time.Now()}, []backup.File{f}, nil); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "h.tgz")
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, errOut := runK8G(t, "config", "import", p, "--dry-run")
		if code != 2 || !strings.Contains(errOut, want) {
			t.Errorf("%s: %d %s", origin, code, errOut)
		}
	}
}
