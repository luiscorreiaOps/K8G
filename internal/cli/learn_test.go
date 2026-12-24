package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/learn"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/routine"
)

// A pack near a limit says so in 'learn show' and in the log of every
// write, so whoever runs K8G sees it before entries are dropped.
func TestLearnWarnsNearALimit(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "1")
	root := filepath.Join(t.TempDir(), "pack")
	now := time.Now().UTC().Truncate(time.Hour)
	var pts []routine.Point
	for at := now.AddDate(0, 0, -28); at.Before(now); at = at.Add(time.Hour) {
		v := 0.0
		if at.Hour() == 8 {
			v = 5
		}
		pts = append(pts, routine.Point{At: at, Value: v})
	}
	s, err := routine.Learn("logins", pts, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	var prov learnedpack.Provenance
	for i := range 240 {
		prov.Notes = append(prov.Notes, learnedpack.Note{Entry: "routine:logins", Text: fmt.Sprintf("note %d", i), Provider: "m"})
	}
	dir, n, err := learn.NextDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := learnedpack.Write(dir, learnedpack.Contents{Generation: n, CreatedAt: now, K8GVersion: "t", Provenance: prov,
		Routines: &routine.File{SchemaVersion: routine.SchemaVersion, TimeZone: "UTC", LearnedAt: now, From: now.AddDate(0, 0, -28), To: now, Series: []routine.Series{s}}}); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, "learn", "show", "--dir", root)
	if code != 0 || !strings.Contains(out, "notes") || !strings.Contains(out, "near") {
		t.Fatalf("show %d: %s", code, out)
	}
	code, _, errOut := run(t, "learn", "pause", "--dir", root, "routine:logins")
	if code != 0 || !strings.Contains(errOut, "uses 240 of 256 notes") {
		t.Fatalf("pause %d: %s", code, errOut)
	}
}

// writeConfig writes a --config file with a learned declaration.
func writeConfig(t *testing.T, learned string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "k8g.json")
	if err := os.WriteFile(path, []byte(`{"apiVersion":"`+domain.Version+`","namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off","learned":`+learned+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLearnSigningDeclarations(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "1")
	root := filepath.Join(t.TempDir(), "pack")
	key := filepath.Join(t.TempDir(), "learn.key")
	other := filepath.Join(t.TempDir(), "other.key")
	for _, k := range []string{key, other} {
		if code, out, errOut := run(t, "learn", "keygen", "--out", k); code != 0 || !strings.Contains(out, "Public key:") {
			t.Fatalf("keygen %d: %s %s", code, out, errOut)
		}
	}
	if code, _, _ := run(t, "learn", "keygen", "--out", key); code == 0 {
		t.Fatal("a key was overwritten")
	}
	now := time.Now().UTC().Truncate(time.Hour)
	var pts []routine.Point
	for at := now.AddDate(0, 0, -28); at.Before(now); at = at.Add(time.Hour) {
		v := 0.0
		if at.Hour() == 8 {
			v = 5
		}
		pts = append(pts, routine.Point{At: at, Value: v})
	}
	s, err := routine.Learn("logins", pts, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	s2 := s
	s2.Name = "jobs"
	dir, n, _ := learn.NextDir(root)
	priv, err := learnedpack.LoadPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := learnedpack.Write(dir, learnedpack.Contents{Generation: n, CreatedAt: now, K8GVersion: "t", Signer: priv,
		Routines: &routine.File{SchemaVersion: routine.SchemaVersion, TimeZone: "UTC", LearnedAt: now, From: now.AddDate(0, 0, -28), To: now, Series: []routine.Series{s, s2}}}); err != nil {
		t.Fatal(err)
	}

	signOn := writeConfig(t, `{"signing":"on","signKey":"`+key+`","verify":"required","trustedKeys":["`+key+`.pub"]}`)
	signOff := writeConfig(t, `{"signing":"off","verify":"off"}`)

	// Nothing declared: a signed pack is not written unsigned.
	if code, _, errOut := run(t, "learn", "pause", "--dir", root, "routine:logins"); code == 0 || !strings.Contains(errOut, "declare signing off") {
		t.Fatalf("undeclared: %d %s", code, errOut)
	}
	// The config file alone declares the key.
	if code, _, errOut := run(t, "--config", signOn, "learn", "pause", "--dir", root, "routine:logins"); code != 0 {
		t.Fatalf("config key: %d %s", code, errOut)
	}
	// A flag that agrees with the file is fine; one that differs stops.
	if code, _, errOut := run(t, "--config", signOn, "learn", "resume", "--dir", root, "--sign-key", key, "routine:logins"); code != 0 {
		t.Fatalf("agreeing flag: %d %s", code, errOut)
	}
	for _, flag := range []string{other, "off"} {
		if code, _, errOut := run(t, "--config", signOn, "learn", "pause", "--dir", root, "--sign-key", flag, "routine:jobs"); code == 0 || !strings.Contains(errOut, "neither overrides the other") {
			t.Fatalf("conflicting --sign-key %s: %d %s", flag, code, errOut)
		}
	}
	if code, _, errOut := run(t, "--config", signOff, "learn", "pause", "--dir", root, "--sign-key", key, "routine:jobs"); code == 0 || !strings.Contains(errOut, "neither overrides the other") {
		t.Fatalf("flag key against config off: %d %s", code, errOut)
	}
	// Declared off: generation 4 is unsigned; a reader that requires the
	// key keeps generation 3, one that declares no check uses 4.
	if code, _, errOut := run(t, "--config", signOff, "learn", "pause", "--dir", root, "routine:jobs"); code != 0 {
		t.Fatalf("declared off: %d %s", code, errOut)
	}
	_, out, _ := run(t, "--config", signOn, "learn", "list", "--dir", root)
	if !regexp.MustCompile(`(?m)^4 .*untrusted .*skipped$`).MatchString(out) || !regexp.MustCompile(`(?m)^3 .*verified .*current$`).MatchString(out) {
		t.Fatalf("list with required verification:\n%s", out)
	}
	// Structured output carries the same states and stays parseable.
	_, out, _ = run(t, "--config", signOn, "learn", "list", "--dir", root, "-o", "json")
	var listed struct {
		Generations []struct {
			Generation int    `json:"generation"`
			Signature  string `json:"signature"`
			State      string `json:"state"`
		} `json:"generations"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil || len(listed.Generations) != 4 || listed.Generations[0].State != "skipped" || listed.Generations[1].State != "current" {
		t.Fatalf("list -o json: %v\n%s", err, out)
	}
	_, out, _ = run(t, "--config", signOn, "learn", "show", "--dir", root, "-o", "json")
	var shown struct {
		Manifest struct {
			Generation int `json:"generation"`
		} `json:"manifest"`
		Skipped []struct {
			Generation int `json:"generation"`
		} `json:"skipped"`
	}
	if err := json.Unmarshal([]byte(out), &shown); err != nil || shown.Manifest.Generation != 3 || len(shown.Skipped) != 1 || shown.Skipped[0].Generation != 4 {
		t.Fatalf("show -o json with a skipped generation: %v\n%s", err, out)
	}
	_, out, _ = run(t, "--config", signOn, "learn", "show", "--dir", root, "-o", "yaml")
	if !strings.HasPrefix(out, "keyId: ") && !strings.Contains(out, "\nmanifest:\n") {
		t.Fatalf("show -o yaml:\n%s", out)
	}
	_, out, _ = run(t, "learn", "list", "--dir", root, "--trust", "off")
	if !regexp.MustCompile(`(?m)^4 .*unsigned .*current$`).MatchString(out) {
		t.Fatalf("list without verification:\n%s", out)
	}
	if code, out, errOut := run(t, "learn", "show", "--dir", root, "--trust", other+".pub"); code != 1 || out != "" || !strings.Contains(errOut, "no readable") || !strings.Contains(errOut, "skipped") {
		t.Fatalf("a foreign trusted key accepted the pack: %d\n%s\n%s", code, out, errOut)
	}
	if code, _, errOut := run(t, "--config", signOn, "learn", "show", "--dir", root, "--trust", "off"); code == 0 || !strings.Contains(errOut, "neither overrides the other") {
		t.Fatalf("conflicting --trust: %d %s", code, errOut)
	}
	// Invalid declarations are refused when the file loads.
	for _, bad := range []string{`{"signing":"on"}`, `{"signing":"off","signKey":"/k"}`, `{"verify":"required"}`, `{"verify":"maybe"}`, `{"trustedKeys":["/k.pub"]}`} {
		if code, _, _ := run(t, "--config", writeConfig(t, bad), "learn", "list", "--dir", root); code == 0 {
			t.Fatalf("config %s accepted", bad)
		}
	}
	// scan and watch both apply the config file's verification: a pack
	// with only an unsigned generation is refused by either.
	unsigned := filepath.Join(t.TempDir(), "unsigned")
	udir, un, _ := learn.NextDir(unsigned)
	if err := learnedpack.Write(udir, learnedpack.Contents{Generation: un, CreatedAt: now, K8GVersion: "t",
		Routines: &routine.File{SchemaVersion: routine.SchemaVersion, TimeZone: "UTC", LearnedAt: now, From: now.AddDate(0, 0, -28), To: now, Series: []routine.Series{s}}}); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range [][]string{{"replay", "--file", "../../testdata/replay.json"}, {"watch", "--samples", "1", "--interval", "1s"}} {
		args := append([]string{"--config", signOn}, cmd...)
		args = append(args, "--learned-pack", unsigned)
		if code, _, errOut := run(t, args...); code == 0 || !strings.Contains(errOut, "not signed") {
			t.Fatalf("%s used an unsigned pack under verify required: %d %s", cmd[0], code, errOut)
		}
		args = append(args, "--learned-trust", "off")
		if code, _, errOut := run(t, args...); code != 2 || !strings.Contains(errOut, "neither overrides the other") {
			t.Fatalf("%s: a flag contradicting the config file: %d %s", cmd[0], code, errOut)
		}
	}
}

// Concurrent writers of one pack keep every change: each derives from the
// generation the previous one wrote.
func TestLearnConcurrentWritersKeepEveryChange(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "1")
	root := filepath.Join(t.TempDir(), "pack")
	now := time.Now().UTC().Truncate(time.Hour)
	var pts []routine.Point
	for at := now.AddDate(0, 0, -28); at.Before(now); at = at.Add(time.Hour) {
		v := 0.0
		if at.Hour() == 8 {
			v = 5
		}
		pts = append(pts, routine.Point{At: at, Value: v})
	}
	var series []routine.Series
	for i := range 8 {
		s, err := routine.Learn(fmt.Sprintf("s%d", i), pts, time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		series = append(series, s)
	}
	dir, n, _ := learn.NextDir(root)
	if err := learnedpack.Write(dir, learnedpack.Contents{Generation: n, CreatedAt: now, K8GVersion: "t",
		Routines: &routine.File{SchemaVersion: routine.SchemaVersion, TimeZone: "UTC", LearnedAt: now, From: now.AddDate(0, 0, -28), To: now, Series: series}}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			if code, _, errOut := run(t, "learn", "pause", "--dir", root, "--sign-key", "off", fmt.Sprintf("routine:s%d", i)); code != 0 {
				t.Errorf("pause s%d: %d %s", i, code, errOut)
			}
		})
	}
	wg.Wait()
	p, _, err := learn.Current(root, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Manifest.Paused) != 8 || p.Manifest.Generation != 9 {
		t.Fatalf("generation %d paused %v: a concurrent change was lost", p.Manifest.Generation, p.Manifest.Paused)
	}
}

// 'learn build' lists kept series first; 'learn show' prints the newest
// changes first and the fullest limits first.
func TestLearnTablesOrder(t *testing.T) {
	outcomes := []learn.Outcome{{Series: "b"}, {Series: "z", Kept: true}, {Series: "a"}, {Series: "c", Kept: true}}
	wantOrder(t, "outcomes", rowKeys(outcomeRows(outcomes), func(o learn.Outcome) string { return o.Series }), []string{"c", "z", "a", "b"})

	t0 := time.Unix(1000, 0)
	var changes []learnedpack.Change
	for i := range 25 {
		changes = append(changes, learnedpack.Change{At: t0.Add(time.Duration(i) * time.Minute), Action: fmt.Sprint(i), Generation: i})
	}
	changes = append(changes, learnedpack.Change{At: changes[24].At, Action: "same-instant", Generation: 24})
	got := rowKeys(changeRows(changes, 20), func(c learnedpack.Change) string { return c.Action })
	if len(got) != 20 || got[0] != "same-instant" || got[1] != "24" || got[19] != "6" {
		t.Fatalf("changes %v", got)
	}

	uses := []learn.Use{{Item: "series", Used: 1, Limit: 100}, {Item: "rules", Used: 100, Limit: 100}, {Item: "notes", Used: 95, Limit: 100}, {Item: "bytes", Used: 1, Limit: 100}}
	wantOrder(t, "limits", rowKeys(limitRows(uses), func(u learn.Use) string { return u.Item }), []string{"rules", "notes", "bytes", "series"})
}
