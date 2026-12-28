//go:build unix

package remediation

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReadPrivateAcceptsAMountedSecretLayout reproduces the layout the
// kubelet writes for a Secret volume (key -> ..data/key -> a timestamped
// directory). The operator reads its policy, signing key and kubeconfigs
// from such a volume; a reader that refused every symlink failed on all of
// them, so the operator's remediation mode could not start from the chart.
func TestReadPrivateAcceptsAMountedSecretLayout(t *testing.T) {
	dir := t.TempDir()
	stamped := filepath.Join(dir, "..2026_12_28_03_11_18.1")
	if err := os.Mkdir(stamped, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stamped, "policy.json"), []byte(`{"a":1}`), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(stamped), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..data/policy.json", filepath.Join(dir, "policy.json")); err != nil {
		t.Fatal(err)
	}
	var v map[string]int
	if err := ReadPrivate(filepath.Join(dir, "policy.json"), &v); err != nil || v["a"] != 1 {
		t.Fatalf("a mounted Secret layout was refused: %v", err)
	}
}

func TestReadPrivateStillRefusesWhatIsNotPrivate(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(outside, []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(`{"a":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	escape := filepath.Join(dir, "escape.json")
	if err := os.Symlink(outside, escape); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"world-readable":                 write("world.json", 0o644),
		"group-writable":                 write("gw.json", 0o620),
		"group-readable, user-owned":     groupReadable(t, write("gr.json", 0o640)),
		"executable by group":            write("gx.json", 0o610),
		"a symlink out of its directory": escape,
		"a directory":                    dir,
	}
	for name, path := range cases {
		var v map[string]int
		if err := ReadPrivate(path, &v); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	var v map[string]int
	if err := ReadPrivate(write("ok.json", 0o600), &v); err != nil {
		t.Fatalf("a 0600 file was refused: %v", err)
	}
}

// groupReadable keeps p a group-readable file the rule must refuse. Run as
// root (as in a CI container), the file is root-owned in root's group,
// which is the mounted-Secret case the rule accepts, so it is moved to
// another group: the refusal still comes from the group rule.
func groupReadable(t *testing.T, p string) string {
	t.Helper()
	if os.Geteuid() == 0 {
		if err := os.Chown(p, 0, os.Getegid()+4242); err != nil {
			t.Fatal(err)
		}
	}
	return p
}
