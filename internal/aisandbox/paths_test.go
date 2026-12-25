// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package aisandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pathHome is a fake home with the entries a sign-in or install path
// could try to reach, and XDG variables pointing at their defaults.
func pathHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"} {
		t.Setenv(k, "")
	}
	t.Setenv("PATH", "/usr/bin:/bin")
	for _, d := range []string{".kube", ".ssh", ".cache/k8g", ".config/k8g", ".config/tool", ".local/share/tool", ".local/share/keyrings", ".local/bin", ".claude", ".npm-global/bin", "dotfiles/claude"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for f, body := range map[string]string{".kube/config": "token: FAKE", ".cache/k8g/incidents.db": "FAKE-STATE", ".zshrc": "# rc\n", ".claude.json": "{}", ".tool.conf": "x", ".emacs": "x"} {
		if err := os.WriteFile(filepath.Join(home, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

// TestSignInPathAllowlist accepts only a top-level dot entry, .config/NAME
// or .local/share/NAME, and refuses shell start-up files, histories,
// credentials, K8G's state, autostart, PATH and keyring directories.
func TestSignInPathAllowlist(t *testing.T) {
	for _, ok := range []string{".claude", ".claude.json", ".codex", ".my-cli", ".config/tool", ".local/share/tool"} {
		if err := CheckSignInPath(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", ".", "..", "../x", "/etc", ".claude/../.kube", "Documentos", "Documentos/Projetos/K8G", "claude",
		".zshrc", ".bashrc", ".profile", ".bash_profile", ".zprofile", ".zshenv", ".zlogin", ".bash_logout", ".kshrc",
		".zsh_history", ".bash_history", ".python_history", ".lesshst", ".env", ".envrc", ".xinitrc", ".xsession", ".pam_environment",
		".ssh", ".kube", ".aws", ".gnupg", ".docker", ".azure", ".netrc", ".git-credentials", ".gitconfig", ".npmrc", ".Xauthority",
		".k8g", ".config", ".local", ".cache", ".var", ".config/systemd", ".config/autostart", ".config/environment.d", ".config/k8g",
		".config/gcloud", ".config/git", ".config/fish", ".config/nvim", ".config/my-keyring", ".config/a/b",
		".local/bin", ".local/share", ".local/share/keyrings", ".local/share/applications", ".local/share/systemd", ".local/share/k8g",
		".local/share/dbus-1", ".local/state/tool", ".cache/k8g", ".cache/tool", ".npm-global", ".nvm", ".cargo", ".emacs.d", ".vim",
		".tmux.conf", ".mozilla", ".config/google-chrome-token", ".x y", ".config/x;y",
		".config/google-chrome", ".config/chromium", ".config/BraveSoftware", ".config/microsoft-edge",
	} {
		if err := CheckSignInPath(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestSignInPathFollowsLinks resolves a sign-in path and checks where it
// leads by the same rules: a link to ~/.kube, outside the home, to an
// entry another program runs, or to a file that is not data is refused;
// a missing path is skipped and a real one resolves to itself.
func TestSignInPathFollowsLinks(t *testing.T) {
	home := pathHome(t)
	link := func(name, target string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(home, name)); err != nil {
			t.Fatal(err)
		}
	}
	link(".mycli", filepath.Join(home, ".kube"))
	link(".outside", t.TempDir())
	link(".dotclaude", filepath.Join(home, "dotfiles", "claude"))
	link(".rc.json", filepath.Join(home, ".zshrc"))
	link(".state", filepath.Join(home, ".cache", "k8g"))
	link(".dangling", filepath.Join(home, "missing"))
	for _, rel := range []string{".mycli", ".outside", ".dotclaude", ".rc.json", ".state", ".dangling", ".tool.conf", ".emacs", ".zshrc", ".cache/k8g"} {
		if src, err := SignInPath(home, rel); err == nil {
			t.Errorf("%s accepted as %s", rel, src)
		}
	}
	for _, rel := range []string{".claude", ".claude.json", ".config/tool", ".local/share/tool"} {
		src, err := SignInPath(home, rel)
		if err != nil || src != filepath.Join(home, rel) {
			t.Errorf("%s: %q %v", rel, src, err)
		}
	}
	if src, err := SignInPath(home, ".codex"); err != nil || src != "" {
		t.Errorf("a missing sign-in path: %q %v", src, err)
	}
	// A link inside the home to an allowed entry resolves to it.
	link(".claude-alt", filepath.Join(home, ".claude"))
	if src, err := SignInPath(home, ".claude-alt"); err != nil || src != filepath.Join(home, ".claude") {
		t.Errorf("an allowed link: %q %v", src, err)
	}
	// A directory on PATH, or one that holds it, is never writable.
	if err := os.MkdirAll(filepath.Join(home, ".tools", "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Join(home, ".tools", "bin")+":/usr/bin")
	if _, err := SignInPath(home, ".tools"); err == nil || !strings.Contains(err.Error(), "PATH") {
		t.Errorf("a directory holding a PATH entry: %v", err)
	}
	// An XDG base directory moved into a dot entry is not a sign-in path.
	if err := os.MkdirAll(filepath.Join(home, ".myconf", "k8g"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".myconf"))
	if _, err := SignInPath(home, ".myconf"); err == nil {
		t.Error("the XDG configuration directory was accepted")
	}
}

// TestReadOnlyPathRules refuses cluster configuration, other homes,
// /root, sockets and kernel interfaces, the home, its shared directories
// and its secrets, and an unresolved link.
func TestReadOnlyPathRules(t *testing.T) {
	home := pathHome(t)
	for _, bad := range []string{
		"/", "/etc", "/etc/kubernetes", "/etc/kubernetes/admin.conf", "/home", "/home/someoneelse", "/root", "/root/.kube",
		"/var", "/var/run", "/var/lib/kubelet", "/var/lib/rancher", "/run", "/run/user/1000", "/proc", "/proc/1", "/sys", "/dev", "/tmp", "/opt", "/usr",
		home, filepath.Dir(home), filepath.Join(home, ".kube"), filepath.Join(home, ".local"), filepath.Join(home, ".local", "bin"),
		filepath.Join(home, ".config"), filepath.Join(home, ".cache", "k8g"), filepath.Join(home, ".local", "share", "keyrings"), "relative", "/opt/../etc",
	} {
		if err := CheckReadOnlyPath(home, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	link := filepath.Join(t.TempDir(), "tool")
	if err := os.Symlink(filepath.Join(home, ".kube"), link); err != nil {
		t.Fatal(err)
	}
	if err := CheckReadOnlyPath(home, link); err == nil {
		t.Error("an unresolved link was accepted")
	}
	for _, ok := range []string{"/opt/tool", "/usr/local/lib/node_modules/@x/cli", filepath.Join(home, ".local", "bin", "node"), filepath.Join(home, ".nvm", "versions", "node", "v22")} {
		if err := CheckReadOnlyPath(home, ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
}

// TestInstallRootsAreNarrow mounts an npm CLI's own package directory and,
// for a node program in ~/.local/bin, that program alone, never all of
// ~/.local (which holds keyrings and other tools' data).
func TestInstallRootsAreNarrow(t *testing.T) {
	home := pathHome(t)
	cli := filepath.Join(home, ".local", "lib", "node_modules", "x", "cli.js")
	node := filepath.Join(home, ".local", "bin", "node")
	_ = os.MkdirAll(filepath.Dir(cli), 0o755)
	_ = os.WriteFile(cli, []byte("#!/usr/bin/env node\n"), 0o755)
	_ = os.WriteFile(node, []byte("ELF"), 0o755)
	ro, path, err := InstallRoots(home, cli, func(string) string { return node })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(ro, ",") != filepath.Join(home, ".local", "lib", "node_modules", "x")+","+node || len(path) != 1 || path[0] != filepath.Dir(node) {
		t.Errorf("roots %v path %v", ro, path)
	}
	for _, r := range ro {
		if r == filepath.Join(home, ".local") || r == home {
			t.Errorf("a shared directory is mounted: %s", r)
		}
	}
	// A program inside a secret directory is refused, not mounted.
	evil := filepath.Join(home, ".kube", "tool")
	_ = os.WriteFile(evil, []byte("ELF"), 0o755)
	if _, _, err := InstallRoots(home, evil, nil); err == nil {
		t.Error("a program in ~/.kube was accepted")
	}
}
