package aisandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The paths a CLI may see beyond the system directories are checked by
// the rules below: its sign-in paths (read-write, in the home directory)
// by an allowlist of shapes and a list of refused names; its install
// trees and extra read-only paths by a list of refused places. A path
// that is a symbolic link is checked again where it leads, and the
// resolved path is what the sandbox mounts.

// secretNames are home entries (any component) holding credentials,
// K8G's state or other tools' secrets: never visible, read-only or not.
var secretNames = map[string]bool{
	".ssh": true, ".kube": true, ".aws": true, ".azure": true, ".gnupg": true, ".docker": true,
	".password-store": true, ".pki": true, ".minikube": true, ".k8g": true, "k8g": true, ".terraform.d": true,
	".netrc": true, ".git-credentials": true, ".gitconfig": true, ".vault-token": true, ".npmrc": true,
	".pypirc": true, ".Xauthority": true, ".ICEauthority": true, ".mozilla": true, ".thunderbird": true,
	"gcloud": true, "gh": true, "helm": true, "keyrings": true, "kwalletd": true, "gnupg": true, "password-store": true,
	"doctl": true, "hcloud": true, "op": true, "sops": true, "age": true, "rclone": true, "kube": true,
	// Browser profiles hold cookies and saved sessions.
	"google-chrome": true, "google-chrome-beta": true, "google-chrome-unstable": true, "chromium": true, "BraveSoftware": true,
	"microsoft-edge": true, "vivaldi": true, "opera": true, "mozilla": true, ".var": true,
}

// secretWords mark a secret entry wherever they appear in a component.
var secretWords = []string{"keyring", "wallet", "secret", "credential", "token", "passw", "history", "_hist", "k8g"}

// sharedDirs hold many tools' files: never mounted as a whole.
var sharedDirs = []string{".config", ".local", ".local/share", ".local/lib", ".local/bin", ".local/state", ".cache", ".var", ".var/app"}

// startupNames are home entries another program runs or reads as code
// outside the sandbox (shell start-up files, session and service
// autostart, editors, runtime managers on PATH): never writable.
var startupNames = map[string]bool{
	".profile": true, ".login": true, ".logout": true, ".xinitrc": true, ".xsession": true, ".xsessionrc": true,
	".xprofile": true, ".Xresources": true, ".Xdefaults": true, ".pam_environment": true, ".emacs": true, ".emacs.d": true,
	".vim": true, ".tmux": true, ".tmux.conf": true, ".oh-my-zsh": true, ".zsh": true, ".bash": true,
	".npm-global": true, ".npm": true, ".nvm": true, ".cargo": true, ".rustup": true, ".pyenv": true, ".rbenv": true,
	".gem": true, ".sdkman": true, ".volta": true, ".bun": true, ".deno": true, ".krew": true, ".gradle": true, ".m2": true,
	".dotnet": true, ".go": true, ".asdf": true, ".mise": true,
	"systemd": true, "autostart": true, "autostart-scripts": true, "environment.d": true, "plasma-workspace": true,
	"git": true, "fish": true, "nvim": true, "vim": true, "zsh": true, "bash": true, "containers": true, "docker": true,
	"applications": true, "dbus-1": true, "flatpak": true, "Trash": true, "bin": true,
}

// startupSuffixes and startupPrefixes catch the rest of the shell and
// session start-up files (.zshrc, .bash_profile, .zlogin, .zshenv, ...).
var (
	startupSuffixes = []string{"rc", "rc.d", "profile", "login", "logout", "env", "environment", "hst"}
	startupPrefixes = []string{".bash", ".zsh", ".ksh", ".csh", ".tcsh", ".fish", ".env", ".xsession", ".xinit"}
)

// signInFileExts are the only extensions a sign-in path that is a file
// may have: data another program does not run.
var signInFileExts = []string{".json", ".toml", ".yaml", ".yml"}

func secretComponent(c string) bool {
	if secretNames[c] {
		return true
	}
	l := strings.ToLower(c)
	for _, w := range secretWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func startupComponent(c string) bool {
	if startupNames[c] {
		return true
	}
	l := strings.ToLower(c)
	for _, s := range startupSuffixes {
		if strings.HasSuffix(l, s) {
			return true
		}
	}
	for _, p := range startupPrefixes {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

func validName(n string) bool {
	if n == "" || len(n) > 64 || n == "." || n == ".." {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// CheckSignInPath checks a sign-in path relative to the home directory
// by its shape alone: one entry at the top of the home whose name starts
// with a dot (.claude, .claude.json, .codex), or .config/NAME or
// .local/share/NAME; never a shared directory, credentials, K8G's state,
// or a file or directory another program runs at start-up.
func CheckSignInPath(rel string) error {
	clean := filepath.Clean(rel)
	if rel == "" || filepath.IsAbs(rel) || clean != rel || clean == "." || strings.HasPrefix(clean, "..") {
		return fmt.Errorf("sign-in path %q must be a clean path relative to the home directory", rel)
	}
	parts := strings.Split(filepath.ToSlash(clean), "/")
	var name string
	switch {
	case len(parts) == 1 && strings.HasPrefix(parts[0], ".") && len(parts[0]) > 1:
		name = parts[0]
	case len(parts) == 2 && parts[0] == ".config":
		name = parts[1]
	case len(parts) == 3 && parts[0] == ".local" && parts[1] == "share":
		name = parts[2]
	default:
		return fmt.Errorf("sign-in path %q must be one entry at the top of the home directory whose name starts with a dot, .config/NAME or .local/share/NAME", rel)
	}
	if !validName(name) {
		return fmt.Errorf("sign-in path %q: the name must be letters, digits and . _ -", rel)
	}
	for _, s := range sharedDirs {
		if clean == s {
			return fmt.Errorf("sign-in path %q is a shared directory: name the CLI's own directory inside it", rel)
		}
	}
	if secretComponent(name) {
		return fmt.Errorf("sign-in path %q would expose ~/%s, which a terminal AI CLI never sees", rel, clean)
	}
	if startupComponent(name) {
		return fmt.Errorf("sign-in path %q is read or run by another program outside the sandbox (a shell, session or editor start-up file, a directory on PATH): a terminal AI CLI never writes it", rel)
	}
	return nil
}

// realHome is the home directory with symbolic links resolved.
func realHome(home string) (string, error) {
	if home == "" || !filepath.IsAbs(home) || filepath.Clean(home) == "/" {
		return "", errors.New("the home directory is unknown")
	}
	r, err := filepath.EvalSymlinks(home)
	if err != nil {
		return "", fmt.Errorf("the home directory %s cannot be resolved: %w", home, err)
	}
	return r, nil
}

// within reports whether p is dir or below it.
func within(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// protectedDirs are directories a sign-in path or an install tree must
// neither be nor contain (the XDG base directories, wherever they are),
// and directories they must not be inside (K8G's own).
func protectedDirs(home string) (whole, inside []string) {
	add := func(env, def string) {
		d := def
		if v := os.Getenv(env); filepath.IsAbs(v) {
			d = filepath.Clean(v)
		}
		if r, err := filepath.EvalSymlinks(d); err == nil {
			d = r
		}
		whole = append(whole, d)
		inside = append(inside, filepath.Join(d, "k8g"))
	}
	add("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	add("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	add("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	add("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	return whole, inside
}

func checkProtected(home, p, what string) error {
	whole, inside := protectedDirs(home)
	for _, d := range whole {
		if within(d, p) {
			return fmt.Errorf("%s %s would expose %s, which holds other programs' configuration and K8G's state", what, p, d)
		}
	}
	for _, d := range inside {
		if within(p, d) {
			return fmt.Errorf("%s %s is inside K8G's own %s", what, p, d)
		}
	}
	return nil
}

// pathDirs are the directories on PATH, symbolic links resolved.
func pathDirs() []string {
	var out []string
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(d) {
			continue
		}
		if r, err := filepath.EvalSymlinks(d); err == nil {
			d = r
		}
		out = append(out, filepath.Clean(d))
	}
	return out
}

// SignInPath checks the sign-in path rel (CheckSignInPath) and resolves
// it in home: the absolute path with every symbolic link resolved, which
// must itself be a sign-in path of the same home by the same rules, not
// hold or sit in a directory on PATH, and be a directory or a data file
// (.json, .toml, .yaml, .yml). It returns "" when the path does not exist.
func SignInPath(home, rel string) (string, error) {
	if err := CheckSignInPath(rel); err != nil {
		return "", err
	}
	rh, err := realHome(home)
	if err != nil {
		return "", err
	}
	p := filepath.Join(home, rel)
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("sign-in path ~/%s cannot be resolved (a link to a missing path?): %w", rel, err)
	}
	inHome, err := filepath.Rel(rh, real)
	if err != nil || inHome == "." || strings.HasPrefix(inHome, "..") {
		return "", fmt.Errorf("sign-in path ~/%s leads to %s, outside the home directory", rel, real)
	}
	if inHome != rel {
		if err := CheckSignInPath(inHome); err != nil {
			return "", fmt.Errorf("sign-in path ~/%s leads to ~/%s: %w", rel, inHome, err)
		}
	}
	if err := checkProtected(rh, real, "sign-in path"); err != nil {
		return "", err
	}
	for _, d := range pathDirs() {
		if within(d, real) || within(real, d) {
			return "", fmt.Errorf("sign-in path ~/%s holds or sits in %s, a directory on PATH: a terminal AI CLI never writes it", rel, d)
		}
	}
	st, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("sign-in path ~/%s: %w", rel, err)
	}
	switch {
	case st.IsDir():
	case st.Mode().IsRegular():
		ok := false
		for _, e := range signInFileExts {
			ok = ok || strings.EqualFold(filepath.Ext(real), e)
		}
		if !ok {
			return "", fmt.Errorf("sign-in path ~/%s is a file but not a .json, .toml, .yaml or .yml data file", rel)
		}
	default:
		return "", fmt.Errorf("sign-in path ~/%s is neither a directory nor a regular file", rel)
	}
	return real, nil
}

// SignInMount is a resolved sign-in path: Rel is where the CLI sees it
// in its home, Source the real path the sandbox mounts there.
type SignInMount struct{ Rel, Source string }

// ResolveSignIn resolves every sign-in path that exists (SignInPath).
func ResolveSignIn(home string, rels []string) ([]SignInMount, error) {
	var out []SignInMount
	for _, rel := range rels {
		src, err := SignInPath(home, rel)
		if err != nil {
			return nil, err
		}
		if src != "" {
			out = append(out, SignInMount{Rel: rel, Source: src})
		}
	}
	return out, nil
}

// refusedSystem are places outside the home never visible read-only:
// every other home, the kubelet's and runtimes' state, cluster
// configuration, sockets, kernel interfaces.
var refusedSystem = []string{"/etc", "/root", "/home", "/var", "/run", "/proc", "/sys", "/dev", "/boot"}

// tooBroad are roots that hold many unrelated trees.
var tooBroad = []string{"/", "/tmp", "/opt", "/usr", "/usr/local", "/mnt", "/media", "/srv", "/snap", "/nix", "/nix/store"}

// CheckReadOnlyPath checks a path the CLI may read and execute (an
// install tree): absolute, clean, its symbolic links already resolved;
// in the home directory never the home itself, a shared directory, an
// XDG base directory, credentials or K8G's state; outside it never /etc,
// another home, /root, /var, /run, /proc, /sys, /dev or /boot, nor a
// root as broad as /, /tmp, /opt or /usr.
func CheckReadOnlyPath(home, p string) error {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("read-only path %q must be absolute and clean", p)
	}
	if r, err := filepath.EvalSymlinks(p); err == nil && r != p {
		return fmt.Errorf("read-only path %s is a symbolic link (to %s): name the real path", p, r)
	}
	for _, b := range tooBroad {
		if p == b {
			return fmt.Errorf("read-only path %s is too broad: name the CLI's own install directory", p)
		}
	}
	rh, err := realHome(home)
	if err != nil {
		return err
	}
	if within(rh, p) || within(home, p) {
		return fmt.Errorf("read-only path %s would expose the whole home directory", p)
	}
	if rel, err := filepath.Rel(rh, p); err == nil && !strings.HasPrefix(rel, "..") {
		for _, s := range sharedDirs {
			if within(filepath.Join(rh, s), p) {
				return fmt.Errorf("read-only path %s is a shared directory: name the CLI's own install directory inside it", p)
			}
		}
		for _, c := range strings.Split(filepath.ToSlash(rel), "/") {
			if secretComponent(c) {
				return fmt.Errorf("read-only path %s would expose ~/%s, which a terminal AI CLI never sees", p, rel)
			}
		}
		return checkProtected(rh, p, "read-only path")
	}
	for _, d := range refusedSystem {
		if within(p, d) {
			return fmt.Errorf("read-only path %s is under %s, which a terminal AI CLI never sees", p, d)
		}
	}
	return nil
}
