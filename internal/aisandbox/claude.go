package aisandbox

import (
	"path/filepath"
	"runtime"
	"strings"
)

// LooksLikeClaudeInstall reports whether real (a resolved absolute path)
// is where Claude Code's own installers put the claude program: the npm
// package @anthropic-ai/claude-code, the native installer's versions
// directory, or the Homebrew cask.
func LooksLikeClaudeInstall(real string) bool {
	p := filepath.ToSlash(real)
	if i := strings.Index(p, "/node_modules/@anthropic-ai/claude-code/"); i >= 0 {
		rest := p[i+len("/node_modules/@anthropic-ai/claude-code/"):]
		switch rest {
		case "cli.js", "bin/claude.exe", "bin/claude", "claude":
			return true
		}
		return false
	}
	dir, base := filepath.ToSlash(filepath.Dir(real)), filepath.Base(real)
	if strings.HasSuffix(dir, "/.local/share/claude/versions") && validVersion(base) {
		return true
	}
	if strings.Contains(dir, "/Caskroom/claude-code/") && (base == "claude") {
		return true
	}
	if runtime.GOOS == "windows" && strings.HasSuffix(strings.ToLower(p), "/.local/bin/claude.exe") {
		return true
	}
	return false
}

func validVersion(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r == '.' || r >= 'a' && r <= 'z' || r == '-') {
			return false
		}
	}
	return s[0] >= '0' && s[0] <= '9'
}
