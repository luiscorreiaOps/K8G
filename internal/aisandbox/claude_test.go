package aisandbox

import "testing"

func TestLooksLikeClaudeInstall(t *testing.T) {
	for _, ok := range []string{
		"/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js",
		"/home/user/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
		"/home/user/.local/share/claude/versions/2.1.3",
		"/opt/homebrew/Caskroom/claude-code/2.1.3/claude",
	} {
		if !LooksLikeClaudeInstall(ok) {
			t.Errorf("%s refused", ok)
		}
	}
	for _, bad := range []string{
		"/tmp/x/not-claude", "/usr/bin/sh", "/home/user/.local/bin/claude", "/home/user/node_modules/@anthropic-ai/claude-code/evil.js",
		"/home/user/node_modules/@evil/claude-code/cli.js", "/home/user/.local/share/claude/versions/latest-evil",
	} {
		if LooksLikeClaudeInstall(bad) {
			t.Errorf("%s accepted", bad)
		}
	}
}
