// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package cli

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/aisandbox"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
)

// TestConsoleSettingsCLIHonorsConfigAndFlags picks a terminal AI CLI in
// the console's Settings while --config and the command line declare
// otherwise: every conflict is an error for the Settings screen, never a
// silent override, and ai.cli.default off keeps it off.
func TestConsoleSettingsCLIHonorsConfigAndFlags(t *testing.T) {
	fakeTerminalCLIs(t)
	no, yes := false, true
	base := func(decl *config.AICLI, sandbox, path string) *modelFlags {
		b := &modelFlags{}
		b.cliFlags = cliFlags{sandbox: sandbox, path: path}
		if decl != nil {
			b.cliFlags.decl = &aiCLIDecl{cli: decl, source: "k8g.yaml"}
		}
		return b
	}
	for name, c := range map[string]struct {
		base     *modelFlags
		settings consolecfg.AI
		want     string
	}{
		"declared off":       {base(&config.AICLI{Default: "off"}, "", ""), consolecfg.AI{CLI: "codex", AllowExternal: "on"}, "Settings ai.cli codex conflicts with ai.cli.default off in k8g.yaml"},
		"consent refused":    {base(&config.AICLI{AllowExternal: &no}, "", ""), consolecfg.AI{CLI: "codex", AllowExternal: "on"}, "conflicts with ai.cli.allowExternal false"},
		"consent off":        {base(&config.AICLI{AllowExternal: &yes}, "", ""), consolecfg.AI{CLI: "codex", AllowExternal: "off"}, "ai.allow-external off of the console Preferences conflicts"},
		"sandbox conflict":   {base(&config.AICLI{Sandbox: "bwrap"}, "landlock", ""), consolecfg.AI{CLI: "codex", AllowExternal: "on"}, "--model-cli-sandbox landlock conflicts with ai.cli.sandbox bwrap"},
		"sandbox off config": {base(&config.AICLI{Sandbox: "off"}, "", ""), consolecfg.AI{CLI: "codex", AllowExternal: "on"}, "can use tools"},
		"sandbox off flag":   {base(nil, "off", ""), consolecfg.AI{CLI: "codex", AllowExternal: "on"}, "can use tools"},
		"path with off":      {base(nil, "off", "/usr/bin/true"), consolecfg.AI{CLI: "claude-code", AllowExternal: "on"}, "found on PATH"},
		"bad sandbox":        {base(nil, "none", ""), consolecfg.AI{CLI: "codex", AllowExternal: "on"}, "sandbox must be one of"},
	} {
		rt, err := settingsRuntime(c.settings, c.base)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		if rt != nil {
			t.Errorf("%s: a runtime was built", name)
			rt.setup.close()
		}
	}
	// The same Settings with agreeing declarations build the CLI, with the
	// sandbox of the flags.
	mf, err := settingsModelFlags(consolecfg.AI{CLI: "codex", AllowExternal: "on"}, base(&config.AICLI{AllowExternal: &yes}, string(aisandbox.ModeAuto), ""))
	if err != nil {
		t.Fatal(err)
	}
	a, err := mf.cliAdvisor()
	if err != nil || a == nil || a.Preset != "codex" || a.Sandbox != aisandbox.ModeAuto || !a.AllowExternal {
		t.Fatalf("agreeing settings: %+v %v", a, err)
	}
}
