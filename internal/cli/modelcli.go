package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/aisandbox"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
)

// aiCLIDeclKey carries ai.cli of --config to the model flags.
type aiCLIDeclKey struct{}

// aiCLIDecl is ai.cli of --config with the file it came from.
type aiCLIDecl struct {
	cli    *config.AICLI
	source string
}

func withAICLIDecl(ctx context.Context, cfg *config.Config) context.Context {
	if cfg == nil || cfg.AI == nil || cfg.AI.CLI == nil {
		return ctx
	}
	return context.WithValue(ctx, aiCLIDeclKey{}, &aiCLIDecl{cli: cfg.AI.CLI, source: cfg.Source})
}

func aiCLIDeclFrom(ctx context.Context) *aiCLIDecl {
	if ctx == nil {
		return nil
	}
	d, _ := ctx.Value(aiCLIDeclKey{}).(*aiCLIDecl)
	return d
}

// cliFlags are the terminal AI CLI flags of the model flags.
type cliFlags struct {
	name, path, sandbox string
	// decl is ai.cli of --config, from the command's context or set by
	// the caller (the console).
	decl *aiCLIDecl
	// nameFrom says where name came from, for conflicts: --model-cli, or
	// the console's Settings.
	nameFrom string
	// consentOff is an explicit refusal to send outside (ai.allow-external
	// off in the console's Settings); a flag cannot say it.
	consentOff bool
}

func (f cliFlags) nameSource() string {
	if f.nameFrom == "" {
		return "--model-cli"
	}
	return f.nameFrom
}

func (f *cliFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.name, "model-cli", "", "Answer through your terminal AI CLI: "+strings.Join(local.CLIPresetNames(), ", ")+" or a name from ai.cli of --config; it sends to its own service, so it needs --model-allow-external")
	cmd.Flags().StringVar(&f.path, "model-cli-path", "", "Absolute path of the --model-cli program, instead of finding it on PATH")
	cmd.Flags().StringVar(&f.sandbox, "model-cli-sandbox", "", "How the CLI is contained: auto (bubblewrap with Landlock's network rules, else Landlock, else refuse), bwrap, bwrap-shared-net (bubblewrap alone, the host network open), landlock, or off (only a CLI with no tools)")
}

// declFor returns ai.cli of --config for m.
func (m *modelFlags) cliDecl() *aiCLIDecl {
	if m.cliFlags.decl == nil && m.cmd != nil {
		m.cliFlags.decl = aiCLIDeclFrom(m.cmd.Context())
	}
	return m.cliFlags.decl
}

// cliSelected names the terminal AI CLI the flags or --config select, ""
// for none.
func (m *modelFlags) cliSelected() string {
	if m.cliFlags.name != "" {
		return m.cliFlags.name
	}
	if d := m.cliDecl(); d != nil && d.cli.Default != "off" {
		return d.cli.Default
	}
	return ""
}

// otherModelSource reports whether the flags name a model some other way.
func (m *modelFlags) otherModelSource() bool {
	return m.endpoint != "" || len(m.profiles) > 0 || m.conn.provider != "" || m.conn.region != "" || m.conn.apiKeyFile != "" || m.conn.apiKeyEnv != "" ||
		m.conn.apiVersion != "" || m.conn.reasoningEffort != "" || (m.setup != nil && m.setup.configFile != "")
}

// cliAdvisor resolves the terminal AI CLI the flags and ai.cli of --config
// select into an advisor, or returns nil without one. Flags and --config
// that both declare a value must agree: neither overrides the other.
func (m *modelFlags) cliAdvisor() (*local.CLIAdvisor, error) {
	f := m.cliFlags
	d := m.cliDecl()
	src := "--config"
	if d != nil && d.source != "" {
		src = d.source
	}
	if d != nil && d.cli.Default == "off" && f.name != "" {
		return nil, fmt.Errorf("%s %s conflicts with ai.cli.default off in %s: neither overrides the other, so change one of them", f.nameSource(), f.name, src)
	}
	if d != nil && d.cli.Default != "" && d.cli.Default != "off" && f.name != "" && f.name != d.cli.Default {
		return nil, fmt.Errorf("%s %s conflicts with ai.cli.default %s in %s: neither overrides the other, so change one of them", f.nameSource(), f.name, d.cli.Default, src)
	}
	name := m.cliSelected()
	if name == "" {
		if f.path != "" || f.sandbox != "" {
			return nil, errors.New("--model-cli-path and --model-cli-sandbox require --model-cli (or ai.cli.default of --config)")
		}
		return nil, nil
	}
	// A terminal AI CLI runs its own loop: neither option would reach it,
	// so asking for one is an error rather than silently ignored.
	if m.conn.structuredOutput || m.conn.deepReview {
		return nil, errors.New("--model-structured-output and --model-deep-review apply to a model server or hosted provider, not to a terminal AI CLI")
	}
	if m.otherModelSource() {
		if f.name == "" {
			return nil, fmt.Errorf("ai.cli.default of %s selects the terminal AI CLI %s, and the model flags name another model: neither overrides the other, so drop one of them", src, name)
		}
		return nil, errors.New("--model-cli cannot be combined with --model-endpoint, --model-provider, its key flags, --model-profile or --model-config")
	}
	a := &local.CLIAdvisor{Preset: name, Path: f.path, Model: m.model, Actor: actor()}
	var entry *config.AICLIEntry
	if d != nil {
		for i := range d.cli.CLIs {
			if d.cli.CLIs[i].Name == name {
				entry = &d.cli.CLIs[i]
			}
		}
	}
	if entry == nil {
		if _, ok := local.LookupCLIPreset(name); !ok {
			return nil, fmt.Errorf("unknown terminal AI CLI %q: one of %s, or a name declared in ai.cli.clis of --config", name, strings.Join(local.CLIPresetNames(), ", "))
		}
	} else {
		agree := func(what, flag, flagValue, fileValue string) error {
			if flagValue != "" && fileValue != "" && flagValue != fileValue {
				return fmt.Errorf("%s %s conflicts with %s %s of ai.cli.clis %s in %s: neither overrides the other, so change one of them", flag, flagValue, what, fileValue, name, src)
			}
			return nil
		}
		if err := agree("model", "--model", m.model, entry.Model); err != nil {
			return nil, err
		}
		if m.model == "" {
			a.Model = entry.Model
		}
		if len(entry.Argv) > 0 {
			if f.path != "" {
				return nil, fmt.Errorf("--model-cli-path does not apply to %s: its program is argv[0] in %s", name, src)
			}
			a.Preset, a.Path = "", ""
			a.Custom = &local.CLICustom{Name: entry.Name, Argv: entry.Argv, Host: entry.Host, ConfigPaths: entry.ConfigPaths, ReadOnlyPaths: entry.ReadOnlyPaths}
		} else {
			if err := agree("path", "--model-cli-path", f.path, entry.Path); err != nil {
				return nil, err
			}
			a.Preset = entry.Preset
			if f.path == "" {
				a.Path = entry.Path
			}
		}
	}
	sandbox := f.sandbox
	if d != nil && d.cli.Sandbox != "" {
		if sandbox != "" && sandbox != d.cli.Sandbox {
			return nil, fmt.Errorf("--model-cli-sandbox %s conflicts with ai.cli.sandbox %s in %s: neither overrides the other, so change one of them", sandbox, d.cli.Sandbox, src)
		}
		sandbox = d.cli.Sandbox
	}
	mode, err := aisandbox.ParseMode(sandbox)
	if err != nil {
		return nil, fmt.Errorf("--model-cli-sandbox: %w", err)
	}
	a.Sandbox = mode
	a.AllowExternal = m.conn.allowExternal
	if d != nil && d.cli.AllowExternal != nil {
		if !*d.cli.AllowExternal && m.conn.allowExternal {
			return nil, fmt.Errorf("--model-allow-external conflicts with ai.cli.allowExternal false in %s: neither overrides the other, so change one of them", src)
		}
		if *d.cli.AllowExternal && f.consentOff {
			return nil, fmt.Errorf("ai.allow-external off of the console Preferences conflicts with ai.cli.allowExternal true in %s: neither overrides the other, so change one of them", src)
		}
		a.AllowExternal = a.AllowExternal || *d.cli.AllowExternal
	}
	a.Timeout = local.CLIDefaultTimeout
	if m.changed("model-timeout") {
		a.Timeout = m.requestTimeout()
	}
	a.TimeoutSetting = "--model-timeout"
	return a, nil
}

// resolveCLI returns the terminal AI CLI advisor the flags and --config
// select, checked against the egress policy, with the process's egress
// guard and validated; nil without one.
func (m *modelFlags) resolveCLI() (*local.CLIAdvisor, error) {
	a, err := m.cliAdvisor()
	if err != nil || a == nil {
		return nil, err
	}
	if a.AllowExternal {
		policy, err := m.setup.egressPolicy()
		if err != nil {
			return nil, err
		}
		host := ""
		if a.Custom != nil {
			host = a.Custom.Host
		} else if p, ok := local.LookupCLIPreset(a.Preset); ok {
			host = p.Host
		}
		if err := policy.Admit(a.Label(), host, true); err != nil {
			return nil, err
		}
		if a.Guard, err = m.setup.egressGuard(); err != nil {
			return nil, err
		}
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	m.resolvedModel = a.Label()
	if a.Model != "" {
		m.resolvedModel += " " + a.Model
	}
	return a, nil
}

// buildCLI returns the guarded terminal AI CLI profile, or nil without one.
func (m *modelFlags) buildCLI() (*local.Profile, error) {
	a, err := m.resolveCLI()
	if err != nil || a == nil {
		return nil, err
	}
	m.maxBuiltTimeout = max(m.maxBuiltTimeout, a.Timeout)
	p := local.Profile{Name: "primary", Tier: hostedTier, Chooser: local.NewGuarded(*a, a.CacheScope(), m.cacheTTL, m.maxConsecutiveFailures, m.circuitCooldown, m.maxConcurrent).WithProfile("primary"),
		RateLimit: m.rateLimit, RateWindow: m.rateWindow, TokenLimit: m.tokenLimit, TokenWindow: m.tokenWindow, TimeLimit: m.timeLimit, TimeWindow: m.timeWindow}
	applyHostedDefaults(&p, !m.changed("model-rate-limit"), !m.changed("model-token-limit"), !m.changed("model-time-limit"))
	return &p, nil
}
