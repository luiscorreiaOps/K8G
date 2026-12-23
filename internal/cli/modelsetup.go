package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"syscall"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/spf13/cobra"
)

const (
	modelsConfigVersion = "k8g.models/v1"
	maxModelsConfigSize = 64 << 10
	maxModelProfiles    = 32
)

// systemEgressPolicyPath is loaded whenever it exists, before and in
// addition to --model-egress-policy; the most restrictive value of each
// field wins, so a user's flag or file can only narrow it. Tests replace
// it; requireRootOwnedSystemPolicy is likewise relaxed only in tests.
var (
	systemEgressPolicyPath       = "/etc/k8g/model-egress-policy.json"
	requireRootOwnedSystemPolicy = true
)

// modelsConfig is the --model-config file: named connection profiles.
type modelsConfig struct {
	APIVersion     string         `json:"apiVersion"`
	Kind           string         `json:"kind"`
	DefaultProfile string         `json:"defaultProfile,omitempty"`
	Profiles       []modelProfile `json:"profiles"`
}

type modelProfile struct {
	Name string `json:"name"`
	connectionSpec
	Model string `json:"model,omitempty"`
	// Tier defaults to 2 for a hosted profile (capable of every choice
	// size) and 0 otherwise.
	Tier    *int           `json:"tier,omitempty"`
	Timeout string         `json:"timeout,omitempty"`
	Limits  *profileLimits `json:"limits,omitempty"`
	// Embedding has its own connection when it names a provider or an
	// endpoint; otherwise it reuses the profile's connection.
	Embedding *embeddingProfile `json:"embedding,omitempty"`
}

type profileLimits struct {
	Rate        int    `json:"rate,omitempty"`
	RateWindow  string `json:"rateWindow,omitempty"`
	Tokens      int    `json:"tokens,omitempty"`
	TokenWindow string `json:"tokenWindow,omitempty"`
	Time        string `json:"time,omitempty"`
	TimeWindow  string `json:"timeWindow,omitempty"`
}

type embeddingProfile struct {
	connectionSpec
	Model     string `json:"model"`
	BatchSize int    `json:"batchSize,omitempty"`
}

var profileNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)

// readBoundedFile reads a regular, non-symlink file of at most max bytes.
// private requires owner-only permissions (a file that can name key files
// and endpoints); otherwise the file must only not be writable by group
// or others.
func readBoundedFile(path string, max int64, private bool) ([]byte, os.FileInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, errors.New("must be a regular file, not a symlink")
	}
	if private && st.Mode().Perm()&0o077 != 0 {
		return nil, nil, errors.New("must not be accessible by group or others (chmod 600)")
	}
	if !private && st.Mode().Perm()&0o022 != 0 {
		return nil, nil, errors.New("must not be writable by group or others")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) {
		return nil, nil, errors.New("file changed while it was being opened")
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(raw)) > max {
		return nil, nil, fmt.Errorf("is larger than %d bytes", max)
	}
	return raw, st, nil
}

// decodeStrict decodes exactly one JSON value with no unknown fields.
func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("unexpected data after the JSON document")
	}
	return nil
}

func parseOptionalDuration(s, field string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%s must be a duration such as 1m", field)
	}
	return d, nil
}

// loadModelsConfig reads and validates a profiles file.
func loadModelsConfig(path string) (*modelsConfig, error) {
	raw, _, err := readBoundedFile(expandHome(path), maxModelsConfigSize, true)
	if err != nil {
		return nil, fmt.Errorf("model config %s: %w", path, err)
	}
	var cfg modelsConfig
	if err := decodeStrict(raw, &cfg); err != nil {
		return nil, fmt.Errorf("model config %s: %w", path, err)
	}
	if cfg.APIVersion != modelsConfigVersion || cfg.Kind != "ModelProfiles" {
		return nil, fmt.Errorf("model config %s: apiVersion must be %s and kind ModelProfiles", path, modelsConfigVersion)
	}
	if len(cfg.Profiles) == 0 || len(cfg.Profiles) > maxModelProfiles {
		return nil, fmt.Errorf("model config %s: needs 1 to %d profiles", path, maxModelProfiles)
	}
	seen := map[string]bool{}
	for _, p := range cfg.Profiles {
		if !profileNamePattern.MatchString(p.Name) || seen[p.Name] {
			return nil, fmt.Errorf("model config %s: profile name %q is invalid or repeated", path, p.Name)
		}
		seen[p.Name] = true
		if p.Model == "" && p.Embedding == nil {
			return nil, fmt.Errorf("model config %s: profile %s needs a model, an embedding block or both", path, p.Name)
		}
		if p.Provider != "" && p.APIKeyFile == "" && p.APIKeyEnv == "" && p.Provider != "openai-compatible" {
			return nil, fmt.Errorf("model config %s: profile %s needs apiKeyFile or apiKeyEnv for provider %s", path, p.Name, p.Provider)
		}
		if p.Tier != nil && (*p.Tier < 0 || *p.Tier > 2) {
			return nil, fmt.Errorf("model config %s: profile %s tier must be 0, 1 or 2", path, p.Name)
		}
		if d, err := parseOptionalDuration(p.Timeout, "timeout"); err != nil {
			return nil, fmt.Errorf("model config %s: profile %s: %w", path, p.Name, err)
		} else if p.Timeout != "" {
			if err := checkRequestTimeout("timeout", d); err != nil {
				return nil, fmt.Errorf("model config %s: profile %s: %w", path, p.Name, err)
			}
		}
		if l := p.Limits; l != nil {
			for field, v := range map[string]string{"rateWindow": l.RateWindow, "tokenWindow": l.TokenWindow, "time": l.Time, "timeWindow": l.TimeWindow} {
				if _, err := parseOptionalDuration(v, field); err != nil {
					return nil, fmt.Errorf("model config %s: profile %s limits: %w", path, p.Name, err)
				}
			}
			if l.Rate < 0 || l.Tokens < 0 {
				return nil, fmt.Errorf("model config %s: profile %s limits must not be negative", path, p.Name)
			}
		}
		if e := p.Embedding; e != nil {
			if e.Model == "" {
				return nil, fmt.Errorf("model config %s: profile %s embedding needs a model", path, p.Name)
			}
			if e.BatchSize < 0 || e.BatchSize > local.MaxEmbeddingBatch {
				return nil, fmt.Errorf("model config %s: profile %s embedding batchSize must be between 1 and %d", path, p.Name, local.MaxEmbeddingBatch)
			}
			if e.Provider != "" && e.Provider != "openai-compatible" && e.APIKeyFile == "" && e.APIKeyEnv == "" {
				return nil, fmt.Errorf("model config %s: profile %s embedding needs apiKeyFile or apiKeyEnv for provider %s", path, p.Name, e.Provider)
			}
		}
	}
	if cfg.DefaultProfile != "" && !seen[cfg.DefaultProfile] {
		return nil, fmt.Errorf("model config %s: defaultProfile %q is not a profile", path, cfg.DefaultProfile)
	}
	return &cfg, nil
}

// loadEgressPolicy merges the system policy (when present) and file into
// the default policy.
func loadEgressPolicy(file string) (local.EffectivePolicy, error) {
	policy := local.DefaultEgressPolicy()
	load := func(path string, system bool) error {
		raw, st, err := readBoundedFile(path, maxModelsConfigSize, false)
		if err != nil {
			return fmt.Errorf("model egress policy %s: %w", path, err)
		}
		if system && requireRootOwnedSystemPolicy {
			if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != 0 {
				return fmt.Errorf("model egress policy %s: must be owned by root", path)
			}
		}
		var p local.EgressPolicy
		if err := decodeStrict(raw, &p); err != nil {
			return fmt.Errorf("model egress policy %s: %w", path, err)
		}
		if err := p.Validate(); err != nil {
			return fmt.Errorf("model egress policy %s: %w", path, err)
		}
		policy = policy.Merge(p, path)
		return nil
	}
	if _, err := os.Lstat(systemEgressPolicyPath); err == nil {
		if err := load(systemEgressPolicyPath, true); err != nil {
			return policy, err
		}
	} else if !os.IsNotExist(err) {
		return policy, fmt.Errorf("model egress policy %s: %w", systemEgressPolicyPath, err)
	}
	if file != "" {
		if err := load(expandHome(file), false); err != nil {
			return policy, err
		}
	}
	return policy, nil
}

// modelSetup is the per-command state shared by the chat and embedding
// flags: the profiles file, the egress controls and the one egress guard
// of the process (one pseudonym key, one byte budget, one audit file).
type modelSetup struct {
	configFile      string
	profileNames    []string
	sendIdentifiers bool
	policyFile      string
	auditFile       string
	dryRun          bool
	dryRunOut       io.Writer

	registered bool
	cmd        *cobra.Command
	cfg        *modelsConfig
	policy     *local.EffectivePolicy
	guard      *local.EgressGuard
	audit      *local.EgressAudit
}

func (s *modelSetup) register(cmd *cobra.Command) {
	if s.registered {
		return
	}
	s.registered, s.cmd = true, cmd
	cmd.Flags().StringVar(&s.configFile, "model-config", "", "Private (0600) JSON file of named model profiles (apiVersion "+modelsConfigVersion+", kind ModelProfiles; schemas/models-config.v1alpha1.json); select with --model-profile-name")
	cmd.Flags().StringArrayVar(&s.profileNames, "model-profile-name", nil, "Repeatable: a profile of --model-config to use (its defaultProfile when omitted); two or more are routed by tier like --model-profile")
	cmd.Flags().BoolVar(&s.sendIdentifiers, "model-send-identifiers", false, "Send namespace and resource names to a hosted provider in clear instead of pseudonyms (logged as a warning; refused when the egress policy requires pseudonymization)")
	cmd.Flags().StringVar(&s.policyFile, "model-egress-policy", "", "Model egress policy file (kind ModelEgressPolicy); merged with "+systemEgressPolicyPath+" when that exists, the most restrictive value winning")
	cmd.Flags().StringVar(&s.auditFile, "model-egress-audit", "", "Append one JSON line per hosted model request (provider, host, model, task, bytes, sha256, DLP counts; never the payload or key) to this private file, created 0600")
	cmd.Flags().BoolVar(&s.dryRun, "model-egress-dry-run", false, "Print each hosted model request exactly as it would be sent (after pseudonymization and DLP, key redacted) to stderr instead of sending it")
}

// config returns the loaded profiles file, or nil without --model-config.
func (s *modelSetup) config() (*modelsConfig, error) {
	if s == nil || s.configFile == "" {
		if s != nil && len(s.profileNames) > 0 {
			return nil, errors.New("--model-profile-name requires --model-config")
		}
		return nil, nil
	}
	if s.cfg == nil {
		cfg, err := loadModelsConfig(s.configFile)
		if err != nil {
			return nil, err
		}
		s.cfg = cfg
	}
	return s.cfg, nil
}

// selected returns the chosen profiles in order.
func (s *modelSetup) selected() ([]modelProfile, error) {
	cfg, err := s.config()
	if err != nil || cfg == nil {
		return nil, err
	}
	names := s.profileNames
	if len(names) == 0 {
		if cfg.DefaultProfile == "" {
			return nil, errors.New("--model-config needs --model-profile-name or a defaultProfile")
		}
		names = []string{cfg.DefaultProfile}
	}
	return pickProfiles(cfg, names)
}

func pickProfiles(cfg *modelsConfig, names []string) ([]modelProfile, error) {
	var out []modelProfile
	for _, n := range names {
		found := false
		for _, p := range cfg.Profiles {
			if p.Name == n {
				out = append(out, p)
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("model profile %q is not in --model-config", n)
		}
	}
	return out, nil
}

// egressPolicy loads the effective policy once.
func (s *modelSetup) egressPolicy() (local.EffectivePolicy, error) {
	if s == nil {
		return loadEgressPolicy("")
	}
	if s.policy == nil {
		p, err := loadEgressPolicy(s.policyFile)
		if err != nil {
			return p, err
		}
		s.policy = &p
	}
	return *s.policy, nil
}

// egressGuard builds the process's guard on first use. It is only built
// when a connection leaves the machine (any non-loopback endpoint).
func (s *modelSetup) egressGuard() (*local.EgressGuard, error) {
	if s == nil {
		policy, err := loadEgressPolicy("")
		if err != nil {
			return nil, err
		}
		return local.NewEgressGuard(policy, true)
	}
	if s.guard != nil {
		return s.guard, nil
	}
	policy, err := s.egressPolicy()
	if err != nil {
		return nil, err
	}
	g, err := local.NewEgressGuard(policy, !s.sendIdentifiers)
	if err != nil {
		return nil, err
	}
	if s.cmd != nil && s.cmd.Context() != nil {
		// --model-send-identifiers is reported once per destination by
		// the guard's first-request notice, not here as well.
		g.Log = logFor(s.cmd, "model-egress")
	}
	if s.dryRun {
		g.DryRun = s.dryRunOut
		if g.DryRun == nil && s.cmd != nil {
			g.DryRun = s.cmd.ErrOrStderr()
		}
		if g.DryRun == nil {
			g.DryRun = os.Stderr
		}
	}
	if s.auditFile != "" {
		a, err := local.OpenEgressAudit(expandHome(s.auditFile))
		if err != nil {
			return nil, fmt.Errorf("cannot open --model-egress-audit: %w", err)
		}
		s.audit, g.Audit = a, a
	}
	s.guard = g
	return g, nil
}

// guardFor returns the guard for a connection that leaves the machine (a
// hosted provider or an on-premises host: anything but a literal loopback
// endpoint) and nil for a loopback one.
func (s *modelSetup) guardFor(c modelConnection) (*local.EgressGuard, error) {
	if !local.NeedsEgressGuard(c.endpoint) {
		return nil, nil
	}
	return s.egressGuard()
}

// externalGuard returns the guard if one was built (a connection that
// leaves the machine is in use), for callers that register identifiers.
func (s *modelSetup) externalGuard() *local.EgressGuard {
	if s == nil {
		return nil
	}
	return s.guard
}

// close logs the run's egress totals and flushes the audit file.
func (s *modelSetup) close() {
	if s != nil {
		s.guard.LogSummary()
	}
	if s != nil && s.audit != nil {
		_ = s.audit.Close()
		s.audit = nil
	}
}
