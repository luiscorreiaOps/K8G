// Package extanalyzer runs external analyzers: programs outside the K8G
// binary, in any language, that receive a minimized view of the collected
// evidence and return findings (proto/k8g/analyzer/v1alpha1).
//
// External findings are validated before they reach a report: their IDs are
// namespaced "ext.<name>.<rule>", their resource must be an object that was
// sent to the analyzer, text is sanitized and capped, and the number of
// findings is bounded. They never select a typed runbook or a remediation
// operation (see runbook.ExternalRulePrefix). A failing or slow analyzer is
// recorded as unavailable coverage and a limitation, never a failed run.
package extanalyzer

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// ProtocolVersion is the protocol version K8G speaks and requires in
// DescribeResponse.protocol_version.
const ProtocolVersion = "v1alpha1"

// Capabilities an analyzer may declare in Describe. K8G honors both only
// from the analyzer configured as LearnedAnalyzerName.
const (
	CapabilityRoutines    = "routines"
	CapabilityLearnedPack = "learned-pack"
)

// LearnedAnalyzerName is the only configured analyzer name whose routines
// and learned-pack capabilities K8G honors: 'k8g learn serve', which
// verifies learned packs before serving them. Another analyzer declaring
// them is treated as a plain analyzer, with a limitation.
const LearnedAnalyzerName = "learned"

// RulePrefix starts every external analyzer ID. It must stay equal to
// runbook.ExternalRulePrefix.
const RulePrefix = domain.ExternalAnalyzerPrefix

// Limits. Send and receive sizes apply to the encoded messages on both
// transports.
const (
	DefaultTimeout     = 10 * time.Second
	MinTimeout         = time.Second
	MaxTimeout         = 60 * time.Second
	DefaultMaxFindings = 200
	DefaultConcurrency = 4
	MaxFindingsLimit   = 1000
	MaxAnalyzers       = 16
	MaxSendBytes       = 16 << 20
	MaxRecvBytes       = 1 << 20

	maxKinds          = 32
	maxLabelKeys      = 32
	maxExplanation    = 512
	maxNextStep       = 256
	maxNextSteps      = 5
	maxVersion        = 64
	maxStderrBytes    = 64 << 10
	maxStderrLogRunes = 512
)

// Transport names.
const (
	TransportGRPC = "grpc"
	TransportExec = "exec"
)

var (
	nameRE     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)
	ruleRE     = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,62}[a-z0-9])?$`)
	versionRE  = regexp.MustCompile(`[^A-Za-z0-9.+_-]`)
	labelKeyRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?/)?[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$`)
)

// Spec is one configured analyzer. Name is chosen by the operator, not by
// the analyzer, and namespaces its rule IDs.
type Spec struct {
	Name      string
	Transport string
	Target    string
	// PeerUID, for a unix:// gRPC target only, is the UID the socket and
	// the process serving it must have (--external-analyzer-uid). Nil
	// accepts a socket owned by the current user or root.
	PeerUID *uint32
}

// ParsePeerUID parses a "name=UID" flag value (--external-analyzer-uid).
func ParsePeerUID(value string) (string, uint32, error) {
	name, text, ok := strings.Cut(value, "=")
	if !ok || !nameRE.MatchString(name) {
		return "", 0, fmt.Errorf("external analyzer UID %q must be name=UID", value)
	}
	uid, err := strconv.ParseUint(text, 10, 31)
	if err != nil {
		return "", 0, fmt.Errorf("external analyzer UID %q must be name=UID with a UID of 0-2147483647", value)
	}
	return name, uint32(uid), nil // #nosec G115 -- parsed with 31 bits
}

// ParseSpec parses a "name=target" flag value. For TransportGRPC the
// target is "unix:///absolute/path.sock" or "host:port"; for TransportExec
// it is an absolute program path.
func ParseSpec(transport, value string) (Spec, error) {
	name, target, ok := strings.Cut(value, "=")
	if !ok || target == "" {
		return Spec{}, fmt.Errorf("external analyzer %q must be name=target", value)
	}
	s := Spec{Name: name, Transport: transport, Target: target}
	return s, s.validate()
}

func (s Spec) validate() error {
	if !nameRE.MatchString(s.Name) {
		return fmt.Errorf("external analyzer name %q must be 1-32 lowercase letters, digits or '-', starting and ending with a letter or digit", s.Name)
	}
	switch s.Transport {
	case TransportGRPC:
		if s.PeerUID != nil && !strings.HasPrefix(s.Target, "unix://") {
			return fmt.Errorf("external analyzer %s: a UID can be declared only for a unix:// target", s.Name)
		}
		if strings.HasPrefix(s.Target, "unix:") {
			path := strings.TrimPrefix(s.Target, "unix://")
			if path == s.Target || !filepath.IsAbs(path) {
				return fmt.Errorf("external analyzer %s: unix target must be unix:///absolute/path", s.Name)
			}
			return nil
		}
		if _, _, err := splitHostPort(s.Target); err != nil {
			return fmt.Errorf("external analyzer %s: %w", s.Name, err)
		}
	case TransportExec:
		if s.PeerUID != nil {
			return fmt.Errorf("external analyzer %s: a UID can be declared only for a unix:// gRPC target", s.Name)
		}
		if !filepath.IsAbs(s.Target) || filepath.Clean(s.Target) != s.Target {
			return fmt.Errorf("external analyzer %s: exec path must be absolute and clean", s.Name)
		}
	default:
		return fmt.Errorf("external analyzer %s: unknown transport %q", s.Name, s.Transport)
	}
	return nil
}

// Options bound every analyzer of a Runner.
type Options struct {
	// Timeout bounds each Describe and Analyze call (MinTimeout..MaxTimeout).
	Timeout time.Duration
	// MaxFindings caps findings per analyzer per pass (1..MaxFindingsLimit).
	MaxFindings int
	// MaxSeverity lowers any external finding above it: "info", "warning"
	// or "critical" (the default, no cap).
	MaxSeverity string
	// Concurrency is how many analyzers run at once (1..MaxAnalyzers).
	Concurrency int
	// CAFile, CertFile and KeyFile configure TLS for non-loopback gRPC
	// targets. CAFile is required for them; CertFile and KeyFile add a
	// client certificate and go together.
	CAFile, CertFile, KeyFile string
	// SkipLearned skips analyzers that declare the "learned-pack"
	// capability: learning is turned off for this run.
	SkipLearned bool
}

func (o *Options) normalize() error {
	if o.Timeout == 0 {
		o.Timeout = DefaultTimeout
	}
	if o.Timeout < MinTimeout || o.Timeout > MaxTimeout {
		return fmt.Errorf("external analyzer timeout must be between %s and %s", MinTimeout, MaxTimeout)
	}
	if o.MaxFindings == 0 {
		o.MaxFindings = DefaultMaxFindings
	}
	if o.MaxFindings < 1 || o.MaxFindings > MaxFindingsLimit {
		return fmt.Errorf("external analyzer max findings must be between 1 and %d", MaxFindingsLimit)
	}
	if o.Concurrency == 0 {
		o.Concurrency = DefaultConcurrency
	}
	if o.Concurrency < 1 || o.Concurrency > MaxAnalyzers {
		return fmt.Errorf("external analyzer concurrency must be between 1 and %d", MaxAnalyzers)
	}
	if o.MaxSeverity == "" {
		o.MaxSeverity = "critical"
	}
	if _, ok := severityRank[o.MaxSeverity]; !ok {
		return errors.New("external analyzer max severity must be info, warning or critical")
	}
	if (o.CertFile == "") != (o.KeyFile == "") {
		return errors.New("external analyzer client certificate and key must be set together")
	}
	return nil
}

var severityRank = map[string]int{"info": 0, "warning": 1, "critical": 2}
