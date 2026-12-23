package cli

import (
	"fmt"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/observability/httpheaders"
	"github.com/spf13/pflag"
)

// probeHeaderFlags are one observability backend's --<backend>-header and
// --<backend>-header-file: extra request headers sent to that backend's
// endpoint only, such as a multi-tenant X-Scope-OrgID or a gateway's
// Authorization.
type probeHeaderFlags struct {
	backend string
	inline  []string
	file    string
}

func (p *probeHeaderFlags) register(fs *pflag.FlagSet, backend string) {
	p.backend = backend
	fs.StringArrayVar(&p.inline, backend+"-header", nil, fmt.Sprintf("Extra request header \"Key: Value\" sent only to --%s-endpoint (repeatable), e.g. a multi-tenant X-Scope-OrgID; put credentials in --%s-header-file instead, since arguments are visible to other local users", backend, backend))
	fs.StringVar(&p.file, backend+"-header-file", "", fmt.Sprintf("File of \"Key: Value\" lines sent only to --%s-endpoint, for credentials such as Authorization; owner-private (0600) or read-only to its group (a mounted Secret, 0440). Values are never logged or reported", backend))
}

// resolve validates the headers for endpoint. Headers without an endpoint
// are refused, so a misplaced flag is not silently ignored.
func (p *probeHeaderFlags) resolve(endpoint string) (map[string]string, error) {
	if p == nil || len(p.inline) == 0 && p.file == "" {
		return nil, nil
	}
	if endpoint == "" {
		return nil, fmt.Errorf("--%s-header and --%s-header-file require --%s-endpoint", p.backend, p.backend, p.backend)
	}
	return httpheaders.Load("--"+p.backend+"-header", p.inline, p.file)
}

// logProbeHeaders logs, at debug level, which header names go to backend;
// values are never logged.
func logProbeHeaders(log *logx.Logger, backend string, headers map[string]string) {
	if len(headers) > 0 {
		log.Debugf("%s probe sends request headers: %s", backend, strings.Join(httpheaders.Names(headers), ", "))
	}
}

// probeHeaderSet holds the header flags of every probed backend.
type probeHeaderSet struct {
	loki, prometheus, tempo, elasticsearch, jaeger probeHeaderFlags
}

// register adds the header flags of the named backends.
func (s *probeHeaderSet) register(fs *pflag.FlagSet, backends ...string) {
	for _, b := range backends {
		s.flags(b).register(fs, b)
	}
}

func (s *probeHeaderSet) flags(backend string) *probeHeaderFlags {
	switch backend {
	case "loki":
		return &s.loki
	case "prometheus":
		return &s.prometheus
	case "tempo":
		return &s.tempo
	case "elasticsearch":
		return &s.elasticsearch
	case "jaeger":
		return &s.jaeger
	}
	panic("unknown probe backend " + backend)
}

// probeEndpoints are the configured endpoints the header flags belong to.
type probeEndpoints struct {
	loki, prometheus, tempo, elasticsearch, jaeger string
}

// probeHeaders are the resolved headers per backend.
type probeHeaders struct {
	loki, prometheus, tempo, elasticsearch, jaeger map[string]string
}

// resolve validates every backend's headers against its endpoint and logs
// their names at debug level.
func (s *probeHeaderSet) resolve(log *logx.Logger, e probeEndpoints) (probeHeaders, error) {
	var h probeHeaders
	for _, b := range []struct {
		name     string
		endpoint string
		out      *map[string]string
	}{
		{"loki", e.loki, &h.loki},
		{"prometheus", e.prometheus, &h.prometheus},
		{"tempo", e.tempo, &h.tempo},
		{"elasticsearch", e.elasticsearch, &h.elasticsearch},
		{"jaeger", e.jaeger, &h.jaeger},
	} {
		headers, err := s.flags(b.name).resolve(b.endpoint)
		if err != nil {
			return probeHeaders{}, err
		}
		logProbeHeaders(log, b.name, headers)
		*b.out = headers
	}
	return h, nil
}
