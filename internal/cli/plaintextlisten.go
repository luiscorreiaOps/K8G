package cli

import (
	"fmt"
	"strconv"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/spf13/cobra"
)

const plaintextListenFlag = "allow-plaintext-listen"

// plaintextListen is --allow-plaintext-listen: the declaration that a
// server whose --listen is not loopback may serve plain HTTP, because a
// mesh sidecar or a proxy in front of it encrypts the traffic. Without it
// (or the config file's serve.plaintextListen: "allowed") such a server
// needs TLS. --allow-plaintext-listen=false is the explicit "off".
type plaintextListen struct {
	allow bool
	// tls is false for a server that has no TLS flags of its own.
	tls bool
}

func (p *plaintextListen) register(cmd *cobra.Command, hasTLS bool) {
	p.tls = hasTLS
	usage := "Allow plain HTTP on a non-loopback --listen, when a mesh sidecar or a TLS-terminating proxy encrypts the traffic; =false declares it off"
	if hasTLS {
		usage = "Allow plain HTTP on a non-loopback --listen instead of --tls-cert-file, when a mesh sidecar or a TLS-terminating proxy encrypts the traffic; =false declares it off"
	}
	cmd.Flags().BoolVar(&p.allow, plaintextListenFlag, false, usage)
}

// check refuses plain HTTP on a non-loopback --listen unless it is
// declared, by the flag or by the config file. When both declare, they
// must agree. A server bound to loopback, or one that refuses a
// non-loopback address anyway (no --allow-nonloopback-bind), is not
// affected.
func (p *plaintextListen) check(cmd *cobra.Command, cfg *config.Config, log *logx.Logger, address string, allowNonLoopback, tlsEnabled bool) error {
	flagSet := cmd.Flags().Changed(plaintextListenFlag)
	var fileDecl, source string
	if cfg != nil && cfg.Serve != nil {
		fileDecl, source = cfg.Serve.PlaintextListen, "serve.plaintextListen of config "+cfg.Source
	}
	if flagSet && fileDecl != "" && p.allow != (fileDecl == "allowed") {
		return fail(2, fmt.Sprintf("--%s=%s conflicts with %s (%q): neither overrides the other, so change one of them", plaintextListenFlag, strconv.FormatBool(p.allow), source, fileDecl))
	}
	allowed := fileDecl == "allowed"
	if flagSet {
		allowed, source = p.allow, "--"+plaintextListenFlag
	}
	if flagSet && p.allow && tlsEnabled {
		return fail(2, "--"+plaintextListenFlag+" declares plain HTTP, but --tls-cert-file serves TLS: drop one of them")
	}
	if !allowNonLoopback || listenHostIsLoopback(address) || tlsEnabled {
		return nil
	}
	if !allowed {
		how := "serve TLS (--tls-cert-file, --tls-key-file), or "
		if !p.tls {
			how = ""
		}
		return fail(2, fmt.Sprintf("refusing plain HTTP on non-loopback %s: %sdeclare --%s (serve.plaintextListen in --config) when a mesh or a TLS-terminating proxy encrypts the traffic", address, how, plaintextListenFlag))
	}
	log.Warnf("serving plain HTTP on non-loopback %s, as declared by %s: only a mesh sidecar or a proxy in front of it keeps tokens and data encrypted", address, source)
	return nil
}
