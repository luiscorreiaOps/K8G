package cli

import (
	"fmt"
	"strconv"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
	"github.com/spf13/cobra"
)

const plaintextListenFlag = "allow-plaintext-listen"

// plaintextListen is --allow-plaintext-listen: the declaration that a
// server whose --listen is not loopback may serve plain HTTP, because a
// mesh sidecar or a proxy in front of it encrypts the traffic. Without it
// (or the config file's serve.plaintextListen: "allowed") such a server
// needs TLS. --allow-plaintext-listen=false is the explicit "off".
//
// It also owns the TLS flags, so every server that can listen beyond
// loopback offers TLS: there is no way to register one without them.
type plaintextListen struct {
	allow                           bool
	certFile, keyFile, clientCAFile string
}

func (p *plaintextListen) register(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&p.allow, plaintextListenFlag, false, "Allow plain HTTP on a non-loopback --listen instead of --tls-cert-file, when a mesh sidecar or a TLS-terminating proxy encrypts the traffic; =false declares it off")
	cmd.Flags().StringVar(&p.certFile, "tls-cert-file", "", usageTLSCert)
	cmd.Flags().StringVar(&p.keyFile, "tls-key-file", "", usageTLSKey)
	cmd.Flags().StringVar(&p.clientCAFile, "tls-client-ca-file", "", usageTLSClientCA)
}

// tlsEnabled reports whether --tls-cert-file or --tls-key-file was given.
func (p *plaintextListen) tlsEnabled() bool { return p.certFile != "" || p.keyFile != "" }

// tlsConfig is what the server's Serve takes; its zero value is plain HTTP.
func (p *plaintextListen) tlsConfig() servetls.Config {
	return servetls.Config{CertFile: p.certFile, KeyFile: p.keyFile, ClientCAFile: p.clientCAFile}
}

// tlsField is the startup log's tls field.
func (p *plaintextListen) tlsField() logx.Field {
	return logx.F("tls", tlsSummary(p.certFile, p.clientCAFile))
}

// check refuses plain HTTP on a non-loopback --listen unless it is
// declared, by the flag or by the config file. When both declare, they
// must agree. A server bound to loopback, or one that refuses a
// non-loopback address anyway (no --allow-nonloopback-bind), is not
// affected.
func (p *plaintextListen) check(cmd *cobra.Command, cfg *config.Config, log *logx.Logger, address string, allowNonLoopback bool) error {
	tlsEnabled := p.tlsEnabled()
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
		return fail(2, fmt.Sprintf("refusing plain HTTP on non-loopback %s: serve TLS (--tls-cert-file, --tls-key-file), or declare --%s (serve.plaintextListen in --config) when a mesh or a TLS-terminating proxy encrypts the traffic", address, plaintextListenFlag))
	}
	log.Warnf("serving plain HTTP on non-loopback %s, as declared by %s: only a mesh sidecar or a proxy in front of it keeps tokens and data encrypted", address, source)
	return nil
}
