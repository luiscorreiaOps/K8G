package cli

import (
	"fmt"
	"net/url"
	"strconv"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const plaintextCredentialsFlag = "allow-plaintext-credentials"

// plaintextCredentials is --allow-plaintext-credentials: the declaration
// that 'k8g query' may send a credential (a token, or a credential header
// from --header-file) over plain http to a host that is not loopback,
// because a mesh sidecar or a proxy on the path encrypts the traffic.
// Without it (or the config file's query.plaintextCredentials: "allowed")
// such a request is refused before it is sent.
// --allow-plaintext-credentials=false is the explicit "off".
type plaintextCredentials struct {
	allow bool
}

func (p *plaintextCredentials) register(flags *pflag.FlagSet) {
	flags.BoolVar(&p.allow, plaintextCredentialsFlag, false, "Allow a token or credential header over plain http to a non-loopback --url, when a mesh sidecar or a proxy encrypts the traffic; =false declares it off")
}

// check refuses to send a credential over plain http to a host that is
// not loopback unless it is declared, by the flag or by the config file.
// When both declare, they must agree, whether or not a credential is sent.
// what names the credential in messages ("the token"), never its value.
func (p *plaintextCredentials) check(cmd *cobra.Command, cfg *config.Config, log *logx.Logger, rawURL, what string, credential bool) error {
	flagSet := cmd.Flags().Changed(plaintextCredentialsFlag)
	var fileDecl, source string
	if cfg != nil && cfg.Query != nil {
		fileDecl, source = cfg.Query.PlaintextCredentials, "query.plaintextCredentials of config "+cfg.Source
	}
	if flagSet && fileDecl != "" && p.allow != (fileDecl == "allowed") {
		return fail(2, fmt.Sprintf("--%s=%s conflicts with %s (%q): neither overrides the other, so change one of them", plaintextCredentialsFlag, strconv.FormatBool(p.allow), source, fileDecl))
	}
	allowed := fileDecl == "allowed"
	if flagSet {
		allowed, source = p.allow, "--"+plaintextCredentialsFlag
	}
	if !credential {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" || loopbackHost(u.Hostname()) {
		return nil
	}
	if !allowed {
		return fail(2, fmt.Sprintf("refusing to send %s over plain http to %s: use an https:// URL, or declare --%s (query.plaintextCredentials in --config) when a mesh sidecar or a proxy encrypts the traffic; plain http needs no declaration only for a loopback host", what, u.Hostname(), plaintextCredentialsFlag))
	}
	log.Warnf("sending %s over plain http to %s, as declared by %s: only a mesh sidecar or a proxy on the path keeps it encrypted", what, u.Hostname(), source)
	return nil
}
