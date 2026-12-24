package cli

import (
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/observability/httpheaders"
	"github.com/spf13/cobra"
)

// secretFlags are the three ways to pass a token: --token (inline, still
// accepted but visible in the process list and the shell history),
// --token-file (a private file, as for every other key file) and
// --token-env (the name of an environment variable). At most one may be
// set.
type secretFlags struct {
	inline, file, env string
}

func (s *secretFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&s.inline, "token", "", "Service account token; visible in the process list and shell history, so prefer --token-file or --token-env")
	cmd.Flags().StringVar(&s.file, "token-file", "", "File holding the token; mode 0600, a regular file, never logged")
	cmd.Flags().StringVar(&s.env, "token-env", "", "Name of an environment variable holding the token, e.g. QUERY_TOKEN")
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// resolve returns the token ("" when none is set). Inline use is accepted
// with a warning.
func (s *secretFlags) resolve(log *logx.Logger) (string, error) {
	set := 0
	for _, v := range []string{s.inline, s.file, s.env} {
		if v != "" {
			set++
		}
	}
	if set > 1 {
		return "", fail(2, "--token, --token-file and --token-env are mutually exclusive: pass one")
	}
	switch {
	case s.file != "":
		token, err := readPrivateSecret(s.file)
		if err != nil {
			return "", fail(2, "cannot read --token-file: "+err.Error())
		}
		return token, nil
	case s.env != "":
		if !envName.MatchString(s.env) {
			return "", fail(2, "--token-env takes the name of an environment variable, such as QUERY_TOKEN, not its value")
		}
		token := strings.TrimSpace(os.Getenv(s.env))
		if token == "" {
			return "", fail(2, "--token-env: environment variable "+s.env+" is empty or not set")
		}
		return token, nil
	case s.inline != "":
		log.Warnf("--token is visible to other users in the process list and stays in your shell history; prefer --token-file <file> (chmod 600) or --token-env <VARIABLE>")
		return s.inline, nil
	}
	return "", nil
}

// hasCredentialHeader reports whether headers carry a credential.
func hasCredentialHeader(headers map[string]string) bool {
	for name := range headers {
		if httpheaders.IsCredential(name) {
			return true
		}
	}
	return false
}

// refusePlainHTTPCredential refuses a plain http URL whose host is not
// loopback: anyone on the path, and any HTTP proxy from the environment,
// would read what (a token, say) is sent to it.
func refusePlainHTTPCredential(rawURL, what string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" {
		return nil
	}
	if loopbackHost(u.Hostname()) {
		return nil
	}
	return fail(2, "refusing to send "+what+" over plain http to "+u.Hostname()+": use an https:// URL (plain http is accepted only for a loopback host)")
}

// loopbackHost reports whether host is localhost or a loopback IP.
func loopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// listenHostIsLoopback reports whether a --listen address binds loopback
// only.
func listenHostIsLoopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	return loopbackHost(host)
}
