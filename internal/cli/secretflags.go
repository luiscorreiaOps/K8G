package cli

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/observability/httpheaders"
	"github.com/spf13/cobra"
)

// secretFlags are the three ways to pass a token: --token (inline, still
// accepted but visible in the process list and the shell history),
// --token-file (a private file; readTokenFile) and
// --token-env (the name of an environment variable). At most one may be
// set.
type secretFlags struct {
	inline, file, env string
}

func (s *secretFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&s.inline, "token", "", "Service account token; visible in the process list and shell history, so prefer --token-file or --token-env")
	cmd.Flags().StringVar(&s.file, "token-file", "", "File holding the token: mode 0600, or 0440 as in a mounted Kubernetes Secret, owned by you or root; never logged")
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
		token, err := readTokenFile(s.file)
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

// readTokenFile reads --token-file under the rules of the header files
// (httpheaders.ReadFile) and of the API token files (localapi.LoadToken):
// the file is opened inside its own directory, so a symlink may resolve
// within that directory, as in a mounted Kubernetes Secret (token ->
// ..data/token), but never leave it; it must be a regular file,
// owner-private or read-only to its group (0600, 0400 or 0440), and owned
// by the current user or root. Errors never contain the content.
func readTokenFile(path string) (string, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("token file must be a regular file")
	}
	if st.Mode().Perm()&0o137 != 0 {
		return "", errors.New("token file must be owner-private or read-only to its group, never writable by the group or open to others (chmod 600)")
	}
	if err := ownedByUserOrRoot(st); err != nil {
		return "", errors.New("token file " + err.Error())
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return "", err
	}
	if len(raw) > 4096 {
		return "", errors.New("token file is larger than 4 KiB")
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", errors.New("token file is empty")
	}
	return token, nil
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
