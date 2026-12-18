package cli

import (
	"fmt"
	"io"
	"net"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/connectivity"
	"github.com/spf13/cobra"
)

// probeTCPCommand is deliberately hidden (never shown in --help or shell
// completion): it is not an operator-facing feature on its own, only the
// payload k8g's own ephemeral-debug-container and dedicated-probe-pod C2
// connectivity mechanisms run inside a container built from this exact same
// pinned k8g image (see internal/connectivity's EphemeralProbe/PodProbe),
// so neither mechanism depends on any third-party probe image. It takes one
// positional "host:port" argument, attempts a single bounded TCP connect,
// and prints exactly one connectivity.FormatResultLine to stdout -- the
// same single-line, machine-parseable result format every C2 mechanism
// (including the exec mechanism's own shell fallback chain) reports back
// through.
func probeTCPCommand(out io.Writer) *cobra.Command {
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:    "probe-tcp host:port",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			host, port, err := connectivity.SplitHostPort(args[0])
			if err != nil {
				fmt.Fprintln(out, connectivity.FormatResultLine(connectivity.StatusError, "malformed destination"))
				return nil
			}
			conn, dialErr := net.DialTimeout("tcp", net.JoinHostPort(host, port), timeout)
			switch {
			case dialErr == nil:
				conn.Close()
				fmt.Fprintln(out, connectivity.FormatResultLine(connectivity.StatusReachable, "dial"))
			case isDialTimeout(dialErr):
				fmt.Fprintln(out, connectivity.FormatResultLine(connectivity.StatusTimeout, "dial"))
			default:
				fmt.Fprintln(out, connectivity.FormatResultLine(connectivity.StatusRefused, "dial"))
			}
			return nil
		},
	}
	cmd.Flags().DurationVar(&timeout, "timeout", 3*time.Second, "Bound the TCP dial attempt")
	return cmd
}

func isDialTimeout(err error) bool {
	type timeouter interface{ Timeout() bool }
	t, ok := err.(timeouter)
	return ok && t.Timeout()
}
