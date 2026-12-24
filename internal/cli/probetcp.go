package cli

import (
	"fmt"
	"io"
	"net"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/connectivity"
	"github.com/spf13/cobra"
)

// probeTCPCommand is hidden: it is the payload the ephemeral-container and
// probe-pod connectivity mechanisms run from the pinned k8g image (see
// internal/connectivity EphemeralProbe/PodProbe), so no third-party probe
// image is needed. It makes one bounded TCP connect to "host:port" and
// prints one connectivity.FormatResultLine, the result format shared by
// every connectivity mechanism.
func probeTCPCommand(out io.Writer) *cobra.Command {
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:    "probe-tcp host:port",
		Short:  "Test one TCP connection (run by the connectivity probes)",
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
				_ = conn.Close()
				fmt.Fprintln(out, connectivity.FormatResultLine(connectivity.StatusReachable, "dial"))
			case isDialTimeout(dialErr):
				fmt.Fprintln(out, connectivity.FormatResultLine(connectivity.StatusTimeout, "dial"))
			default:
				fmt.Fprintln(out, connectivity.FormatResultLine(connectivity.StatusRefused, "dial"))
			}
			return nil
		},
	}
	cmd.Flags().DurationVar(&timeout, "timeout", 3*time.Second, "Time limit for the connection attempt")
	return cmd
}

func isDialTimeout(err error) bool {
	type timeouter interface{ Timeout() bool }
	t, ok := err.(timeouter)
	return ok && t.Timeout()
}
