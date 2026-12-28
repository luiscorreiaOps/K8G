package cli

import (
	"io"
	"testing"

	"github.com/spf13/cobra"
)

// TestEveryServerThatCanLeaveLoopbackOffersTLS walks every command: one
// that can listen beyond loopback (--allow-nonloopback-bind) must offer
// TLS and the explicit plain-HTTP declaration, so a bearer token or a
// signed payload never has to cross the network in clear text. A new
// server that forgets them fails here, before review.
func TestEveryServerThatCanLeaveLoopbackOffersTLS(t *testing.T) {
	var walk func(*cobra.Command)
	found := 0
	walk = func(c *cobra.Command) {
		if c.Flags().Lookup("allow-nonloopback-bind") != nil {
			found++
			for _, need := range []string{"tls-cert-file", "tls-key-file", "tls-client-ca-file", plaintextListenFlag} {
				if c.Flags().Lookup(need) == nil {
					t.Errorf("%q can listen beyond loopback but has no --%s", c.CommandPath(), need)
				}
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(New(io.Discard, io.Discard))
	if found < 9 {
		t.Fatalf("found %d servers that can leave loopback, want at least 9: the walk is not reaching them", found)
	}
}
