package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/genericwebhook"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/spf13/cobra"
)

// genericWebhookCommands exposes a source-agnostic authenticated receiver
// (see internal/genericwebhook's own doc comment for the signature,
// replay-protection and rate-limiting guarantees) for an external signal
// that has no dedicated adapter of its own -- unlike
// "alertmanager-webhook-serve", which only ever accepts Alertmanager's own
// payload shape under a static bearer token. A signed, fresh, non-replayed
// event re-runs the exact same read-only collect-analyze-group pipeline
// "k8g incidents" already runs, persisted to an incidents database --
// automating that existing pipeline, never a new one, and never a bounded
// LLM investigation (that stays an explicit, human-triggered "k8g
// investigate").
func genericWebhookCommands(out, errOut io.Writer, cfg *config.Config, collect func(context.Context) (domain.Bundle, error)) []*cobra.Command {
	var secretPath string
	newSecret := &cobra.Command{Use: "generic-webhook-secret", Short: "Create a new private generic-webhook HMAC secret file without printing it", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if secretPath == "" {
			return fail(2, "generic-webhook-secret requires --file")
		}
		if err := localapi.GenerateToken(secretPath); err != nil {
			return fail(1, "cannot create secret file: "+err.Error())
		}
		_, err := fmt.Fprintf(out, "Created private generic-webhook secret file %q\n", secretPath)
		return err
	}}
	newSecret.Flags().StringVar(&secretPath, "file", "", "New secret JSON file (0600), never overwritten")

	var credential, address, incidentsDB string
	var allowNonLoopback bool
	var rateLimit int
	var rateLimitWindow time.Duration
	serve := &cobra.Command{Use: "generic-webhook-serve", Short: "Receive a signed, replay-protected, rate-limited external signal and persist an automatically re-collected Incident", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if credential == "" {
			return fail(2, "generic-webhook-serve requires explicit --secret-file")
		}
		if incidentsDB == "" {
			return fail(2, "generic-webhook-serve requires --incidents-db: a background receiver with nothing synchronously watching it must persist what it finds")
		}
		tok, err := localapi.LoadToken(credential)
		if err != nil {
			return fail(2, err.Error())
		}
		secret, err := hex.DecodeString(tok)
		if err != nil {
			return fail(2, "secret file does not contain a valid hex secret: "+err.Error())
		}
		store, err := incidentstore.Open(incidentsDB)
		if err != nil {
			return fail(1, "cannot open incidents database: "+err.Error())
		}
		defer store.Close()
		timeout, _ := time.ParseDuration(cfg.Timeout)
		handle := func(ctx context.Context, event string, data json.RawMessage) error {
			b, err := collect(ctx)
			if err != nil {
				fmt.Fprintf(errOut, "generic-webhook: event %q accepted, collection failed: %s\n", event, err.Error())
				return err
			}
			r := analyzers.Analyze(b)
			r.Incidents = incidents.Group(r)
			if err := store.Upsert(ctx, b.Cluster, b.Namespace, r.Incidents, time.Now().UTC(), r.Status != "partial", ""); err != nil {
				fmt.Fprintf(errOut, "generic-webhook: event %q accepted, persistence failed: %s\n", event, err.Error())
				return err
			}
			fmt.Fprintf(errOut, "generic-webhook: event %q accepted and persisted\n", event)
			return nil
		}
		handler, err := genericwebhook.New(genericwebhook.Options{Secret: secret, Handle: handle, Timeout: timeout, RateLimit: rateLimit, RateLimitWindow: rateLimitWindow})
		if err != nil {
			return fail(2, err.Error())
		}
		if err = genericwebhook.Serve(cmd.Context(), address, handler, allowNonLoopback, func(a string) { fmt.Fprintln(errOut, "Authenticated generic webhook receiver listening on", a) }); err != nil {
			return fail(1, err.Error())
		}
		return nil
	}}
	serve.Flags().StringVar(&credential, "secret-file", "", "Private generic-webhook HMAC secret file (see 'k8g generic-webhook-secret')")
	serve.Flags().StringVar(&incidentsDB, "incidents-db", "", "SQLite incidents database to persist automatically re-collected Incidents into")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8097", "Literal IP and port (loopback unless --allow-nonloopback-bind)")
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow binding a non-loopback address; signature verification, replay protection and rate limiting still apply, but reachability itself is no longer restricted to loopback -- use with a service mesh sidecar, your own NetworkPolicy, or an explicitly routable listenAddress")
	serve.Flags().IntVar(&rateLimit, "rate-limit", genericwebhook.DefaultRateLimit, "Maximum accepted requests per remote address per --rate-limit-window")
	serve.Flags().DurationVar(&rateLimitWindow, "rate-limit-window", genericwebhook.DefaultRateLimitWindow, "Rolling window --rate-limit is measured over")
	return []*cobra.Command{newSecret, serve}
}
