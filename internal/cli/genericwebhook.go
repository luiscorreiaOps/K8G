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
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/spf13/cobra"
)

// genericWebhookCommands exposes a source-agnostic authenticated receiver
// (see internal/genericwebhook for signature, replay protection and rate
// limiting) for signals without a dedicated adapter. A valid event re-runs
// the read-only collect-analyze-group pipeline of "k8g incidents" and
// persists the result; it never starts an LLM investigation.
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
			return fail(1, "cannot open incidents database: "+storageError(err))
		}
		defer store.Close()
		timeout, _ := time.ParseDuration(cfg.Timeout)
		log := logFor(cmd, "generic-webhook")
		handle := func(ctx context.Context, event string, data json.RawMessage) error {
			b, err := collect(ctx)
			if err != nil {
				log.Errorf("event %q accepted, collection failed: %s", event, err)
				return err
			}
			r := analyzers.Analyze(b)
			r.Incidents = incidents.Group(r)
			if err := store.Upsert(ctx, b.Cluster, b.Namespace, r.Incidents, time.Now().UTC(), domain.ResolvableCoverage(r.Coverage), ""); err != nil {
				log.Errorf("event %q accepted, persistence failed: %s", event, err)
				return err
			}
			log.Infof("event %q accepted and persisted (%d incident(s))", event, len(r.Incidents))
			return nil
		}
		handler, err := genericwebhook.New(genericwebhook.Options{Secret: secret, Handle: handle, Timeout: timeout, RateLimit: rateLimit, RateLimitWindow: rateLimitWindow, Logger: log})
		if err != nil {
			return fail(2, err.Error())
		}
		return runLogged(cmd, log, "generic-webhook-serve", []logx.Field{logx.F("listen", address), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("rate limit", fmt.Sprintf("%d per %s per source", rateLimit, rateLimitWindow)), logx.F("incidents db", incidentsDB)}, func() error {
			if err := genericwebhook.Serve(cmd.Context(), address, handler, allowNonLoopback, func(a string) { log.Infof("Authenticated generic webhook receiver listening on %s", a) }); err != nil {
				return fail(1, err.Error())
			}
			return nil
		})
	}}
	serve.Flags().StringVar(&credential, "secret-file", "", "Private generic-webhook HMAC secret file (see 'k8g generic-webhook-secret')")
	serve.Flags().StringVar(&incidentsDB, "incidents-db", "", "SQLite incidents database to persist automatically re-collected Incidents into")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8097", "Literal IP and port (loopback unless --allow-nonloopback-bind)")
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow binding a non-loopback address; signature verification, replay protection and rate limiting still apply, but reachability itself is no longer restricted to loopback -- use with a service mesh sidecar, your own NetworkPolicy, or an explicitly routable listenAddress")
	serve.Flags().IntVar(&rateLimit, "rate-limit", genericwebhook.DefaultRateLimit, "Maximum accepted requests per remote address per --rate-limit-window")
	serve.Flags().DurationVar(&rateLimitWindow, "rate-limit-window", genericwebhook.DefaultRateLimitWindow, "Rolling window --rate-limit is measured over")
	return []*cobra.Command{newSecret, serve}
}
