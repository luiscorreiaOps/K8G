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
	newSecret := &cobra.Command{Use: "generic-webhook-secret", Short: "Create a new private generic-webhook HMAC secret file without printing it",
		Long: `Create the signing secret for 'k8g generic-webhook-serve'. A new random
secret is written to a JSON file only you can read (mode 0600); it is never
printed, and an existing file is never overwritten.

Share the secret with the system that sends events: it signs every request
with HMAC-SHA256, keyed with the hex-decoded value of the file's "token"
field (see 'k8g generic-webhook-serve --help' for the exact scheme).`,
		Example: `# Create the signing secret
k8g generic-webhook-secret --file ~/.config/k8g-tokens/generic-webhook.secret

# Rotate: create a new file, then restart the receiver and the sender with it
k8g generic-webhook-secret --file ~/.config/k8g-tokens/generic-new.secret`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if secretPath == "" {
				return fail(2, "generic-webhook-secret requires --file")
			}
			if err := localapi.GenerateToken(secretPath); err != nil {
				return fail(1, "cannot create secret file: "+err.Error())
			}
			_, err := fmt.Fprintf(out, "Created private generic-webhook secret file %q\n", secretPath)
			return err
		}}
	newSecret.Flags().StringVar(&secretPath, "file", "", "Path of the new secret file (required); must not exist, created 0600")

	var credential, address, incidentsDB string
	var allowNonLoopback bool
	var plain plaintextListen
	var rateLimit int
	var rateLimitWindow time.Duration
	serve := &cobra.Command{Use: "generic-webhook-serve", Short: "Receive a signed, replay-protected, rate-limited external signal and persist an automatically re-collected Incident",
		Long: `Receive events from any system without a dedicated K8G receiver, such as a
CI pipeline, a deploy tool or a custom monitor. Each accepted event
triggers a fresh read-only scan of the served namespace, and the incidents
it finds are saved to --incidents-db. No AI investigation is started.

Send POST /generic-webhook with a JSON body and two headers:

  {"event": "deploy-finished", "data": {...}}
  X-K8G-Timestamp: <unix seconds>
  X-K8G-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">

The HMAC key is the hex-decoded "token" value of the file made by 'k8g
generic-webhook-secret'. The event name is required (at most 128 bytes).
Requests older than 5 minutes, dated more than 1 minute ahead, or
replayed are refused, and each source address is rate-limited before any
other check.

The receiver listens on loopback unless --allow-nonloopback-bind is set;
signatures, replay protection and rate limits still apply then. Plain
HTTP on such an address also needs --allow-plaintext-listen: declare it
when a mesh or a TLS-terminating proxy encrypts the traffic.`,
		Example: `# Create the secret, then receive events for one namespace
k8g generic-webhook-secret --file ~/.config/k8g-tokens/generic-webhook.secret
k8g generic-webhook-serve -n shop \
  --secret-file ~/.config/k8g-tokens/generic-webhook.secret \
  --incidents-db ~/k8g/incidents.db

# Accept up to 120 events a minute from each sender
k8g generic-webhook-serve -n shop \
  --secret-file ~/.config/k8g-tokens/generic-webhook.secret \
  --incidents-db ~/k8g/incidents.db --rate-limit 120 --rate-limit-window 1m

# See what the events recorded
k8g incidents list --db ~/k8g/incidents.db`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
			if err := plain.check(cmd, cfg, log, address, allowNonLoopback); err != nil {
				return err
			}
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
			return runLogged(cmd, log, "generic-webhook-serve", []logx.Field{logx.F("listen", address), plain.tlsField(), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("rate limit", fmt.Sprintf("%d per %s per source", rateLimit, rateLimitWindow)), logx.F("incidents db", incidentsDB)}, func() error {
				if err := genericwebhook.Serve(cmd.Context(), address, handler, allowNonLoopback, plain.tlsConfig(), func(a string) { log.Infof("Authenticated generic webhook receiver listening on %s", a) }); err != nil {
					return fail(1, err.Error())
				}
				return nil
			})
		}}
	serve.Flags().StringVar(&credential, "secret-file", "", "Secret file from 'k8g generic-webhook-secret' (required)")
	serve.Flags().StringVar(&incidentsDB, "incidents-db", "", usageReceiverDB)
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8102", usageListenOrNonLoop)
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow a non-loopback --listen; signatures, replay protection and rate limits still apply")
	plain.register(serve)
	serve.Flags().IntVar(&rateLimit, "rate-limit", genericwebhook.DefaultRateLimit, "Requests accepted from one source address per --rate-limit-window")
	serve.Flags().DurationVar(&rateLimitWindow, "rate-limit-window", genericwebhook.DefaultRateLimitWindow, "Rolling time window that --rate-limit counts over")
	return []*cobra.Command{newSecret, serve}
}
