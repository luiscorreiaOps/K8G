package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/sentrywebhook"
	"github.com/spf13/cobra"
)

// sentrySecretFile is the private 0600 file holding a Sentry Internal
// Integration's client secret. Sentry issues that secret, so it is imported
// verbatim rather than generated like the Alertmanager/generic-webhook
// tokens.
type sentrySecretFile struct {
	Secret string `json:"secret"`
}

func importSentrySecret(path string, secret []byte) error {
	if len(secret) < 32 {
		return errors.New("sentry client secret must be at least 32 bytes")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(sentrySecretFile{Secret: string(secret)})
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err != nil {
		return err
	}
	return closed
}

func loadSentrySecret(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Mode().Perm()&0137 != 0 {
		return nil, errors.New("sentry client secret file must be regular, owner-private or read-only to its trusted group")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return nil, errors.New("invalid Sentry client secret file")
	}
	var parsed sentrySecretFile
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	if len(parsed.Secret) < 32 {
		return nil, errors.New("sentry client secret must be at least 32 bytes")
	}
	return []byte(parsed.Secret), nil
}

// sentryWebhookCommands exposes a receiver for Sentry's Internal
// Integration issue webhook. A created, unresolved or resolved issue
// re-runs the read-only collect-analyze-group pipeline of "k8g incidents"
// for this release's namespace and persists the result; it never starts an
// LLM investigation. See internal/sentrywebhook for the signing scheme.
func sentryWebhookCommands(out, errOut io.Writer, cfg *config.Config, collect func(context.Context) (domain.Bundle, error)) []*cobra.Command {
	var secretPath string
	importSecret := &cobra.Command{Use: "sentry-webhook-import-secret", Short: "Import this Sentry Internal Integration's own client secret into a new private credential file, read from stdin",
		Long: `Save the client secret of your Sentry Internal Integration in a new file
only you can read (mode 0600), for 'k8g sentry-webhook-serve'. Sentry
creates this secret, so K8G imports it instead of generating one.

The secret is read from standard input, so it never lands in your shell
history or the process list, and it is never printed. It must be at least
32 bytes; a trailing newline is dropped. An existing file is never
overwritten.`,
		Example: `# Paste the secret, press Enter, then Ctrl-D
k8g sentry-webhook-import-secret --file ~/.config/k8g-tokens/sentry.secret

# Import it from a file your secret manager wrote
k8g sentry-webhook-import-secret --file ~/.config/k8g-tokens/sentry.secret \
  < /run/secrets/sentry-client-secret`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if secretPath == "" {
				return fail(2, "sentry-webhook-import-secret requires --file")
			}
			raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 4097))
			if err != nil || len(raw) > 4096 {
				return fail(2, "cannot read the client secret from stdin")
			}
			secret := bytesTrimNewline(raw)
			if err := importSentrySecret(secretPath, secret); err != nil {
				return fail(1, "cannot create secret file: "+err.Error())
			}
			_, err = fmt.Fprintf(out, "Imported private sentry-webhook client secret file %q\n", secretPath)
			return err
		}}
	importSecret.Flags().StringVar(&secretPath, "file", "", "Path of the new secret file (required); must not exist, created 0600")

	var credential, address, incidentsDB string
	var allowNonLoopback bool
	var plain plaintextListen
	serve := &cobra.Command{Use: "sentry-webhook-serve", Short: "Receive Sentry's Internal Integration issue webhook and persist an automatically re-collected Incident per created/unresolved/resolved issue",
		Long: `Turn Sentry issues into K8G incidents. Point a Sentry Internal
Integration's webhook at /sentry-webhook and subscribe it to issue events:
each created, unresolved (reopened) or resolved issue triggers a fresh
read-only scan of the served namespace, and the incidents it finds are
saved to --incidents-db. No AI investigation is started. Issues tagged
with another namespace and triage actions such as assigned are ignored.

Every request is checked against its Sentry-Hook-Signature header, an
HMAC-SHA256 of the body keyed with the integration's client secret (save
it first with 'k8g sentry-webhook-import-secret'). Sentry signs no
timestamp, so a captured request would verify again: keep the endpoint
private. Repeated deliveries of the same issue action are merged, and a
scan cut short by a restart resumes on the next start.

The receiver listens on loopback unless --allow-nonloopback-bind is set,
which it usually needs because Sentry runs elsewhere. Then only the
signature protects it, so limit who can reach it. Plain HTTP on such an
address also needs --allow-plaintext-listen: declare it when a mesh or a
TLS-terminating proxy encrypts the traffic.`,
		Example: `# Import the client secret, then receive issues for one namespace
k8g sentry-webhook-import-secret --file ~/.config/k8g-tokens/sentry.secret
k8g sentry-webhook-serve -n shop \
  --secret-file ~/.config/k8g-tokens/sentry.secret \
  --incidents-db ~/k8g/incidents.db

# In a cluster: listen on all interfaces so Sentry can reach it
k8g sentry-webhook-serve -n shop --secret-file /var/run/k8g/sentry.secret \
  --incidents-db /data/incidents.db \
  --listen 0.0.0.0:8103 --allow-nonloopback-bind --allow-plaintext-listen`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if credential == "" {
				return fail(2, "sentry-webhook-serve requires explicit --secret-file")
			}
			if incidentsDB == "" {
				return fail(2, "sentry-webhook-serve requires --incidents-db: a background receiver with nothing synchronously watching it must persist what it finds")
			}
			secret, err := loadSentrySecret(credential)
			if err != nil {
				return fail(2, err.Error())
			}
			store, err := incidentstore.Open(incidentsDB)
			if err != nil {
				return fail(1, "cannot open incidents database: "+storageError(err))
			}
			defer store.Close()
			timeout, _ := time.ParseDuration(cfg.Timeout)
			log := logFor(cmd, "sentry-webhook")
			if err := plain.check(cmd, cfg, log, address, allowNonLoopback); err != nil {
				return err
			}
			opts := sentrywebhook.Options{
				Logger:    log,
				Secret:    secret,
				Namespace: cfg.Namespace,
				Timeout:   timeout,
				Collect:   collect,
				Store:     store,
				Notify: func(accepted int, err error) {
					if err != nil {
						log.Errorf("%d issue(s) accepted, investigation failed: %s", accepted, err)
						return
					}
					log.Infof("%d issue(s) accepted and persisted", accepted)
				},
			}
			handler, err := sentrywebhook.New(opts)
			if err != nil {
				return fail(2, err.Error())
			}
			if err := handler.Resume(cmd.Context()); err != nil {
				return fail(1, "cannot resume a pending investigation left by a prior run: "+err.Error())
			}
			return runLogged(cmd, log, "sentry-webhook-serve", []logx.Field{logx.F("listen", address), plain.tlsField(), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("incidents db", incidentsDB)}, func() error {
				if err := sentrywebhook.Serve(cmd.Context(), address, handler, allowNonLoopback, plain.tlsConfig(), func(a string) { log.Infof("Authenticated Sentry webhook receiver listening on %s", a) }); err != nil {
					return fail(1, err.Error())
				}
				return nil
			})
		}}
	serve.Flags().StringVar(&credential, "secret-file", "", "Secret file from 'k8g sentry-webhook-import-secret' (required)")
	serve.Flags().StringVar(&incidentsDB, "incidents-db", "", usageReceiverDB)
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8103", usageListenOrNonLoop)
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow a non-loopback --listen, so Sentry can reach it; signatures are still checked")
	plain.register(serve)
	return []*cobra.Command{importSecret, serve}
}

func bytesTrimNewline(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}
