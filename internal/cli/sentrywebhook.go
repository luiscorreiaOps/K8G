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
	importSecret := &cobra.Command{Use: "sentry-webhook-import-secret", Short: "Import this Sentry Internal Integration's own client secret into a new private credential file, read from stdin", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	importSecret.Flags().StringVar(&secretPath, "file", "", "New secret JSON file (0600), never overwritten")

	var credential, address, incidentsDB string
	var allowNonLoopback bool
	serve := &cobra.Command{Use: "sentry-webhook-serve", Short: "Receive Sentry's Internal Integration issue webhook and persist an automatically re-collected Incident per created/unresolved/resolved issue", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		return runLogged(cmd, log, "sentry-webhook-serve", []logx.Field{logx.F("listen", address), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("incidents db", incidentsDB)}, func() error {
			if err := sentrywebhook.Serve(cmd.Context(), address, handler, allowNonLoopback, func(a string) { log.Infof("Authenticated Sentry webhook receiver listening on %s", a) }); err != nil {
				return fail(1, err.Error())
			}
			return nil
		})
	}}
	serve.Flags().StringVar(&credential, "secret-file", "", "Private sentry-webhook client secret file (see 'k8g sentry-webhook-import-secret')")
	serve.Flags().StringVar(&incidentsDB, "incidents-db", "", "SQLite incidents database to persist automatically re-collected Incidents into")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8098", "Literal IP and port (loopback unless --allow-nonloopback-bind)")
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow binding a non-loopback address; signature verification still applies, but reachability itself is no longer restricted to loopback -- use with a service mesh sidecar, your own NetworkPolicy, or an explicitly routable listenAddress so Sentry (virtually never in the same Pod) can actually reach it")
	return []*cobra.Command{importSecret, serve}
}

func bytesTrimNewline(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}
