package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/agui"
	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/spf13/cobra"
)

// aguiCommands serve K8G's read-only pipeline as an Agent User
// Interaction Protocol event stream, for an agent UI that shows a run as
// it happens. No model is involved and no write path is reachable.
func aguiCommands(out, errOut io.Writer, cfg *config.Config, collect func(context.Context) (domain.Bundle, error)) []*cobra.Command {
	var tokenPath string
	token := &cobra.Command{Use: "agui-token", Short: "Create a new private agui token file without printing the token",
		Long: `Create the token that protects 'k8g agui-serve'. A new random token is
written to a JSON file only you can read (mode 0600); the token itself is
never printed.

Pass the file to 'k8g agui-serve --token-file'. An AG-UI client sends the
token as a bearer credential.

An existing file is never overwritten, and the parent directory must
already exist.`,
		Example: `# Create the token file for the AG-UI endpoint
k8g agui-token --file ~/.config/k8g-tokens/agui.token`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if tokenPath == "" {
				return fail(2, "agui-token requires --file")
			}
			if err := localapi.GenerateToken(tokenPath); err != nil {
				return fail(1, "cannot create token file: "+err.Error())
			}
			_, err := fmt.Fprintf(out, "Created private agui token file %q\n", tokenPath)
			return err
		}}
	token.Flags().StringVar(&tokenPath, "file", "", usageNewAccessFile)

	var credential, address string
	var allowNonLoopback bool
	var plain plaintextListen
	serve := &cobra.Command{Use: "agui-serve", Short: "Stream a read-only scan to an AG-UI client as it happens",
		Long: `Serve K8G's read-only work as an Agent User Interaction Protocol event
stream, so an agent UI can show a run while it runs instead of waiting for
a report.

An AG-UI client POSTs RunAgentInput to /agui with
"Accept: text/event-stream". The run streams RunStarted, a StepStarted and
StepFinished for the collection and for the analysis, the result as
TextMessageStart, TextMessageContent and TextMessageEnd, then RunFinished.
A refusal is itself a run: it ends with RunError, which is what a UI
expects.

The last user message selects the work from a closed set, matched exactly:
"scan" for the findings of this namespace, "incidents" for them grouped by
owning workload, "coverage" for what the collection could and could not
read, and "changes" for the changes around each failing workload's first
failure signal, separating those that preceded it from those that followed
it and cannot explain it. Anything else ends the run with RunError; this
server interprets nothing and is not a chat endpoint. No model is involved,
and there is no write path to the cluster.

Requests need "Authorization: Bearer <token>" with the token from
'k8g agui-token'. The server listens on loopback unless
--allow-nonloopback-bind is set; then only the token protects it, so serve
TLS (--tls-cert-file, optionally mutual TLS with --tls-client-ca-file) or
declare plain HTTP with --allow-plaintext-listen when a mesh sidecar or a
TLS-terminating proxy encrypts the traffic.`,
		Example: `# Create the token, then serve one namespace on loopback
k8g agui-token --file ~/.config/k8g-tokens/agui.token
k8g agui-serve -n shop --token-file ~/.config/k8g-tokens/agui.token

# What a client sends
curl -N http://127.0.0.1:8100/agui \
  -H "Authorization: Bearer $(jq -r .token ~/.config/k8g-tokens/agui.token)" \
  -H 'Content-Type: application/json' -H 'Accept: text/event-stream' \
  -d '{"threadId":"t1","runId":"r1","messages":[{"id":"m1","role":"user","content":"scan"}],"tools":[],"context":[],"forwardedProps":null}'

# Serve a UI on another host over TLS
k8g agui-serve -n shop --token-file agui.token --listen 0.0.0.0:8100 \
  --allow-nonloopback-bind --tls-cert-file tls.crt --tls-key-file tls.key`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if credential == "" {
				return fail(2, "agui-serve requires explicit --token-file")
			}
			tok, err := localapi.LoadToken(credential)
			if err != nil {
				return fail(2, err.Error())
			}
			timeout, _ := time.ParseDuration(cfg.Timeout)
			log := logFor(cmd, "agui")
			if err := plain.check(cmd, cfg, log, address, allowNonLoopback); err != nil {
				return err
			}
			handler, err := agui.New(agui.Options{
				Logger:    log,
				Token:     tok,
				Namespace: cfg.Namespace,
				Timeout:   timeout,
				Collect:   collect,
				Analyze:   analyzers.Analyze,
				Group:     incidents.Group,
			})
			if err != nil {
				return fail(2, err.Error())
			}
			return runLogged(cmd, log, "agui-serve", []logx.Field{logx.F("listen", address), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("auth", authSummary("token-file", false, "")), plain.tlsField()}, func() error {
				tlsConfig := plain.tlsConfig()
				if err := agui.Serve(cmd.Context(), address, handler, allowNonLoopback, tlsConfig, func(a string) {
					log.Infof("Authenticated AG-UI event stream listening on %s%s", a, agui.Path)
				}); err != nil {
					return fail(1, err.Error())
				}
				return nil
			})
		}}
	serve.Flags().StringVar(&credential, "token-file", "", "Token file from 'k8g agui-token' (required)")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8100", usageListenOrNonLoop)
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow a non-loopback --listen, so a UI elsewhere can reach it; then only the token protects it")
	plain.register(serve)
	return []*cobra.Command{token, serve}
}
