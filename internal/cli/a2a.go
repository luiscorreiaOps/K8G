package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/a2a"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/k8sauth"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/mcp"
	"github.com/luiscorreiaOps/K8G/internal/notify"
	"github.com/luiscorreiaOps/K8G/internal/oidc"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
	"github.com/spf13/cobra"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func a2aCommands(out, errOut io.Writer, cfg *config.Config, collect func(context.Context) (domain.Bundle, error), connectForAuth func() (*rest.Config, string, error)) []*cobra.Command {
	var tokenPath string
	token := &cobra.Command{Use: "a2a-token", Short: "Create a new private A2A endpoint token file without printing the token",
		Long: `Create the token that protects 'k8g a2a-serve'. A new random token is
written to a JSON file only you can read (mode 0600); the token itself is
never printed.

Pass the file to 'k8g a2a-serve --token-file'. Calling agents send the hex
value of its "token" field in an "Authorization: Bearer <token>" header.
An existing file is never overwritten, and the parent directory must
already exist.`,
		Example: `# Create the token file for the A2A server
k8g a2a-token --file ~/.config/k8g-tokens/a2a.token

# Rotate: create a new file, then restart 'k8g a2a-serve' with it
k8g a2a-token --file ~/.config/k8g-tokens/a2a-new.token`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if tokenPath == "" {
				return fail(2, "a2a-token requires --file")
			}
			if err := localapi.GenerateToken(tokenPath); err != nil {
				return fail(1, "cannot create token file: "+err.Error())
			}
			_, err := fmt.Fprintf(out, "Created private A2A token file %q\n", tokenPath)
			return err
		}}
	token.Flags().StringVar(&tokenPath, "file", "", usageNewAccessFile)
	var credential, address, publicURL string
	var pushAllowHosts []string
	var allowNonLoopback, serviceAccountAuth bool
	var plain plaintextListen
	var tlsCertFile, tlsKeyFile, tlsClientCAFile string
	var oidcOpts oidcFlags
	optFlags := &mcpOptionsFlags{}
	serve := &cobra.Command{Use: "a2a-serve", Short: "Serve read-only diagnostics (scan, incidents, investigate, plan, query_incident_graph, search_runbooks, describe_rule) over the Agent2Agent (A2A) protocol v1.0 JSON-RPC binding; no execution/approval capability exists",
		Long: `Let other AI agents call K8G over the Agent2Agent (A2A) protocol v1.0
(JSON-RPC binding). Agents get the same read-only skills as 'k8g mcp':
scan, incidents, investigate, plan, query_incident_graph, search_runbooks
and describe_rule. No skill applies, approves or executes anything.

Agents discover the server through its public Agent Card at
/.well-known/agent-card.json, which advertises --public-url, and call
/a2a with "Authorization: Bearer <token>". Create the token with
'k8g a2a-token' and check a running server with 'k8g a2a-health'.

The server listens on loopback unless --allow-nonloopback-bind is set.
Then only authentication protects it, so serve TLS (--tls-cert-file,
optionally mutual TLS with --tls-client-ca-file) or put it behind a mesh
and a NetworkPolicy. Plain HTTP on such an address is refused unless you
declare that the mesh or a proxy encrypts the traffic, with
--allow-plaintext-listen (or serve.plaintextListen in --config). A push notification URL sent by an agent must be
https to a public address unless its host is in --push-allow-host.

As with 'k8g mcp', the endpoints, model, database and runbook folder are
fixed by flags at startup and the cluster scope comes from -n/-A. The
Elasticsearch, Jaeger and trace graph flags are accepted but not yet used
by A2A. Tasks live in memory and end when the server restarts.`,
		Example: `# Create a token and serve A2A on loopback for one namespace
k8g a2a-token --file ~/.config/k8g-tokens/a2a.token
k8g a2a-serve --token-file ~/.config/k8g-tokens/a2a.token -n shop \
  --public-url http://127.0.0.1:8097/a2a

# Check that the Agent Card answers
k8g a2a-health

# Serve other hosts over TLS
k8g a2a-serve --token-file ~/.config/k8g-tokens/a2a.token -n shop \
  --public-url https://k8g.example.com/a2a \
  --listen 0.0.0.0:8097 --allow-nonloopback-bind \
  --tls-cert-file tls.crt --tls-key-file tls.key`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if credential == "" {
				return fail(2, "a2a-serve requires explicit --token-file")
			}
			if publicURL == "" {
				return fail(2, "a2a-serve requires --public-url (the externally reachable /a2a URL this instance advertises in its Agent Card)")
			}
			tok, err := localapi.LoadToken(credential)
			if err != nil {
				return fail(2, err.Error())
			}
			timeout, _ := time.ParseDuration(cfg.Timeout)
			mcpOpts, closeStore, err := optFlags.build(cmd.Context(), logFor(cmd, "a2a"), mcp.Options{})
			if err != nil {
				return fail(2, err.Error())
			}
			defer closeStore()
			opts := a2a.Options{
				Token: tok, Timeout: timeout, Version: Version, PublicURL: publicURL, Collect: collect,
				Advisor: mcpOpts.Advisor, LokiClient: mcpOpts.LokiClient, PrometheusClient: mcpOpts.PrometheusClient, TempoClient: mcpOpts.TempoClient,
				LogLimit: mcpOpts.LogLimit, TraceLimit: mcpOpts.TraceLimit,
				IncidentStore: mcpOpts.IncidentStore, MaxPriorIncidentAge: mcpOpts.MaxPriorIncidentAge, ConcurrentIncidentWindow: mcpOpts.ConcurrentIncidentWindow,
				RunbookSearch: mcpOpts.RunbookSearch, Ranking: mcpOpts.Ranking, RankingScope: mcpOpts.RankingScope,
				PushDestinations: notify.Destinations{Hosts: pushAllowHosts},
			}
			var reviewers []func(context.Context, string) (string, error)
			if serviceAccountAuth {
				restCfg, namespace, err := connectForAuth()
				if err != nil {
					return fail(1, "cannot connect for --serviceaccount-auth: "+err.Error())
				}
				clientset, err := kubernetes.NewForConfig(restCfg)
				if err != nil {
					return fail(1, "cannot build Kubernetes client for --serviceaccount-auth: "+err.Error())
				}
				verifier, err := k8sauth.New(clientset, namespace)
				if err != nil {
					return fail(2, err.Error())
				}
				reviewers = append(reviewers, verifier.Verify)
			}
			oidcReviewer, err := oidcOpts.reviewer(logFor(cmd, "oidc"))
			if err != nil {
				return fail(2, err.Error())
			}
			if oidcReviewer != nil {
				reviewers = append(reviewers, oidcReviewer)
			}
			if len(reviewers) > 0 {
				opts.TokenReviewer = oidc.Chain(reviewers...)
			}
			log := logFor(cmd, "a2a")
			if err := plain.check(cmd, cfg, log, address, allowNonLoopback, tlsCertFile != "" || tlsKeyFile != ""); err != nil {
				return err
			}
			opts.Logger = log
			handler, err := a2a.New(opts)
			if err != nil {
				return fail(2, err.Error())
			}
			tlsConfig := servetls.Config{CertFile: tlsCertFile, KeyFile: tlsKeyFile, ClientCAFile: tlsClientCAFile}
			return runLogged(cmd, log, "a2a-serve", []logx.Field{logx.F("listen", address), logx.F("public url", publicURL), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("auth", authSummary("token-file", serviceAccountAuth, oidcOpts.issuerURL)), logx.F("tls", tlsSummary(tlsCertFile, tlsClientCAFile)), logx.F("push allowed hosts", orOff(strings.Join(pushAllowHosts, ", ")))}, func() error {
				if err := a2a.Serve(cmd.Context(), address, handler, allowNonLoopback, tlsConfig, func(a string) { log.Infof("A2A (Agent2Agent protocol) server listening on %s", a) }); err != nil {
					return fail(1, err.Error())
				}
				return nil
			})
		}}
	serve.Flags().StringVar(&credential, "token-file", "", "Token file from 'k8g a2a-token' (required)")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8097", usageListenOrNonLoop)
	serve.Flags().StringSliceVar(&pushAllowHosts, "push-allow-host", nil, "Host or IP that push URLs may reach over http or at a private address (repeatable)")
	serve.Flags().StringVar(&publicURL, "public-url", "", "URL of /a2a that agents should call, shown in the Agent Card (required)")
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow a non-loopback --listen; then only authentication protects the server")
	plain.register(serve, true)
	serve.Flags().BoolVar(&serviceAccountAuth, "serviceaccount-auth", false, usageServiceAccountAuth)
	serve.Flags().StringVar(&oidcOpts.issuerURL, "oidc-issuer-url", "", usageOIDCIssuer)
	serve.Flags().StringVar(&oidcOpts.audience, "oidc-audience", "", usageOIDCAudience)
	serve.Flags().StringVar(&tlsCertFile, "tls-cert-file", "", usageTLSCert)
	serve.Flags().StringVar(&tlsKeyFile, "tls-key-file", "", usageTLSKey)
	serve.Flags().StringVar(&tlsClientCAFile, "tls-client-ca-file", "", usageTLSClientCA)
	optFlags.register(serve)
	var healthAddress, healthTLSTrustFile, healthTLSServerName string
	health := &cobra.Command{Use: "a2a-health", Short: "Check the A2A server's public Agent Card endpoint is listening and answering",
		Long: `Check that a running 'k8g a2a-serve' answers: fetch its public Agent Card
(/.well-known/agent-card.json) and exit 0 if it is served.

The Agent Card is public, so no token is needed or sent. Nothing is printed
on success; exit code 3 means the server did not answer. The address must
be loopback, so run it on the same host or in the same Pod. For a server
started with --tls-cert-file, pass --tls-trust-file and --tls-server-name.`,
		Example: `# Check the A2A server on its default address
k8g a2a-health

# Check a server that serves TLS on another port
k8g a2a-health --address 127.0.0.1:9097 \
  --tls-trust-file ca.crt --tls-server-name k8g.example.com`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if err := a2a.Health(cmd.Context(), healthAddress, healthTLSTrustFile, healthTLSServerName); err != nil {
				return fail(3, "A2A health check failed: "+healthCause(err))
			}
			return nil
		}}
	health.Flags().StringVar(&healthAddress, "address", "127.0.0.1:8097", "Loopback IP and port of the running 'k8g a2a-serve'")
	health.Flags().StringVar(&healthTLSTrustFile, "tls-trust-file", "", usageHealthTLSTrust)
	health.Flags().StringVar(&healthTLSServerName, "tls-server-name", "", usageHealthTLSName)
	return []*cobra.Command{token, serve, health}
}
