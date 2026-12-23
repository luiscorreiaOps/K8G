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
	token := &cobra.Command{Use: "a2a-token", Short: "Create a new private A2A endpoint token file without printing the token", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if tokenPath == "" {
			return fail(2, "a2a-token requires --file")
		}
		if err := localapi.GenerateToken(tokenPath); err != nil {
			return fail(1, "cannot create token file: "+err.Error())
		}
		_, err := fmt.Fprintf(out, "Created private A2A token file %q\n", tokenPath)
		return err
	}}
	token.Flags().StringVar(&tokenPath, "file", "", "New token JSON file (0600), never overwritten")
	var credential, address, publicURL string
	var pushAllowHosts []string
	var allowNonLoopback, serviceAccountAuth bool
	var tlsCertFile, tlsKeyFile, tlsClientCAFile string
	var oidcOpts oidcFlags
	optFlags := &mcpOptionsFlags{}
	serve := &cobra.Command{Use: "a2a-serve", Short: "Serve read-only diagnostics (scan, incidents, investigate, plan, query_incident_graph, search_runbooks, describe_rule) over the Agent2Agent (A2A) protocol v1.0 JSON-RPC binding; no execution/approval capability exists", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		mcpOpts, closeStore, err := optFlags.build(logFor(cmd, "a2a"), mcp.Options{})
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
	serve.Flags().StringVar(&credential, "token-file", "", "Private A2A token file")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8097", "Literal IP and port (loopback unless --allow-nonloopback-bind)")
	serve.Flags().StringSliceVar(&pushAllowHosts, "push-allow-host", nil, "Host name or literal IP that push notification URLs may target over plain http or at an internal address (repeatable); any other push URL must be https to a public address")
	serve.Flags().StringVar(&publicURL, "public-url", "", "Externally reachable /a2a URL advertised in this server's Agent Card (e.g. https://k8g.example.com/a2a)")
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow binding a non-loopback address; only the auth/rate-limit checks protect it then, not unreachability")
	serve.Flags().BoolVar(&serviceAccountAuth, "serviceaccount-auth", false, "Also accept any bearer token that is both a real, currently-valid Kubernetes identity (TokenReview) AND independently authorized to read Pods in this process's own namespace (SubjectAccessReview), instead of only this process's static --token-file secret")
	serve.Flags().StringVar(&oidcOpts.issuerURL, "oidc-issuer-url", "", "Also accept any bearer token that is a valid OIDC identity token from this issuer (enables real OIDC verification alongside --token-file/--serviceaccount-auth)")
	serve.Flags().StringVar(&oidcOpts.audience, "oidc-audience", "", "Required token audience when --oidc-issuer-url is set")
	serve.Flags().StringVar(&tlsCertFile, "tls-cert-file", "", "Terminate TLS directly with this certificate (PEM) instead of plain HTTP -- a third option alongside a mesh sidecar's own mTLS or accepting plaintext; requires --tls-key-file")
	serve.Flags().StringVar(&tlsKeyFile, "tls-key-file", "", "Private key (PEM) for --tls-cert-file")
	serve.Flags().StringVar(&tlsClientCAFile, "tls-client-ca-file", "", "Optional: require and verify a client certificate signed by this CA (mutual TLS) -- requires --tls-cert-file/--tls-key-file")
	optFlags.register(serve)
	var healthAddress, healthTLSTrustFile, healthTLSServerName string
	health := &cobra.Command{Use: "a2a-health", Short: "Check the A2A server's public Agent Card endpoint is listening and answering", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := a2a.Health(cmd.Context(), healthAddress, healthTLSTrustFile, healthTLSServerName); err != nil {
			return fail(3, "A2A health check failed")
		}
		return nil
	}}
	health.Flags().StringVar(&healthAddress, "address", "127.0.0.1:8097", "Literal loopback A2A address")
	health.Flags().StringVar(&healthTLSTrustFile, "tls-trust-file", "", "Set alongside --tls-server-name when a2a-serve was given --tls-cert-file: the CA/certificate (PEM) to trust")
	health.Flags().StringVar(&healthTLSServerName, "tls-server-name", "", "DNS name the server's TLS certificate was issued for (required alongside --tls-trust-file)")
	return []*cobra.Command{token, serve, health}
}
