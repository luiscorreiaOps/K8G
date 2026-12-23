package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/k8sauth"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/metrics"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
	"github.com/spf13/cobra"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func analyzeWithIncidents(b domain.Bundle) domain.Report {
	r := analyzers.Analyze(b)
	r.Incidents = incidents.Group(r)
	return r
}

func metricsCommands(out, errOut io.Writer, cfg *config.Config, collect func(context.Context) (domain.Bundle, error), connectForAuth func() (*rest.Config, string, error)) []*cobra.Command {
	var tokenPath string
	token := &cobra.Command{Use: "metrics-token", Short: "Create a new private metrics endpoint token file (plus a raw sibling for ServiceMonitor bearerTokenSecret) without printing the token", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if tokenPath == "" {
			return fail(2, "metrics-token requires --file")
		}
		if err := localapi.GenerateTokenRaw(tokenPath); err != nil {
			return fail(1, "cannot create token file: "+err.Error())
		}
		_, err := fmt.Fprintf(out, "Created private metrics token files %q and %q\n", tokenPath, tokenPath+".raw")
		return err
	}}
	token.Flags().StringVar(&tokenPath, "file", "", "New token JSON file (0600), never overwritten; a \"<file>.raw\" sibling is also created")
	var credential, address string
	var allowNonLoopback, serviceAccountAuth bool
	var tlsCertFile, tlsKeyFile, tlsClientCAFile string
	var refreshInterval time.Duration
	serve := &cobra.Command{Use: "metrics-serve", Short: "Serve authenticated Prometheus-format /metrics on loopback", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if credential == "" {
			return fail(2, "metrics-serve requires explicit --token-file")
		}
		tok, err := localapi.LoadToken(credential)
		if err != nil {
			return fail(2, err.Error())
		}
		timeout, _ := time.ParseDuration(cfg.Timeout)
		opts := metrics.Options{Token: tok, Timeout: timeout, Collect: collect, Analyze: analyzeWithIncidents, RefreshInterval: refreshInterval, Version: Version}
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
			opts.TokenReviewer = verifier.Verify
		}
		log := logFor(cmd, "metrics")
		opts.Logger = log
		handler, err := metrics.New(opts)
		if err != nil {
			return fail(2, err.Error())
		}
		tlsConfig := servetls.Config{CertFile: tlsCertFile, KeyFile: tlsKeyFile, ClientCAFile: tlsClientCAFile}
		return runLogged(cmd, log, "metrics-serve", []logx.Field{logx.F("listen", address), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("refresh interval", refreshInterval), logx.F("auth", authSummary("token-file", serviceAccountAuth, "")), logx.F("tls", tlsSummary(tlsCertFile, tlsClientCAFile))}, func() error {
			if err := metrics.Serve(cmd.Context(), address, handler, allowNonLoopback, tlsConfig, func(a string) { log.Infof("Authenticated Prometheus metrics listening on %s", a) }); err != nil {
				return fail(1, err.Error())
			}
			return nil
		})
	}}
	serve.Flags().StringVar(&credential, "token-file", "", "Private metrics token file")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8098", "Literal IP and port (loopback unless --allow-nonloopback-bind)")
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow binding a non-loopback address; only the auth/rate-limit checks protect it then, not unreachability -- use with a service mesh sidecar or your own NetworkPolicy")
	serve.Flags().BoolVar(&serviceAccountAuth, "serviceaccount-auth", false, "Also accept any bearer token that is both a real, currently-valid Kubernetes identity (TokenReview) AND independently authorized to read Pods in this process's own namespace (SubjectAccessReview), instead of only this process's static --token-file secret")
	serve.Flags().StringVar(&tlsCertFile, "tls-cert-file", "", "Terminate TLS directly with this certificate (PEM) instead of plain HTTP -- a third option alongside a mesh sidecar's own mTLS or accepting plaintext; requires --tls-key-file")
	serve.Flags().StringVar(&tlsKeyFile, "tls-key-file", "", "Private key (PEM) for --tls-cert-file")
	serve.Flags().StringVar(&tlsClientCAFile, "tls-client-ca-file", "", "Optional: require and verify a client certificate signed by this CA (mutual TLS, e.g. a Prometheus with a client cert) -- requires --tls-cert-file/--tls-key-file")
	serve.Flags().DurationVar(&refreshInterval, "refresh-interval", 0, "How old a cached render may get before a scrape triggers a background refresh instead of collecting the cluster synchronously; 0 defaults to 15s. A scrape is never blocked on cluster collection once the cache is warm")
	var healthToken, healthAddress, healthTLSTrustFile, healthTLSServerName string
	health := &cobra.Command{Use: "metrics-health", Short: "Check the authenticated loopback metrics endpoint without printing credentials", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if healthToken == "" {
			return fail(2, "metrics-health requires --token-file")
		}
		tok, err := localapi.LoadToken(healthToken)
		if err != nil {
			return fail(2, err.Error())
		}
		if err = metrics.Health(cmd.Context(), healthAddress, tok, healthTLSTrustFile, healthTLSServerName); err != nil {
			return fail(3, "metrics health check failed")
		}
		return nil
	}}
	health.Flags().StringVar(&healthToken, "token-file", "", "Private metrics token file")
	health.Flags().StringVar(&healthAddress, "address", "127.0.0.1:8098", "Literal loopback metrics address")
	health.Flags().StringVar(&healthTLSTrustFile, "tls-trust-file", "", "Set alongside --tls-server-name when metrics-serve was given --tls-cert-file: the CA/certificate (PEM) to trust")
	health.Flags().StringVar(&healthTLSServerName, "tls-server-name", "", "DNS name the server's TLS certificate was issued for (required alongside --tls-trust-file)")
	return []*cobra.Command{token, serve, health}
}
