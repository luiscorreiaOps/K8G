package cli

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
	"github.com/luiscorreiaOps/K8G/internal/httpserve"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	guardianv1alpha1 "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	"github.com/spf13/cobra"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

func guardianWebhookCommand(out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "guardian-webhook", Short: "ENFORCEMENT-layer admission webhook: denies requests matching a declarative --policy-file (defaults to protecting only k8g-action-lab and its scale-demo Deployment)"}
	var certDir, service, namespace string
	genCert := &cobra.Command{Use: "generate-cert", Short: "Create a NEW private self-signed CA/leaf cert for the webhook Service, never overwritten", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if certDir == "" || service == "" || namespace == "" {
			return fail(2, "generate-cert requires --out-dir, --service and --namespace")
		}
		if err := guardianwebhook.GenerateCert(certDir, service, namespace); err != nil {
			return fail(1, "cannot generate certificate: "+err.Error())
		}
		_, err := fmt.Fprintf(out, "Created %s/{ca.crt,tls.crt,tls.key} for %s.%s.svc\n", certDir, service, namespace)
		return err
	}}
	genCert.Flags().StringVar(&certDir, "out-dir", "", "New directory for ca.crt/tls.crt/tls.key (0700), never reused")
	genCert.Flags().StringVar(&service, "service", "", "Kubernetes Service name the webhook will be reached as")
	genCert.Flags().StringVar(&namespace, "namespace", "", "Namespace the webhook Service runs in")
	var certFile, keyFile, address, modeFile, policyFile, policyCRDNamespace, policyCRDName, clientCAFile, statusTokenFile string
	var policyRefresh time.Duration
	var maxInFlight int
	serve := &cobra.Command{Use: "serve", Short: "Serve the HTTPS AdmissionReview endpoint", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if certFile == "" || keyFile == "" {
			return fail(2, "serve requires --cert and --key")
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil || net.ParseIP(host) == nil {
			return fail(2, "listen address must include a literal IP and port")
		}
		if maxInFlight < 1 {
			return fail(2, "--max-in-flight must be at least 1")
		}
		if (policyCRDNamespace == "") != (policyCRDName == "") {
			return fail(2, "--policy-crd-namespace and --policy-crd-name must be set together")
		}
		crdConfigured := policyCRDNamespace != ""
		if crdConfigured && policyFile != "" {
			return fail(2, "--policy-file and --policy-crd-namespace/--policy-crd-name are mutually exclusive policy sources")
		}
		var statusToken string
		if statusTokenFile != "" {
			tok, err := localapi.LoadToken(statusTokenFile)
			if err != nil {
				return fail(2, "cannot read --status-token-file: "+err.Error())
			}
			statusToken = tok
		}
		handler := &guardianwebhook.Handler{ModeFile: modeFile, PolicyFile: policyFile, PolicyCRDNamespace: policyCRDNamespace, PolicyCRDName: policyCRDName, PolicyRefresh: policyRefresh, MaxInFlight: maxInFlight, Log: errOut, Logger: logFor(cmd, "guardian-webhook"), RequireClientCert: clientCAFile != "", StatusToken: statusToken}
		if crdConfigured {
			scheme := runtime.NewScheme()
			if err := guardianv1alpha1.AddToScheme(scheme); err != nil {
				return fail(1, "cannot register GuardianPolicy scheme: "+err.Error())
			}
			cfg, err := ctrl.GetConfig()
			if err != nil {
				return fail(1, "cannot load in-cluster Kubernetes config for --policy-crd-namespace/--policy-crd-name: "+err.Error())
			}
			cl, err := client.New(cfg, client.Options{Scheme: scheme})
			if err != nil {
				return fail(1, "cannot build GuardianPolicy client: "+err.Error())
			}
			handler.PolicyCRDClient = cl
		}
		reloader := &guardianwebhook.CertReloader{CertFile: certFile, KeyFile: keyFile}
		if _, err := reloader.GetCertificate(nil); err != nil {
			return fail(1, "cannot load TLS certificate: "+err.Error())
		}
		tlsConfig, err := guardianwebhook.ServerTLSConfig(reloader, clientCAFile)
		if err != nil {
			return fail(2, "cannot load --client-ca: "+err.Error())
		}
		log := handler.Logger
		// ReadHeaderTimeout bounds a client that trickles its headers; the
		// handler bounds the body separately, before taking an in-flight
		// slot. ReadTimeout stays a backstop above both.
		server := &http.Server{Addr: address, Handler: logx.AccessLog(log, handler), ErrorLog: logx.ServerErrorLog(log), TLSConfig: tlsConfig, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
		clientAuth := "none: any client can submit AdmissionReviews (the decision log marks them clientAuthenticated=false)"
		if clientCAFile != "" {
			clientAuth = "client certificate verified against " + clientCAFile
		}
		statusAuth := "disabled (no --status-token-file or --client-ca)"
		switch {
		case statusTokenFile != "" && clientCAFile != "":
			statusAuth = "token file or verified client certificate"
		case statusTokenFile != "":
			statusAuth = "token file"
		case clientCAFile != "":
			statusAuth = "verified client certificate"
		}
		policySource := "built-in default (k8g-action-lab only)"
		switch {
		case policyFile != "":
			policySource = "file " + policyFile
		case crdConfigured:
			policySource = "GuardianPolicy " + policyCRDNamespace + "/" + policyCRDName
		}
		return runLogged(cmd, log, "guardian-webhook serve", []logx.Field{logx.F("listen", address), logx.F("mode file", orOff(modeFile)), logx.F("policy", policySource), logx.F("policy refresh", policyRefresh), logx.F("max in flight", maxInFlight), logx.F("client auth", clientAuth), logx.F("status", statusAuth)}, func() error {
			if handler.PolicyFile != "" || handler.PolicyCRDClient != nil {
				if !handler.Ready(cmd.Context()) {
					log.Warnf("the configured policy did not load at startup; /readyz reports not ready until it does")
				}
			}
			log.Infof("Scoped Guardian enforcement webhook listening on %s", address)
			if err := httpserve.Run(cmd.Context(), server, 5*time.Second, func() error { return server.ListenAndServeTLS("", "") }); err != nil {
				return fail(1, err.Error())
			}
			return nil
		})
	}}
	serve.Flags().StringVar(&certFile, "cert", "", "TLS certificate file")
	serve.Flags().StringVar(&keyFile, "key", "", "TLS private key file")
	serve.Flags().StringVar(&address, "listen", "0.0.0.0:8443", "Literal IP and port (must be reachable from the Kubernetes API server)")
	serve.Flags().StringVar(&modeFile, "mode-file", "", "Optional file re-read on every request: 'enforce' (default when empty/missing/unreadable), 'shadow' (log would-be-denials but always allow), or 'disabled' (kill switch, always allow)")
	serve.Flags().StringVar(&policyFile, "policy-file", "", "Optional declarative policy YAML (at most 1 MiB), re-read every --policy-refresh-interval; a file that is missing, empty, has no rules (without allowEmpty: true) or is invalid keeps the last good policy, or the built-in default (protects only k8g-action-lab and its scale-demo Deployment) if none ever loaded. Mutually exclusive with --policy-crd-namespace/--policy-crd-name")
	serve.Flags().StringVar(&policyCRDNamespace, "policy-crd-namespace", "", "Alternative to --policy-file: namespace of a GuardianPolicy object re-read on every request (requires --policy-crd-name, and in-cluster credentials with get/list/watch on that one object)")
	serve.Flags().DurationVar(&policyRefresh, "policy-refresh-interval", 5*time.Second, "Reuse the last --policy-file/GuardianPolicy read for this long instead of reading it on every request (0 reads on every request)")
	serve.Flags().IntVar(&maxInFlight, "max-in-flight", guardianwebhook.DefaultMaxInFlight, "AdmissionReviews read and evaluated at once; a review that finds every slot busy for 1s gets 429 and the API server applies the webhook's failurePolicy. Each one can buffer about 9 MiB in the worst case, so raise it together with the memory limit")
	serve.Flags().StringVar(&clientCAFile, "client-ca", "", "Optional CA file: accept AdmissionReviews only from clients presenting a certificate it signed (configure the API server's WebhookAdmission kubeConfigFile to present one); such clients may also read /status. Without it any client that reaches the port can submit reviews, and the decision log marks them clientAuthenticated=false")
	serve.Flags().StringVar(&statusTokenFile, "status-token-file", "", "Optional K8G token file (create one with 'k8g metrics-token --file'): GET /status then requires 'Authorization: Bearer <token>'. /status is disabled unless this or --client-ca is set")
	serve.Flags().StringVar(&policyCRDName, "policy-crd-name", "", "Alternative to --policy-file: name of the GuardianPolicy object to enforce (requires --policy-crd-namespace)")
	var policyValidateFile string
	policy := &cobra.Command{Use: "policy", Short: "Inspect and validate declarative Guardian webhook policies"}
	policyValidate := &cobra.Command{Use: "validate", Short: "Statically validate a policy file's schema; does not enforce anything", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if policyValidateFile == "" {
			return fail(2, "policy validate requires --file")
		}
		p, err := guardianwebhook.LoadPolicy(policyValidateFile)
		if err != nil {
			return fail(3, "invalid policy: "+err.Error())
		}
		_, err = fmt.Fprintf(out, "OK: policy %q is valid (%d rule(s))\n", p.Version, len(p.Rules))
		return err
	}}
	policyValidate.Flags().StringVar(&policyValidateFile, "file", "", "Policy YAML file")
	policyShowDefault := &cobra.Command{Use: "show-default", Short: "Print the built-in default policy as YAML (enforced while a configured --policy-file has never loaded)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		raw, err := yaml.Marshal(guardianwebhook.DefaultPolicy())
		if err != nil {
			return fail(1, err.Error())
		}
		_, err = out.Write(raw)
		return err
	}}
	var policyTestFile, testGroup, testResource, testOperation, testNamespace, testName string
	policyTest := &cobra.Command{Use: "test", Short: "Evaluate one synthetic AdmissionRequest against a policy file (or the built-in default) and print the resulting decision", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		p := guardianwebhook.DefaultPolicy()
		if policyTestFile != "" {
			loaded, err := guardianwebhook.LoadPolicy(policyTestFile)
			if err != nil {
				return fail(3, "invalid policy: "+err.Error())
			}
			p = loaded
		}
		if testResource == "" || testOperation == "" {
			return fail(2, "policy test requires --resource and --operation")
		}
		req := &admissionv1.AdmissionRequest{
			Operation: admissionv1.Operation(testOperation),
			Namespace: testNamespace,
			Name:      testName,
			Resource:  metav1.GroupVersionResource{Group: testGroup, Resource: testResource},
		}
		resp := guardianwebhook.EvaluatePolicy(req, p)
		if resp.Allowed {
			_, err := fmt.Fprintln(out, "ALLOWED")
			return err
		}
		_, err := fmt.Fprintf(out, "DENIED: %s\n", resp.Result.Message)
		if err != nil {
			return err
		}
		return fail(4, "policy denies this synthetic request")
	}}
	policyTest.Flags().StringVar(&policyTestFile, "file", "", "Policy YAML file; omit to test against the built-in default policy")
	policyTest.Flags().StringVar(&testGroup, "group", "", `API group, e.g. "" (core) or "apps"`)
	policyTest.Flags().StringVar(&testResource, "resource", "", `Plural resource, e.g. "namespaces" or "deployments"`)
	policyTest.Flags().StringVar(&testOperation, "operation", "", "CREATE, UPDATE, DELETE or CONNECT")
	policyTest.Flags().StringVar(&testNamespace, "namespace", "", "Request namespace (empty for a cluster-scoped resource)")
	policyTest.Flags().StringVar(&testName, "name", "", "Request object name")
	policy.AddCommand(policyValidate, policyShowDefault, policyTest)
	var statusEndpoint, statusCAFile, statusClientTokenFile, statusCertFile, statusKeyFile string
	var statusInsecure bool
	status := &cobra.Command{Use: "status", Short: "Query a LIVE deployed webhook's GET /status for its current mode and policy (requires 'serve' to be running)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if statusEndpoint == "" {
			return fail(2, "status requires --endpoint, e.g. https://k8g-guardian-webhook.k8g-action-lab.svc:8443")
		}
		u, err := url.Parse(statusEndpoint)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fail(2, "--endpoint must be an https:// URL")
		}
		tlsConfig := &tls.Config{}
		if statusCAFile != "" {
			raw, err := os.ReadFile(statusCAFile)
			if err != nil {
				return fail(1, "cannot read --ca: "+err.Error())
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(raw) {
				return fail(2, "--ca does not contain a valid PEM certificate")
			}
			tlsConfig.RootCAs = pool
		} else if statusInsecure {
			tlsConfig.InsecureSkipVerify = true // #nosec G402 -- only with the explicit --insecure-skip-verify flag
		} else {
			return fail(2, "status requires --ca <file> (preferred) or the explicit --insecure-skip-verify escape hatch")
		}
		if (statusCertFile == "") != (statusKeyFile == "") {
			return fail(2, "--cert and --key must be set together")
		}
		if statusClientTokenFile == "" && statusCertFile == "" {
			return fail(2, "status requires --token-file (the webhook's --status-token-file) or --cert/--key (a client certificate signed by the webhook's --client-ca)")
		}
		var token string
		if statusClientTokenFile != "" {
			if token, err = localapi.LoadToken(statusClientTokenFile); err != nil {
				return fail(2, "cannot read --token-file: "+err.Error())
			}
		}
		if statusCertFile != "" {
			cert, err := tls.LoadX509KeyPair(statusCertFile, statusKeyFile)
			if err != nil {
				return fail(2, "cannot load --cert/--key: "+err.Error())
			}
			tlsConfig.Certificates = []tls.Certificate{cert}
		}
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig}}
		req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, strings.TrimRight(statusEndpoint, "/")+"/status", nil)
		if err != nil {
			return fail(2, "invalid --endpoint")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return fail(1, "cannot reach webhook: "+err.Error())
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden {
			return fail(1, "webhook refused /status (403): pass the token file the webhook was started with (--status-token-file) as --token-file, or a client certificate signed by its --client-ca as --cert/--key")
		}
		if resp.StatusCode != http.StatusOK {
			return fail(1, fmt.Sprintf("webhook returned status %d", resp.StatusCode))
		}
		var s guardianwebhook.Status
		if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&s); err != nil {
			return fail(1, "invalid status response: "+err.Error())
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	}}
	status.Flags().StringVar(&statusEndpoint, "endpoint", "", "Webhook's https:// origin, e.g. https://k8g-guardian-webhook.k8g-action-lab.svc:8443")
	status.Flags().StringVar(&statusCAFile, "ca", "", "CA certificate file to verify the webhook's TLS cert (e.g. the ca.crt from 'generate-cert')")
	status.Flags().StringVar(&statusClientTokenFile, "token-file", "", "K8G token file matching the webhook's --status-token-file; sent as a bearer token")
	status.Flags().StringVar(&statusCertFile, "cert", "", "Client certificate signed by the webhook's --client-ca (with --key); may be combined with --token-file")
	status.Flags().StringVar(&statusKeyFile, "key", "", "Private key for --cert")
	status.Flags().BoolVar(&statusInsecure, "insecure-skip-verify", false, "Skip TLS verification instead of supplying --ca; only for ad hoc diagnostics")
	root.AddCommand(genCert, serve, policy, status)
	return root
}
