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

	"github.com/luiscorreiaOps/K8G/internal/evidence"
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
	genCert := &cobra.Command{Use: "generate-cert", Short: "Create a new private CA and TLS certificate for the webhook", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if certDir == "" || service == "" || namespace == "" {
			return fail(2, "generate-cert requires --out-dir, --service and --namespace")
		}
		if err := guardianwebhook.GenerateCert(certDir, service, namespace); err != nil {
			return fail(1, "cannot generate certificate: "+err.Error())
		}
		_, err := fmt.Fprintf(out, "Created %s/{ca.crt,tls.crt,tls.key} for %s.%s.svc\n", certDir, service, namespace)
		return err
	}}
	genCert.Flags().StringVar(&certDir, "out-dir", "", "New folder (0700) for ca.crt, tls.crt and tls.key; must not exist yet; required")
	genCert.Flags().StringVar(&service, "service", "", "Name of the Service the API server reaches the webhook through; required")
	genCert.Flags().StringVar(&namespace, "namespace", "", "Namespace of that Service; required")
	var certFile, keyFile, address, modeFile, policyFile, policyCRDNamespace, policyCRDName, clientCAFile, statusTokenFile string
	var policyRefresh time.Duration
	var maxInFlight int
	serve := &cobra.Command{Use: "serve", Short: "Run the HTTPS admission webhook", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
			listener, err := httpserve.Listen(address)
			if err != nil {
				return fail(1, err.Error())
			}
			log.Infof("Scoped Guardian enforcement webhook listening on %s", address)
			if err := httpserve.Run(cmd.Context(), server, 5*time.Second, func() error { return server.ServeTLS(listener, "", "") }); err != nil {
				return fail(1, err.Error())
			}
			return nil
		})
	}}
	serve.Flags().StringVar(&certFile, "cert", "", "TLS certificate file (tls.crt from generate-cert), reloaded when it changes; required")
	serve.Flags().StringVar(&keyFile, "key", "", "TLS private key file (tls.key from generate-cert); required")
	serve.Flags().StringVar(&address, "listen", "0.0.0.0:8443", "Literal IP and port to listen on; must be reachable from the Kubernetes API server")
	serve.Flags().StringVar(&modeFile, "mode-file", "", "File holding enforce, shadow (log only) or disabled, read per request; else enforce")
	serve.Flags().StringVar(&policyFile, "policy-file", "", "Policy YAML file (at most 1 MiB); a bad or empty update keeps the last good policy")
	serve.Flags().StringVar(&policyCRDNamespace, "policy-crd-namespace", "", "Namespace of a GuardianPolicy object to use instead of --policy-file")
	serve.Flags().DurationVar(&policyRefresh, "policy-refresh-interval", 5*time.Second, "How long a loaded policy is reused before it is read again; 0 reads it per request")
	serve.Flags().IntVar(&maxInFlight, "max-in-flight", guardianwebhook.DefaultMaxInFlight, "Reviews evaluated at once; others wait 1s, then get 429 (each can use about 9 MiB)")
	serve.Flags().StringVar(&clientCAFile, "client-ca", "", "Accept reviews and /status only from clients with a certificate signed by this CA")
	serve.Flags().StringVar(&statusTokenFile, "status-token-file", "", "Token file (from 'k8g metrics-token') that GET /status requires as a bearer token")
	serve.Flags().StringVar(&policyCRDName, "policy-crd-name", "", "Name of that GuardianPolicy object; set together with --policy-crd-namespace")
	var policyValidateFile string
	policy := &cobra.Command{Use: "policy", Short: "Validate, test and show webhook policies"}
	policyValidate := &cobra.Command{Use: "validate", Short: "Check that a policy file is valid", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	policyValidate.Flags().StringVar(&policyValidateFile, "file", "", "Policy YAML file to check; required")
	policyShowDefault := &cobra.Command{Use: "show-default", Short: "Print the built-in default policy as YAML", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		raw, err := yaml.Marshal(guardianwebhook.DefaultPolicy())
		if err != nil {
			return fail(1, err.Error())
		}
		_, err = out.Write(raw)
		return err
	}}
	var policyTestFile, testGroup, testResource, testOperation, testNamespace, testName string
	policyTest := &cobra.Command{Use: "test", Short: "Show whether a policy allows one example request", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	policyTest.Flags().StringVar(&policyTestFile, "file", "", "Policy YAML file to test; without it the built-in default policy is used")
	policyTest.Flags().StringVar(&testGroup, "group", "", `API group of the request: "" for the core group, or e.g. "apps"`)
	policyTest.Flags().StringVar(&testResource, "resource", "", `Plural resource, e.g. "namespaces" or "deployments"; required`)
	policyTest.Flags().StringVar(&testOperation, "operation", "", "Operation: CREATE, UPDATE, DELETE or CONNECT; required")
	policyTest.Flags().StringVar(&testNamespace, "namespace", "", "Namespace of the request; leave empty for cluster-scoped resources")
	policyTest.Flags().StringVar(&testName, "name", "", "Name of the object in the request")
	policy.AddCommand(policyValidate, policyShowDefault, policyTest)
	var statusEndpoint, statusCAFile, statusClientTokenFile, statusCertFile, statusKeyFile string
	var statusInsecure bool
	status := &cobra.Command{Use: "status", Short: "Ask a running webhook for its mode and policy", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		enc := json.NewEncoder(evidence.JSONWriter(out))
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	}}
	status.Flags().StringVar(&statusEndpoint, "endpoint", "", "Webhook https:// address, e.g. https://k8g-guardian-webhook.k8g-system.svc:8443")
	status.Flags().StringVar(&statusCAFile, "ca", "", "CA that signed the webhook's TLS certificate, e.g. ca.crt from generate-cert")
	status.Flags().StringVar(&statusClientTokenFile, "token-file", "", "Token file matching the webhook's --status-token-file, sent as a bearer token")
	status.Flags().StringVar(&statusCertFile, "cert", "", "Client certificate signed by the webhook's --client-ca; use with --key")
	status.Flags().StringVar(&statusKeyFile, "key", "", "Private key for --cert")
	status.Flags().BoolVar(&statusInsecure, "insecure-skip-verify", false, "Skip TLS verification instead of using --ca; for one-off debugging only")
	root.Long = `Run a Kubernetes validating admission webhook that denies API requests
matching the rules of a policy you write, such as deleting a protected
namespace or Deployment. Unlike 'k8g guardian', which only reports risky
changes, this webhook blocks them.

A typical setup: create the TLS files with generate-cert, check the policy
with 'policy validate' and 'policy test', run serve in the cluster behind
a Service (the Helm chart can deploy it), then confirm it with status.

Rules come from a policy file or a GuardianPolicy object. Until one has
loaded, a built-in default protects only the k8g-action-lab namespace and
its scale-demo Deployment; 'policy show-default' prints it. A mode file
switches the webhook between enforce, shadow (log only) and disabled
without a restart.`
	root.Example = `# Check a policy file, then try one request against it
k8g guardian-webhook policy validate --file policy.yaml
k8g guardian-webhook policy test --file policy.yaml \
  --resource namespaces --operation DELETE --name shop

# Create TLS files for the webhook Service
k8g guardian-webhook generate-cert --out-dir ./webhook-tls \
  --service k8g-guardian-webhook --namespace k8g-system

# Ask the running webhook for its mode and policy
k8g guardian-webhook status --ca ./webhook-tls/ca.crt \
  --endpoint https://k8g-guardian-webhook.k8g-system.svc:8443 \
  --token-file ~/.k8g/status-token`
	genCert.Long = `Create a self-signed CA and a TLS certificate and key for the webhook
Service <service>.<namespace>.svc, in a new private folder: ca.crt,
tls.crt and tls.key. Use ca.crt as the caBundle of the
ValidatingWebhookConfiguration and give tls.crt and tls.key to serve.

The folder must not exist yet; existing files are never overwritten.`
	genCert.Example = `# Create TLS files for the k8g-guardian-webhook Service in k8g-system
k8g guardian-webhook generate-cert --out-dir ./webhook-tls \
  --service k8g-guardian-webhook --namespace k8g-system`
	serve.Long = `Serve the HTTPS endpoint the Kubernetes API server calls to admit or
deny requests. Each request is checked against the policy and denied when
a rule matches; every decision is logged.

Policy: give --policy-file, or name a GuardianPolicy object with
both --policy-crd-namespace and --policy-crd-name (not both sources; the
object needs in-cluster credentials allowed to get, list and watch it).
A policy that fails to load keeps the last good one; until one has
loaded, the built-in default applies.

Mode: the --mode-file, read on every request, holds enforce, shadow (log
would-be denials but allow) or disabled; a missing, empty or unreadable
file means enforce.

Security: without --client-ca any client that reaches the port can submit
reviews, and the log marks them as unauthenticated. The GET /status
endpoint is off unless --status-token-file or --client-ca is set. Raise
the --max-in-flight value only together with the memory limit.`
	serve.Example = `# Serve with TLS files from generate-cert and a policy file
k8g guardian-webhook serve --cert /tls/tls.crt --key /tls/tls.key \
  --policy-file /etc/k8g/policy.yaml

# Accept only the API server's client certificate; let ops read /status
k8g guardian-webhook serve --cert /tls/tls.crt --key /tls/tls.key \
  --client-ca /tls/apiserver-ca.crt --status-token-file /secrets/status-token

# Take rules from a GuardianPolicy object; switch modes with a mode file
k8g guardian-webhook serve --cert /tls/tls.crt --key /tls/tls.key \
  --policy-crd-namespace k8g-system --policy-crd-name default \
  --mode-file /etc/k8g/mode`
	policy.Long = `Work with guardian-webhook policies offline, before deploying them:
check a file is valid, see how it decides one request, or print the
built-in default policy. Nothing here talks to the cluster.`
	policy.Example = `# Check a policy file
k8g guardian-webhook policy validate --file policy.yaml

# Print the built-in default policy
k8g guardian-webhook policy show-default`
	policyValidate.Long = `Check that a policy file parses and that its rules are well formed. It
does not evaluate any request; use 'policy test' for that.`
	policyValidate.Example = `# Check a policy file
k8g guardian-webhook policy validate --file policy.yaml`
	policyShowDefault.Long = `Print the built-in default policy as YAML. serve enforces it while no
configured policy has loaded yet; it protects only the k8g-action-lab
namespace and its scale-demo Deployment from deletion. It is also a
starting point for your own policy file.`
	policyShowDefault.Example = `# Start a policy file from the built-in default
k8g guardian-webhook policy show-default > policy.yaml`
	policyTest.Long = `Build one example admission request from the flags, evaluate it against
a policy file (or the built-in default) and print ALLOWED, or DENIED with
the reason. It exits with code 4 when the request is denied, so it can be
used in CI to prove a policy blocks what it should.`
	policyTest.Example = `# Would deleting the shop namespace be denied?
k8g guardian-webhook policy test --file policy.yaml \
  --resource namespaces --operation DELETE --name shop

# Would deleting the checkout Deployment in shop be denied?
k8g guardian-webhook policy test --file policy.yaml --group apps \
  --resource deployments --operation DELETE --namespace shop --name checkout`
	status.Long = `Call GET /status on a running webhook and print its current mode and
policy as JSON. The webhook's serve must have a status token file or a
client CA set. Authenticate with the matching token file (--token-file)
or a client certificate (--cert and --key), and verify the webhook's TLS
certificate with --ca.`
	status.Example = `# Ask the webhook for its status using a token file
k8g guardian-webhook status --ca ./webhook-tls/ca.crt \
  --endpoint https://k8g-guardian-webhook.k8g-system.svc:8443 \
  --token-file ~/.k8g/status-token

# Same, with a client certificate signed by the webhook's --client-ca
k8g guardian-webhook status --ca ./webhook-tls/ca.crt \
  --endpoint https://k8g-guardian-webhook.k8g-system.svc:8443 \
  --cert ops.crt --key ops.key`
	root.AddCommand(genCert, serve, policy, status)
	return root
}
