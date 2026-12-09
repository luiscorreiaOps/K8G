package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
	"github.com/spf13/cobra"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
	var certFile, keyFile, address, modeFile, policyFile string
	serve := &cobra.Command{Use: "serve", Short: "Serve the HTTPS AdmissionReview endpoint", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if certFile == "" || keyFile == "" {
			return fail(2, "serve requires --cert and --key")
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil || net.ParseIP(host) == nil {
			return fail(2, "listen address must include a literal IP and port")
		}
		handler := &guardianwebhook.Handler{ModeFile: modeFile, PolicyFile: policyFile, Log: errOut}
		server := &http.Server{Addr: address, Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-cmd.Context().Done():
				shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = server.Shutdown(shutdown)
			case <-done:
			}
		}()
		fmt.Fprintln(errOut, "Scoped Guardian enforcement webhook listening on", address)
		if err := server.ListenAndServeTLS(certFile, keyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fail(1, err.Error())
		}
		return nil
	}}
	serve.Flags().StringVar(&certFile, "cert", "", "TLS certificate file")
	serve.Flags().StringVar(&keyFile, "key", "", "TLS private key file")
	serve.Flags().StringVar(&address, "listen", "0.0.0.0:8443", "Literal IP and port (must be reachable from the Kubernetes API server)")
	serve.Flags().StringVar(&modeFile, "mode-file", "", "Optional file re-read on every request: 'enforce' (default when empty/missing/unreadable), 'shadow' (log would-be-denials but always allow), or 'disabled' (kill switch, always allow)")
	serve.Flags().StringVar(&policyFile, "policy-file", "", "Optional declarative policy YAML, re-read on every request; empty, missing or invalid falls back to the built-in default policy (protects only k8g-action-lab and its scale-demo Deployment)")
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
	policyShowDefault := &cobra.Command{Use: "show-default", Short: "Print the built-in default policy as YAML (used when --policy-file is empty, missing or invalid)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	root.AddCommand(genCert, serve, policy)
	return root
}
