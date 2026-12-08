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
)

func guardianWebhookCommand(out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "guardian-webhook", Short: "Scoped ENFORCEMENT-layer admission webhook: denies deleting only k8g-action-lab or its scale-demo Deployment"}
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
	var certFile, keyFile, address, modeFile string
	serve := &cobra.Command{Use: "serve", Short: "Serve the HTTPS AdmissionReview endpoint", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if certFile == "" || keyFile == "" {
			return fail(2, "serve requires --cert and --key")
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil || net.ParseIP(host) == nil {
			return fail(2, "listen address must include a literal IP and port")
		}
		handler := &guardianwebhook.Handler{ModeFile: modeFile, Log: errOut}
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
	root.AddCommand(genCert, serve)
	return root
}
