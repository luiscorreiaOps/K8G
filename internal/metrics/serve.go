package metrics

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
)

// Health performs one authenticated GET /metrics and requires a 200.
// tlsTrustFile/tlsServerName are both empty by default (plain HTTP,
// unchanged); set both when Serve was given a non-zero servetls.Config
// -- see a2a.Health's identical rationale.
func Health(ctx context.Context, address, token, tlsTrustFile, tlsServerName string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("health target must be literal loopback")
	}
	scheme := "http"
	var tlsClientConfig *tls.Config
	if tlsTrustFile != "" {
		if tlsServerName == "" {
			return errors.New("tlsServerName is required alongside tlsTrustFile")
		}
		tlsClientConfig, err = servetls.TrustConfig(tlsTrustFile)
		if err != nil {
			return err
		}
		tlsClientConfig.ServerName = tlsServerName
		scheme = "https"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+address+"/metrics", nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: tlsClientConfig}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return errors.New("authenticated metrics health check failed")
	}
	return nil
}

type Options struct {
	Token   string
	Timeout time.Duration
	Collect func(context.Context) (domain.Bundle, error)
	Analyze func(domain.Bundle) domain.Report
	// TokenReviewer, if set, is an additional accepted credential alongside
	// the static Token above -- see internal/localapi.Options.TokenReviewer
	// for the full rationale (typically internal/k8sauth.Verifier.Verify).
	// Optional: nil preserves the exact prior static-token-only behavior.
	TokenReviewer func(ctx context.Context, token string) (string, error)
}

type Handler struct{ options Options }

func New(o Options) (*Handler, error) {
	if len(o.Token) != 64 || o.Timeout < time.Second || o.Timeout > 10*time.Minute || o.Collect == nil || o.Analyze == nil {
		return nil, errors.New("invalid metrics server configuration")
	}
	return &Handler{options: o}, nil
}

func (h *Handler) authenticate(r *http.Request) bool {
	expected := "Bearer " + h.options.Token
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(expected)) == 1 {
		return true
	}
	if h.options.TokenReviewer == nil {
		return false
	}
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	_, err := h.options.TokenReviewer(ctx, header[len(prefix):])
	return err == nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !h.authenticate(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	if len(r.URL.RawQuery) != 0 {
		http.Error(w, "query parameters are not supported", http.StatusBadRequest)
		return
	}
	if r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.options.Timeout)
	defer cancel()
	b, err := h.options.Collect(ctx)
	if err != nil {
		http.Error(w, "collection failed", http.StatusServiceUnavailable)
		return
	}
	report := h.options.Analyze(b)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(Render(report)))
}

// Serve binds a literal loopback address by default, matching the local
// API's enforcement pattern -- the only way to reach it is then a
// port-forward or a process sharing the same network namespace (e.g. a
// service mesh sidecar proxying inbound Service traffic to this exact
// loopback port, which is the supported way to make this reachable through
// a Kubernetes Service without weakening this check). allowNonLoopback is a
// deliberate, explicit opt-out for operators who accept that trade-off
// another way (their own NetworkPolicy, a trusted cluster network): it does
// not relax authentication, rate limiting or any other check in this
// package. One request is handled at a time by net/http's own
// per-connection goroutine; a slow scrape only blocks concurrent scrapers of
// this one process, not the cluster.
// tlsConfig is the zero value by default (plain HTTP, unchanged); set it
// to terminate TLS directly instead of relying on a mesh sidecar -- see
// internal/servetls's package doc for how the two relate.
func Serve(ctx context.Context, address string, h *Handler, allowNonLoopback bool, tlsConfig servetls.Config, ready func(string)) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("listen address must include a literal IP and port")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("listen address must include a literal IP and port")
	}
	if !allowNonLoopback && !ip.IsLoopback() {
		return errors.New("metrics server may bind only to a literal loopback IP unless --allow-nonloopback-bind is explicitly set")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: h.options.Timeout + 2*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			server.Shutdown(shutdown)
		case <-done:
		}
	}()
	if ready != nil {
		ready(listener.Addr().String())
	}
	err = tlsConfig.Serve(server, listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
