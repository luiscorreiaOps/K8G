package metrics

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
)

// defaultRefreshInterval is used whenever Options.RefreshInterval is left
// at its zero value -- a sensible default close to a typical Prometheus
// scrape_interval, so an operator who does not think about this knob at
// all still gets a bounded, non-trivial cache lifetime rather than an
// accidental synchronous collection on every single scrape.
const defaultRefreshInterval = 15 * time.Second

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
	// RefreshInterval bounds how old a cached render may get before a
	// scrape request triggers a background refresh instead of serving the
	// cache as-is. Zero defaults to defaultRefreshInterval. A scrape never
	// blocks on cluster collection once the cache is warm: a stale cache is
	// served immediately while a single background refresh (never more
	// than one concurrently) brings it up to date for the next scrape.
	RefreshInterval time.Duration
}

type Handler struct {
	options         Options
	refreshInterval time.Duration

	// cacheMu guards cached/cachedAt. collectMu serializes the actual
	// Collect+Analyze+Render work so concurrent requests arriving while
	// the cache is cold or being refreshed coalesce into one collection
	// instead of each starting their own.
	cacheMu  sync.RWMutex
	cached   []byte
	cachedAt time.Time

	collectMu  sync.Mutex
	refreshing int32
}

func New(o Options) (*Handler, error) {
	if len(o.Token) != 64 || o.Timeout < time.Second || o.Timeout > 10*time.Minute || o.Collect == nil || o.Analyze == nil {
		return nil, errors.New("invalid metrics server configuration")
	}
	refreshInterval := o.RefreshInterval
	if refreshInterval == 0 {
		refreshInterval = defaultRefreshInterval
	}
	if refreshInterval < 100*time.Millisecond || refreshInterval > 10*time.Minute {
		return nil, errors.New("invalid metrics server configuration")
	}
	return &Handler{options: o, refreshInterval: refreshInterval}, nil
}

// collectAndCache runs Collect+Analyze+Render and stores the result as the
// new cache, unless another caller already refreshed it recently enough
// (within refreshInterval) while this one was waiting on collectMu -- that
// coalesces concurrent cold-start or simultaneously-triggered-refresh
// requests into a single underlying collection. On a Collect error the
// cache is left exactly as it was (a previously-successful cache keeps
// serving stale data rather than being wiped by a transient failure).
func (h *Handler) collectAndCache(ctx context.Context) ([]byte, error) {
	h.collectMu.Lock()
	defer h.collectMu.Unlock()
	h.cacheMu.RLock()
	cached, fresh := h.cached, h.cached != nil && time.Since(h.cachedAt) < h.refreshInterval
	h.cacheMu.RUnlock()
	if fresh {
		return cached, nil
	}
	b, err := h.options.Collect(ctx)
	if err != nil {
		return nil, err
	}
	body := []byte(Render(h.options.Analyze(b)))
	h.cacheMu.Lock()
	h.cached, h.cachedAt = body, time.Now()
	h.cacheMu.Unlock()
	return body, nil
}

// triggerBackgroundRefresh starts at most one background collectAndCache
// at a time; a scrape that finds the cache already being refreshed just
// serves the still-cached (stale) body and does not pile up another
// goroutine behind collectMu.
func (h *Handler) triggerBackgroundRefresh() {
	if !atomic.CompareAndSwapInt32(&h.refreshing, 0, 1) {
		return
	}
	go func() {
		defer atomic.StoreInt32(&h.refreshing, 0)
		ctx, cancel := context.WithTimeout(context.Background(), h.options.Timeout)
		defer cancel()
		_, _ = h.collectAndCache(ctx)
	}()
}

// bodyForRequest serves the warm cache immediately (kicking off a
// background refresh first if it is stale), or -- only when there is no
// cache at all yet, i.e. the very first request this process ever
// handles -- collects synchronously, since there is nothing else to serve.
func (h *Handler) bodyForRequest(ctx context.Context) ([]byte, error) {
	h.cacheMu.RLock()
	cached, age := h.cached, time.Since(h.cachedAt)
	h.cacheMu.RUnlock()
	if cached == nil {
		return h.collectAndCache(ctx)
	}
	if age >= h.refreshInterval {
		h.triggerBackgroundRefresh()
	}
	return cached, nil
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
	body, err := h.bodyForRequest(ctx)
	if err != nil {
		http.Error(w, "collection failed", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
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
// package. A scrape is served from Handler's own cached render once warm
// (see bodyForRequest/collectAndCache): only the very first request this
// process ever handles, or a request arriving while the cache is cold
// after a prior collection failure, actually waits on a synchronous
// cluster collection -- every other scrape gets an immediate response
// while at most one background refresh keeps the cache current.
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
