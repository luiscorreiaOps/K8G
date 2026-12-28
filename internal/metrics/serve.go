package metrics

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/httpserve"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/reviewbudget"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
)

// defaultRefreshInterval applies when Options.RefreshInterval is zero; it
// is close to a typical Prometheus scrape_interval.
const defaultRefreshInterval = 15 * time.Second

// Health performs one authenticated GET /metrics on a loopback address and
// requires a 200. When Serve uses TLS, pass tlsTrustFile and tlsServerName
// (a DNS name on the server's certificate).
func Health(ctx context.Context, address, token, tlsTrustFile, tlsServerName string) error {
	scheme, client, err := servetls.LoopbackClient(address, tlsTrustFile, tlsServerName, 2*time.Second)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+address+"/metrics", nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("the server answered HTTP %d", response.StatusCode)
	}
	return nil
}

type Options struct {
	// Logger reports limits that refused work and timeouts that cut it
	// short (rate limited); nil discards them.
	Logger *logx.Logger

	Token   string
	Timeout time.Duration
	// Version is reported as k8g_build_info{version}.
	Version string
	Collect func(context.Context) (domain.Bundle, error)
	Analyze func(domain.Bundle) domain.Report
	// TokenReviewer, if set, checks bearer tokens that do not match Token
	// (see internal/localapi.Options.TokenReviewer).
	TokenReviewer func(ctx context.Context, token string) (string, error)
	// RefreshInterval is the cache age at which a scrape triggers a
	// background refresh; zero uses defaultRefreshInterval. Once the cache
	// is warm, scrapes never wait on collection: a stale render is served
	// while at most one refresh runs.
	RefreshInterval time.Duration
}

type Handler struct {
	reviews         reviewbudget.Budget
	options         Options
	refreshInterval time.Duration

	// cacheMu guards cached/cachedAt. collectMu serializes collection so
	// concurrent cold-cache requests coalesce into one.
	cacheMu  sync.RWMutex
	cached   []byte
	cachedAt time.Time

	collectMu sync.Mutex

	// refreshMu guards refreshing, the one collection in flight. Every
	// collection runs detached from the request that wanted it, bounded
	// by Options.Timeout: a client that gives up (a 2s health probe, a
	// scraper's own timeout) neither cancels it nor decides what is
	// cached, and every request waiting for it gets its result.
	refreshMu  sync.Mutex
	refreshing *refresh
}

// refresh is one collection in flight; done closes when err is set.
type refresh struct {
	done chan struct{}
	err  error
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

// collectAndCache collects, renders and caches the result, unless another
// caller refreshed the cache while this one waited on collectMu. On error
// the previous cache is kept.
func (h *Handler) collectAndCache(ctx context.Context) ([]byte, error) {
	h.collectMu.Lock()
	defer h.collectMu.Unlock()
	h.cacheMu.RLock()
	cached, fresh := h.cached, h.cached != nil && time.Since(h.cachedAt) < h.refreshInterval
	h.cacheMu.RUnlock()
	if fresh {
		return cached, nil
	}
	started := time.Now()
	b, err := h.options.Collect(ctx)
	if err != nil {
		return nil, err
	}
	report := h.options.Analyze(b)
	finished := time.Now()
	body := []byte(Render(report, Scan{At: finished, Duration: finished.Sub(started), Version: h.options.Version}))
	h.cacheMu.Lock()
	h.cached, h.cachedAt = body, time.Now()
	h.cacheMu.Unlock()
	return body, nil
}

// startRefresh starts a detached collectAndCache unless one is already
// running, and returns the one in flight.
func (h *Handler) startRefresh() *refresh {
	h.refreshMu.Lock()
	defer h.refreshMu.Unlock()
	if h.refreshing != nil {
		return h.refreshing
	}
	r := &refresh{done: make(chan struct{})}
	h.refreshing = r
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), h.options.Timeout)
		defer cancel()
		_, r.err = h.collectAndCache(ctx)
		h.refreshMu.Lock()
		h.refreshing = nil
		h.refreshMu.Unlock()
		close(r.done)
	}()
	return r
}

// bodyForRequest returns the cached render, triggering a background refresh
// if it is stale. With no cache yet it collects synchronously.
func (h *Handler) bodyForRequest(ctx context.Context) ([]byte, error) {
	h.cacheMu.RLock()
	cached, age := h.cached, time.Since(h.cachedAt)
	h.cacheMu.RUnlock()
	if cached != nil {
		if age >= h.refreshInterval {
			h.startRefresh()
		}
		return cached, nil
	}
	// Cold cache: wait for the detached collection, not run it in this
	// request's context, so giving up here does not cut it short.
	r := h.startRefresh()
	select {
	case <-r.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if r.err != nil {
		return nil, r.err
	}
	h.cacheMu.RLock()
	defer h.cacheMu.RUnlock()
	if h.cached == nil {
		return nil, errors.New("no collection has completed yet")
	}
	return h.cached, nil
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
	_, err := h.reviews.Review(ctx, h.options.TokenReviewer, header[len(prefix):])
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
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			h.options.Logger.WarnEvery("timeout", "collection for a scrape hit the %s timeout; the scrape got 503 (raise --timeout)", h.options.Timeout)
		} else {
			h.options.Logger.WarnEvery("collection", "collection for a scrape failed; the scrape got 503: %s", err)
		}
		http.Error(w, "collection failed", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// Serve listens on address, which must be a literal loopback IP unless
// allowNonLoopback is set. On loopback, the endpoint is reachable only via
// port-forward or a process in the same network namespace, such as a
// service mesh sidecar. allowNonLoopback does not relax authentication. A
// non-zero tlsConfig terminates TLS directly; see internal/servetls.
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
	listener, err := httpserve.Listen(address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: logx.AccessLog(h.options.Logger, h), ErrorLog: logx.ServerErrorLog(h.options.Logger), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: h.options.Timeout + 2*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = server.Shutdown(shutdown) // Serve reports the outcome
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
