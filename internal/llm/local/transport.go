package local

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
)

// endpointPolicy is the access-control configuration shared by every
// client in this package (Advisor and Embedder), so both apply exactly the
// same endpoint rules.
type endpointPolicy struct {
	Endpoint         string
	AllowNonLoopback bool
	AllowedHosts     []string
	TLSTrustFile     string
	// Provider is empty for the original OpenAI-compatible client, which
	// accepts only an origin. A named provider may carry a base path.
	Provider Provider
	// AllowExternal is the operator's consent to send prompts to a hosted
	// provider outside their control.
	AllowExternal bool
}

// endpoint is a validated endpoint.
type endpoint struct {
	url *url.URL
	tls *tls.Config
	// guarded is true for every non-loopback endpoint: each request to it
	// goes through the EgressGuard, whatever flag admitted the host.
	guarded bool
	// external is true for a non-loopback endpoint reached under
	// AllowExternal (a hosted provider): it gets the hosted wire details
	// and retries, and the egress policy's allowExternal applies to it.
	external bool
}

// basePathPattern accepts a plain base path such as /v1 or
// /v1beta/openai: no dot segments, no escapes, no query.
var basePathPattern = regexp.MustCompile(`^(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?$`)

// hostedHosts and hostedSuffixes name well-known public model APIs, only
// so that naming one under --model-allow-nonloopback gets a clear "this
// needs --model-allow-external" error. The list is necessarily incomplete
// and nothing relies on it for safety: every non-loopback endpoint goes
// through the EgressGuard and the egress policy either way.
var hostedHosts = []string{
	"api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
	"openrouter.ai", "api.groq.com", "api.mistral.ai", "api.together.xyz",
	"api.deepseek.com", "api.fireworks.ai", "api.x.ai", "api.cohere.com",
}

var hostedSuffixes = []string{".openai.azure.com", ".cognitiveservices.azure.com", ".services.ai.azure.com"}

// KnownHostedHost reports whether hostname is a well-known public model
// API (see hostedHosts).
func KnownHostedHost(hostname string) bool {
	h := strings.ToLower(strings.TrimSuffix(hostname, "."))
	for _, k := range hostedHosts {
		if h == k {
			return true
		}
	}
	for _, s := range hostedSuffixes {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	return strings.HasPrefix(h, "bedrock-runtime.") && strings.HasSuffix(h, ".amazonaws.com")
}

// validate is the whole access-control decision, kept separate so it can
// be tested without dialing. It returns the parsed URL and a TLS client
// config, which is nil for loopback and for non-loopback without
// TLSTrustFile (system trust store).
func (p endpointPolicy) validate() (*url.URL, *tls.Config, error) {
	e, err := p.resolve()
	if err != nil {
		return nil, nil, err
	}
	return e.url, e.tls, nil
}

func (p endpointPolicy) resolve() (endpoint, error) {
	u, err := url.Parse(p.Endpoint)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.Host == "" {
		return endpoint{}, errors.New("invalid model endpoint")
	}
	switch {
	case p.Provider == "" || p.Provider == ProviderAnthropic || p.Provider == ProviderBedrock:
		if u.Path != "" && u.Path != "/" {
			return endpoint{}, errors.New("invalid model endpoint")
		}
	default:
		if u.RawPath != "" || !basePathPattern.MatchString(u.Path) {
			return endpoint{}, errors.New("invalid model endpoint base path")
		}
	}
	ip := net.ParseIP(u.Hostname())
	loopback := ip != nil && ip.IsLoopback()
	switch {
	case loopback:
		if u.Scheme != "http" {
			return endpoint{}, errors.New("a loopback model endpoint must be a plain HTTP origin")
		}
		return endpoint{url: u}, nil
	case p.AllowNonLoopback || p.AllowExternal:
		if u.Scheme != "https" {
			return endpoint{}, errors.New("a non-loopback model endpoint requires HTTPS")
		}
		if !p.AllowExternal && KnownHostedHost(u.Hostname()) {
			return endpoint{}, errors.New("model endpoint is a hosted provider: sending prompts to it requires explicit external data-egress consent (--model-allow-external)")
		}
		if !allowedModelHost(p.AllowedHosts, u.Host) {
			return endpoint{}, errors.New("model endpoint host is not in the configured allowlist")
		}
		e := endpoint{url: u, guarded: true, external: p.AllowExternal}
		if p.TLSTrustFile == "" {
			return e, nil
		}
		tlsClientConfig, err := servetls.TrustConfig(p.TLSTrustFile)
		if err != nil {
			return endpoint{}, err
		}
		e.tls = tlsClientConfig
		return e, nil
	default:
		return endpoint{}, errors.New("only literal loopback model endpoints are permitted unless explicitly configured otherwise")
	}
}

// NeedsEgressGuard reports whether requests to endpoint must pass the
// EgressGuard: true for anything but a literal loopback origin, including
// an endpoint that does not parse (it is refused later anyway).
func NeedsEgressGuard(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip == nil || !ip.IsLoopback()
}

// DefaultRequestTimeout and MaxRequestTimeout bound one model request.
// The maximum leaves room for a local server loading a model into memory
// on its first request (tens of seconds for a 7B-8B model).
const (
	DefaultRequestTimeout = 15 * time.Second
	MaxRequestTimeout     = 2 * time.Minute
)

// clampTimeout bounds one model request to MaxRequestTimeout, defaulting to
// DefaultRequestTimeout when unset. The CLI validates its flags, so a value
// above the maximum comes from a library caller or a profile file; it is
// lowered to the maximum, never reset to the much shorter default, and the
// change is logged so a "timed out after 2m" is not a surprise.
func clampTimeout(ctx context.Context, timeout time.Duration, setting string) time.Duration {
	if timeout <= 0 {
		return DefaultRequestTimeout
	}
	if timeout > MaxRequestTimeout {
		logx.From(ctx).Named("advisor").WarnEvery("request-timeout-clamped", "model request timeout %s (%s) is above the %s maximum; using %s", timeout, timeoutSetting(setting), MaxRequestTimeout, MaxRequestTimeout)
		return MaxRequestTimeout
	}
	return timeout
}

// timeoutSetting names what sets a client's per-request timeout, for log
// and error messages.
func timeoutSetting(setting string) string {
	if setting == "" {
		return "the per-request model timeout"
	}
	return setting
}

// errRequestTimeout is the cancellation cause of a context bounded by one
// request's own timeout (see withRequestTimeout), so a timeout of that
// request is told apart from the caller's overall deadline.
var errRequestTimeout = errors.New("model request timeout")

// withRequestTimeout bounds ctx by one request's timeout, recording
// errRequestTimeout as the cause when that bound, not ctx's own deadline,
// ends it.
func withRequestTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, timeout, errRequestTimeout)
}

// ErrModelTimeout is wrapped by the error of a model request that got no
// answer within its own per-request timeout.
var ErrModelTimeout = errors.New("model request timed out")

// legacyRequest builds the original client's request: payload POSTed to
// endpoint+path, where endpoint has already been validated with
// endpointPolicy.resolve. It is sent with sendOptions.legacy, which keeps
// the original error texts.
func legacyRequest(endpoint, path string, payload any) (wireRequest, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return wireRequest{}, errors.New("invalid model request")
	}
	return wireRequest{url: strings.TrimRight(endpoint, "/") + path, body: raw}, nil
}

// wireRequest is one provider request after the payload is final.
type wireRequest struct {
	url    string
	header http.Header
	body   []byte
}

type sendOptions struct {
	// legacy keeps the original client's error texts.
	legacy bool
	// retries is how many times a 429, 5xx or 529 is retried.
	retries int
	cred    Credential
	// guard, when set, admits every attempt (byte limits and dry run)
	// before it is sent and audits it afterwards, so a retried request
	// is counted and recorded as many times as it leaves the machine.
	guard  *EgressGuard
	record egressRecord
	// timeoutSetting names the flag or setting behind the request
	// timeout in error messages (see timeoutSetting).
	timeoutSetting string
}

// testDial lets tests reach a local TLS server under a hosted-looking
// hostname; it is always nil outside tests.
var testDial func(ctx context.Context, network, addr string) (net.Conn, error)

// Retry bounds for hosted rate limits: a Retry-After longer than
// maxRetryWait is not waited for, the call fails instead.
const (
	maxRetryWait     = 5 * time.Second
	initialRetryWait = 500 * time.Millisecond
	hostedRetries    = 2
)

// StatusError is a non-200 provider answer. It carries the status code and
// a generic reason only: provider error bodies can contain request IDs or
// fragments of the prompt and are never read into an error.
type StatusError struct {
	Code   int
	legacy bool
}

func (e *StatusError) Error() string {
	if e.legacy {
		return "local model returned non-200 status"
	}
	return fmt.Sprintf("model provider returned HTTP %d (%s)", e.Code, statusReason(e.Code))
}

func statusReason(code int) string {
	switch {
	case code == http.StatusBadRequest || code == http.StatusUnprocessableEntity:
		return "request rejected; check the model name and provider settings"
	case code == http.StatusUnauthorized:
		return "authentication failed; check the API key"
	case code == http.StatusForbidden:
		return "permission denied for this key, model or region"
	case code == http.StatusNotFound:
		return "model, deployment or path not found"
	case code == http.StatusRequestTimeout:
		return "provider timed out"
	case code == http.StatusRequestEntityTooLarge:
		return "request too large"
	case code == http.StatusTooManyRequests:
		return "rate limited"
	case code == 529:
		return "provider overloaded"
	case code >= 500:
		return "provider error"
	case code >= 300 && code < 400:
		return "redirect refused"
	}
	return "unexpected status"
}

func retryable(code int) bool {
	return code == http.StatusTooManyRequests || code == 529 || code == http.StatusInternalServerError || code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

// retryAfter parses a Retry-After header (seconds or an HTTP date).
func retryAfter(h string, now time.Time) (time.Duration, bool) {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0, false
	}
	if s, err := strconv.Atoi(h); err == nil && s >= 0 {
		return time.Duration(s) * time.Second, true
	}
	if t, err := http.ParseTime(h); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

// send POSTs req and returns at most maxBody bytes of a 200 response. It
// never uses a proxy or follows a redirect; error messages never include
// the URL, response content or credential. With opts.guard set, an
// attempt the guard refuses is not sent and its refusal is returned.
func send(ctx context.Context, tlsClientConfig *tls.Config, req wireRequest, timeout time.Duration, maxBody int, opts sendOptions) ([]byte, error) {
	dial := (&net.Dialer{Timeout: timeout}).DialContext
	if testDial != nil {
		dial = testDial
	}
	tr := &http.Transport{Proxy: nil, DialContext: dial, TLSClientConfig: tlsClientConfig}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirectDenied }}
	wait := initialRetryWait
	for attempt := 1; ; attempt++ {
		if opts.guard != nil {
			if err := opts.guard.beforeSend(opts.record); err != nil {
				return nil, opts.guard.logged(err)
			}
		}
		body, header, code, err := sendOnce(ctx, &client, req, maxBody, timeout, opts)
		if opts.guard != nil {
			opts.guard.afterSend(opts.record, attempt, code, err)
		}
		var se *StatusError
		if err == nil || !errors.As(err, &se) {
			return body, err
		}
		if attempt > opts.retries || !retryable(code) || strings.EqualFold(header.Get("x-should-retry"), "false") {
			return nil, err
		}
		log := logx.From(ctx).Named("advisor")
		delay := wait
		if d, ok := retryAfter(header.Get("Retry-After"), time.Now()); ok {
			if d > maxRetryWait {
				log.WarnEvery("retry-after-above-cap", "model provider asked to retry after %s (HTTP %d), longer than the %s K8G waits; giving up on this request", d, code, maxRetryWait)
				return nil, err
			}
			delay = d
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < delay {
			log.Debugf("model provider returned HTTP %d; not retrying: %s retry wait exceeds the time left before the request deadline", code, delay)
			return nil, err
		}
		log.Debugf("model provider returned HTTP %d on attempt %d of %d; retrying in %s", code, attempt, opts.retries+1, delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, err
		case <-timer.C:
		}
		wait *= 2
	}
}

// sendOnce makes one attempt of send. A non-200 answer is a *StatusError
// returned with the response headers, for the retry decision.
func sendOnce(ctx context.Context, client *http.Client, req wireRequest, maxBody int, timeout time.Duration, opts sendOptions) ([]byte, http.Header, int, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, req.url, bytes.NewReader(req.body))
	if err != nil {
		return nil, nil, 0, errors.New("invalid model request")
	}
	for k, vs := range req.header {
		for _, v := range vs {
			httpReq.Header.Add(k, v)
		}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, nil, 0, transportError(ctx, err, timeout, opts)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBody)+1))
		if err != nil {
			return nil, resp.Header, resp.StatusCode, fmt.Errorf("reading the model response failed: %w", transportError(ctx, err, timeout, opts))
		}
		if len(body) > maxBody {
			return nil, resp.Header, resp.StatusCode, fmt.Errorf("model response is larger than the %d-byte limit", maxBody)
		}
		return body, resp.Header, resp.StatusCode, nil
	}
	// Drain a little so the connection can be reused; never read into
	// an error.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil, resp.Header, resp.StatusCode, &StatusError{Code: resp.StatusCode, legacy: opts.legacy}
}

// errRedirectDenied is the CheckRedirect refusal: model requests never
// follow a redirect.
var errRedirectDenied = errors.New("model redirect denied")

// transportError classifies a failed request without its URL, address or
// any response content: its own timeout (naming the setting that sets it),
// the caller's deadline or cancellation, a refused redirect, a refused
// connection, a name that does not resolve or a TLS failure.
func transportError(ctx context.Context, err error, timeout time.Duration, opts sendOptions) error {
	who := "model provider"
	if opts.legacy {
		who = "local model"
	}
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var netErr net.Error
	switch {
	case errors.Is(context.Cause(ctx), errRequestTimeout):
		return fmt.Errorf("%s gave no answer within %s (%s): %w", who, timeout, timeoutSetting(opts.timeoutSetting), ErrModelTimeout)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("%s gave no answer before the overall deadline of the run (investigate --timeout, ai eval --total-timeout): %w", who, context.DeadlineExceeded)
	case errors.Is(ctx.Err(), context.Canceled):
		return fmt.Errorf("model request canceled: %w", context.Canceled)
	case errors.Is(err, errRedirectDenied):
		return fmt.Errorf("%s answered with a redirect, which is refused", who)
	case errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Errorf("%s gave no answer within %s (%s): %w", who, timeout, timeoutSetting(opts.timeoutSetting), ErrModelTimeout)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%s refused the connection; is the server running at the configured endpoint?", who)
	case errors.As(err, &dnsErr):
		return fmt.Errorf("%s host name could not be resolved", who)
	case errors.As(err, &certErr):
		return fmt.Errorf("%s TLS certificate verification failed; check the endpoint certificate and the configured TLS trust file", who)
	}
	return fmt.Errorf("%s unreachable", who)
}

// allowedModelHost reports whether host (url.URL.Host, "hostname:port")
// case-insensitively equals an entry of allowed. Wildcards and partial
// matches are intentionally unsupported. An entry without a port matches
// the HTTPS default port and vice versa.
func allowedModelHost(allowed []string, host string) bool {
	host = withDefaultPort(host)
	for _, h := range allowed {
		if strings.EqualFold(withDefaultPort(h), host) {
			return true
		}
	}
	return false
}

func withDefaultPort(host string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), "443")
}
