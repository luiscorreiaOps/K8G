// Package notify sends bounded outbound notifications for incidents and
// Guardian signals (signed generic webhook, Slack, Teams, PagerDuty, Jira,
// ServiceNow). Nothing is sent unless a destination is configured, and
// nothing here accepts inbound content or triggers a mutation.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// Webhook delivers one signed JSON POST per call, with bounded retries and a
// bounded backoff. It never retries a 4xx (client) rejection.
type Webhook struct {
	URL         string
	Secret      []byte
	Client      *http.Client
	MaxAttempts int
}

type payload struct {
	SchemaVersion string    `json:"schemaVersion"`
	Event         string    `json:"event"`
	SentAt        time.Time `json:"sentAt"`
	Data          any       `json:"data"`
}

// Send delivers one event. event is a short label ("incident",
// "guardian-signal"); data is marshaled as-is under the "data" key.
func (w Webhook) Send(ctx context.Context, event string, data any) error {
	targetURL, err := CheckWebhookURL(w.URL)
	if err != nil {
		return err
	}
	body, err := json.Marshal(payload{SchemaVersion: domain.Version, Event: event, SentAt: time.Now().UTC(), Data: data})
	if err != nil {
		return err
	}
	var sign func([]byte) string
	if len(w.Secret) > 0 {
		sign = func(body []byte) string {
			mac := hmac.New(sha256.New, w.Secret)
			mac.Write(body)
			return "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
	}
	return deliver(ctx, "webhook", targetURL, w.Client, w.MaxAttempts, body, sign)
}

// SendTest delivers a labeled "test" event, signed if a secret is set, for
// "k8g integrations test".
func (w Webhook) SendTest(ctx context.Context) error {
	return w.Send(ctx, "test", map[string]string{"message": "k8g integrations test: connectivity check, not a real incident or guardian signal"})
}

// CheckWebhookURL validates a generic webhook URL before anything is sent
// to it: the payload is cluster data and the signature authenticates it,
// so it travels like every other destination's credentials, over https,
// or plain http only to a loopback host.
func CheckWebhookURL(raw string) (string, error) {
	targetURL, err := validWebhookURL(raw)
	if err != nil {
		return "", err
	}
	if !credentialSafeURL(targetURL) {
		return "", errors.New("webhook URL must use https (plain http is accepted only for loopback hosts)")
	}
	return targetURL, nil
}

func validWebhookURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return "", errors.New("invalid webhook URL")
	}
	return raw, nil
}

// deliver POSTs body as application/json with bounded retries (max 5,
// default 3) and bounded exponential backoff, never retrying a 4xx
// (non-429) rejection. sign, if non-nil, computes an
// "X-K8G-Signature: sha256=<hex>" header value from body; pass nil for
// destinations (like Slack's incoming webhooks) that carry their own secret
// in the URL and expect no extra signature header.
func deliver(ctx context.Context, destination, targetURL string, client *http.Client, maxAttempts int, body []byte, sign func([]byte) string) error {
	ctx, span := telemetry.Tracer().Start(ctx, "k8g.notify.deliver", trace.WithAttributes(telemetry.String("destination", destination)))
	var deliverErr error
	defer func() {
		span.SetAttributes(telemetry.Bool("failed", deliverErr != nil))
		span.End()
		counter, _ := telemetry.Meter().Int64Counter("k8g.notify.deliveries", metric.WithDescription("Outbound notification deliveries, by destination and outcome"))
		counter.Add(context.Background(), 1, metric.WithAttributes(telemetry.String("destination", destination), telemetry.Bool("failed", deliverErr != nil)))
	}()
	deliverErr = func() error {
		return deliverOnce(ctx, targetURL, client, maxAttempts, body, sign)
	}()
	return deliverErr
}

func deliverOnce(ctx context.Context, targetURL string, client *http.Client, maxAttempts int, body []byte, sign func([]byte) string) error {
	if len(body) > 256<<10 {
		return errors.New("notification payload exceeds 256 KiB")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: refuseRedirect}
	}
	attempts := maxAttempts
	if attempts < 1 || attempts > 5 {
		attempts = 3
	}
	var lastErr error
	var retryAfter time.Duration
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			wait := time.Duration(1<<uint(attempt)) * 200 * time.Millisecond
			if retryAfter > wait {
				wait = retryAfter
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "k8g-notify/1")
		if sign != nil {
			req.Header.Set("X-K8G-Signature", sign(body))
		}
		resp, doErr := client.Do(req)
		if doErr != nil {
			lastErr = transportError(doErr, client.Timeout)
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return fmt.Errorf("webhook rejected delivery: status %d", resp.StatusCode)
		}
		lastErr = fmt.Errorf("webhook delivery failed: status %d", resp.StatusCode)
		// A 429 or 503 may say when to come back. Waiting longer than
		// maxRetryAfter here would stall the caller, so the attempt ends
		// and the delivery is left to the caller's next retry (the next
		// watch sample or outbox drain).
		retryAfter = 0
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			if d, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
				if d > maxRetryAfter {
					return fmt.Errorf("webhook delivery deferred: status %d, server asked to retry after %s", resp.StatusCode, d.Round(time.Second))
				}
				retryAfter = d
			}
		}
	}
	return lastErr
}

// transportError is a failed request's cause without its URL: a Slack or
// Teams incoming webhook URL is itself the credential, and this error is
// logged, stored in the outbox and printed by 'k8g outbox list'. A request
// that ran out of time says which limit it hit.
func transportError(err error, timeout time.Duration) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		if uerr.Timeout() && timeout > 0 {
			return fmt.Errorf("no answer within the %s request limit: %w", timeout, uerr.Err)
		}
		return fmt.Errorf("request failed: %w", uerr.Err)
	}
	return err
}

// maxRetryAfter is the longest Retry-After deliverOnce waits in process.
const maxRetryAfter = 30 * time.Second

// parseRetryAfter reads a Retry-After header: delay-seconds or an
// HTTP-date. A date in the past means no wait.
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs < 0 {
			return 0, false
		}
		if secs > int64(24*time.Hour/time.Second) {
			secs = int64(24 * time.Hour / time.Second)
		}
		return time.Duration(secs) * time.Second, true
	}
	if at, err := http.ParseTime(v); err == nil {
		if d := at.Sub(now); d > 0 {
			return d, true
		}
		return 0, true
	}
	return 0, false
}

// Dedup bounds how often the same incident fingerprint triggers a new
// delivery, avoiding alert storms from repeated identical findings. It is an
// in-memory, single-process budget, not a durable store. Every refusal is
// counted (see TakeSuppressed) so callers can report it.
type Dedup struct {
	seen     map[string]time.Time
	ttl      time.Duration
	max      int
	repeats  int
	overflow int
}

func NewDedup(ttl time.Duration, max int) *Dedup {
	if max < 1 {
		max = 1
	}
	return &Dedup{seen: make(map[string]time.Time), ttl: ttl, max: max}
}

// ShouldSend reports whether this fingerprint has not been notified within
// the TTL window. Once the bounded tracking budget is exhausted it refuses
// new fingerprints rather than growing without bound.
func (d *Dedup) ShouldSend(fingerprint string, now time.Time) bool {
	if last, ok := d.seen[fingerprint]; ok && now.Sub(last) < d.ttl {
		d.repeats++
		return false
	}
	if len(d.seen) >= d.max {
		for k, v := range d.seen {
			if now.Sub(v) >= d.ttl {
				delete(d.seen, k)
			}
		}
		if len(d.seen) >= d.max {
			d.overflow++
			return false
		}
	}
	d.seen[fingerprint] = now
	return true
}

// TakeSuppressed returns and resets the refusals since the last call:
// repeats of a fingerprint already notified within the TTL, and new
// fingerprints refused because the tracking budget was full (those were
// never notified at all).
func (d *Dedup) TakeSuppressed() (repeats, overflow int) {
	repeats, overflow = d.repeats, d.overflow
	d.repeats, d.overflow = 0, 0
	return repeats, overflow
}

// MarkFailed undoes the mark ShouldSend recorded, so a failed delivery is
// retried on the next sample instead of being suppressed for the TTL.
func (d *Dedup) MarkFailed(fingerprint string) {
	delete(d.seen, fingerprint)
}
