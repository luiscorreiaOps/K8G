// Package oidc authenticates bearer tokens as OIDC identities for K8G's
// remote services (REST, MCP over HTTP, A2A). Unlike internal/k8sauth it
// does not use the Kubernetes API: it validates JWTs against the
// configured issuer's discovery document and JWKS, using only the
// standard library. Only RS256 is accepted.
package oidc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/logx"
)

// maxResponseBytes bounds the discovery document and JWKS response size.
const maxResponseBytes = 1 << 20

// clockSkew is the clock drift tolerated when checking exp and nbf.
const clockSkew = 60 * time.Second

// keysCacheTTL is how long a fetched JWKS is used before it is refetched.
const keysCacheTTL = 10 * time.Minute

// unknownKidRefreshInterval is the minimum time between two JWKS refreshes
// forced by a token whose kid is not cached, so tokens with made-up kids
// cannot turn this verifier into a request amplifier against the issuer.
const unknownKidRefreshInterval = 30 * time.Second

// failedRefreshInterval is how long a failed key fetch is not retried.
// Keys already fetched keep verifying meanwhile, even past keysCacheTTL.
const failedRefreshInterval = 30 * time.Second

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}
type jwks struct {
	Keys []jwk `json:"keys"`
}
type discoveryDocument struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

// Verifier validates bearer tokens against one issuer and audience, fixed
// at construction so callers cannot direct outbound requests (SSRF).
type Verifier struct {
	issuer   string
	audience string
	client   *http.Client

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	fetchedAt   time.Time
	forcedAt    time.Time
	sinceForced func(time.Time) time.Duration
	// refreshing is true while one request fetches keys outside the lock;
	// attemptedAt and lastErr make a failed fetch wait failedRefreshInterval
	// before the next, so a down issuer is not asked once per request.
	refreshing  bool
	attemptedAt time.Time
	lastErr     error

	// Logger reports refused key refreshes and failed JWKS fetches; nil
	// discards them.
	Logger *logx.Logger
}

// secureEndpoint reports whether u may carry identity material: https, or
// plain http to a loopback host (a local test issuer).
func secureEndpoint(u *url.URL) bool {
	if u.Host == "" || u.User != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// New validates issuerURL (https, or http to a loopback host; no embedded
// credentials) and returns a Verifier that fetches and caches the
// discovery document and JWKS on first use. Redirects are refused.
func New(issuerURL, audience string, timeout time.Duration) (*Verifier, error) {
	u, err := url.Parse(issuerURL)
	if err != nil || !secureEndpoint(u) {
		return nil, errors.New("oidc: issuer URL must be https (plain http is accepted only for loopback hosts) with a host and no credentials")
	}
	if audience == "" {
		return nil, errors.New("oidc: audience is required")
	}
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 10 * time.Second
	}
	return &Verifier{
		issuer:   strings.TrimSuffix(issuerURL, "/"),
		audience: audience,
		client:   &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }},

		sinceForced: time.Since,
	}, nil
}

func (v *Verifier) getJSON(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oidc: %s returned %s", rawURL, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxResponseBytes {
		return errors.New("oidc: response exceeded size budget")
	}
	return json.Unmarshal(body, out)
}

// fetchKeys discovers the issuer's current jwks_uri and fetches its keys.
// It touches no shared state, so it runs without the lock; discovery is
// repeated on every refresh so an issuer that moves its JWKS is followed
// without a restart.
func (v *Verifier) fetchKeys(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	var doc discoveryDocument
	if err := v.getJSON(ctx, v.issuer+"/.well-known/openid-configuration", &doc); err != nil {
		return nil, fmt.Errorf("oidc: discovery failed: %w", err)
	}
	if doc.Issuer != v.issuer {
		return nil, fmt.Errorf("oidc: discovery document issuer %q does not match configured issuer %q", doc.Issuer, v.issuer)
	}
	if doc.JWKSURI == "" {
		return nil, errors.New("oidc: discovery document has no jwks_uri")
	}
	if u, err := url.Parse(doc.JWKSURI); err != nil || !secureEndpoint(u) {
		return nil, fmt.Errorf("oidc: discovery document jwks_uri %q must be https (plain http is accepted only for loopback hosts)", doc.JWKSURI)
	}
	var set jwks
	if err := v.getJSON(ctx, doc.JWKSURI, &set); err != nil {
		return nil, fmt.Errorf("oidc: fetching JWKS failed: %w", err)
	}
	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid == "" || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(new(big.Int).SetBytes(eBytes).Int64())}
	}
	if len(keys) == 0 {
		return nil, errors.New("oidc: JWKS contains no usable RS256 RSA key")
	}
	return keys, nil
}

// refresh fetches keys outside the lock; it is entered and left with v.mu
// held. Only one request fetches at a time, the others use the keys they
// already have, or fail fast when there are none.
func (v *Verifier) refresh(ctx context.Context) {
	v.refreshing = true
	v.attemptedAt = time.Now()
	v.mu.Unlock()
	keys, err := v.fetchKeys(ctx)
	v.mu.Lock()
	v.refreshing = false
	if err != nil {
		v.lastErr = err
		v.Logger.WarnEvery("jwks", "cannot fetch the issuer's signing keys; retrying in %s: %s", failedRefreshInterval, err)
		return
	}
	v.keys, v.fetchedAt, v.lastErr = keys, time.Now(), nil
	v.Logger.Debugf("JWKS refreshed: %d usable key(s)", len(keys))
}

func (v *Verifier) keyFor(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	stale := v.keys == nil || time.Since(v.fetchedAt) > keysCacheTTL
	if stale && !v.refreshing && (v.lastErr == nil || time.Since(v.attemptedAt) >= failedRefreshInterval) {
		v.refresh(ctx)
	}
	if v.keys == nil {
		if v.lastErr != nil {
			return nil, v.lastErr
		}
		return nil, errors.New("oidc: the issuer's signing keys are being fetched")
	}
	if key, ok := v.keys[kid]; ok {
		return key, nil
	}
	// A key rotation can introduce a new kid between refreshes: try one
	// forced refresh, rate limited by unknownKidRefreshInterval.
	if v.refreshing || v.sinceForced(v.forcedAt) < unknownKidRefreshInterval {
		v.Logger.WarnEvery("kid-refresh", "tokens with unknown key IDs keep arriving; JWKS refreshes for them are limited to one per %s", unknownKidRefreshInterval)
		return nil, fmt.Errorf("oidc: no key found for kid %q", kid)
	}
	v.forcedAt = time.Now()
	v.refresh(ctx)
	if key, ok := v.keys[kid]; ok {
		return key, nil
	}
	return nil, fmt.Errorf("oidc: no key found for kid %q", kid)
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}
type jwtClaims struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
	Nbf int64  `json:"nbf"`
	Iat int64  `json:"iat"`
	Aud any    `json:"aud"` // a single string or an array of strings, per RFC 7519
}

func (c jwtClaims) hasAudience(want string) bool {
	switch a := c.Aud.(type) {
	case string:
		return a == want
	case []any:
		for _, v := range a {
			if s, ok := v.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// Verify checks token's signature against the issuer's JWKS and its iss,
// aud, exp and nbf claims (within clockSkew), returning the "sub" claim.
// Its signature matches the TokenReviewer hooks of the REST, MCP and A2A
// servers, so it can replace or, via Chain, complement k8sauth.
func (v *Verifier) Verify(ctx context.Context, token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("oidc: malformed token")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", errors.New("oidc: malformed token header")
	}
	var header jwtHeader
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return "", errors.New("oidc: malformed token header")
	}
	if header.Alg != "RS256" {
		return "", fmt.Errorf("oidc: unsupported signing algorithm %q", header.Alg)
	}
	if header.Kid == "" {
		return "", errors.New("oidc: token header has no key id")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("oidc: malformed token signature")
	}
	key, err := v.keyFor(ctx, header.Kid)
	if err != nil {
		return "", err
	}
	hashed := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, hashed[:], sig); err != nil {
		return "", errors.New("oidc: signature verification failed")
	}
	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("oidc: malformed token claims")
	}
	var claims jwtClaims
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return "", errors.New("oidc: malformed token claims")
	}
	if claims.Iss != v.issuer {
		return "", fmt.Errorf("oidc: token issuer %q does not match configured issuer %q", claims.Iss, v.issuer)
	}
	if !claims.hasAudience(v.audience) {
		return "", errors.New("oidc: token audience does not include the configured audience")
	}
	now := time.Now()
	if claims.Exp == 0 || now.After(time.Unix(claims.Exp, 0).Add(clockSkew)) {
		return "", errors.New("oidc: token is expired or has no expiry")
	}
	if claims.Nbf != 0 && now.Before(time.Unix(claims.Nbf, 0).Add(-clockSkew)) {
		return "", errors.New("oidc: token is not yet valid")
	}
	if claims.Sub == "" {
		return "", errors.New("oidc: token has no subject")
	}
	return claims.Sub, nil
}

// Chain tries each non-nil reviewer in order and returns the first
// success (e.g. a Kubernetes identity via k8sauth or an OIDC identity).
// If all fail, the last error is returned.
func Chain(reviewers ...func(ctx context.Context, token string) (string, error)) func(ctx context.Context, token string) (string, error) {
	return func(ctx context.Context, token string) (string, error) {
		var lastErr error
		for _, r := range reviewers {
			if r == nil {
				continue
			}
			user, err := r(ctx, token)
			if err == nil {
				return user, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = errors.New("oidc: no identity reviewer configured")
		}
		return "", lastErr
	}
}
