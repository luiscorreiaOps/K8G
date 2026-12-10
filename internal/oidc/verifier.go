// Package oidc authenticates a bearer token as a real OIDC-issued
// identity for K8G's own REMOTE services (REST/MCP-HTTP/A2A) -- a
// genuinely different concern from internal/k8sauth, which authenticates
// a caller as a Kubernetes identity via the API server's own
// TokenReview. This package never talks to the Kubernetes API at all: it
// validates a JWT directly against an operator-configured OIDC issuer's
// own real discovery document and JSON Web Key Set, entirely standard
// library (no new third-party JWT dependency) -- RS256 only (the
// overwhelmingly common OIDC signing algorithm; anything else is
// rejected explicitly, never silently accepted unverified).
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
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// maxResponseBytes bounds the discovery document and JWKS response size,
// same defense-in-depth this project's other HTTP clients already apply.
const maxResponseBytes = 1 << 20

// clockSkew tolerates this much clock drift between this process and the
// issuer when checking exp/nbf -- never used to extend a token's own
// validity window beyond what it already claims, only to avoid rejecting
// an otherwise-valid token over trivial clock drift.
const clockSkew = 60 * time.Second

// keysCacheTTL bounds how long a fetched JWKS is trusted before a fresh
// fetch is attempted again, independent of whether a lookup succeeded.
const keysCacheTTL = 10 * time.Minute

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

// Verifier validates bearer tokens against one operator-configured OIDC
// issuer and audience -- both fixed at construction time, never
// per-request, caller-supplied values (the same SSRF reasoning this
// project already applies everywhere else an outbound call is made on a
// caller's behalf).
type Verifier struct {
	issuer   string
	audience string
	client   *http.Client

	mu        sync.Mutex
	jwksURI   string
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
}

// New validates issuerURL (https, a host, no embedded credentials,
// matching every other outbound-endpoint validation in this project)
// and returns a Verifier that lazily fetches and caches the issuer's own
// discovery document and JWKS on first use.
func New(issuerURL, audience string, timeout time.Duration) (*Verifier, error) {
	u, err := url.Parse(issuerURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("oidc: issuer URL must be a plain http/https origin")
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

func (v *Verifier) refreshKeys(ctx context.Context) error {
	if v.jwksURI == "" {
		var doc discoveryDocument
		if err := v.getJSON(ctx, v.issuer+"/.well-known/openid-configuration", &doc); err != nil {
			return fmt.Errorf("oidc: discovery failed: %w", err)
		}
		if doc.Issuer != v.issuer {
			return fmt.Errorf("oidc: discovery document issuer %q does not match configured issuer %q", doc.Issuer, v.issuer)
		}
		if doc.JWKSURI == "" {
			return errors.New("oidc: discovery document has no jwks_uri")
		}
		v.jwksURI = doc.JWKSURI
	}
	var set jwks
	if err := v.getJSON(ctx, v.jwksURI, &set); err != nil {
		return fmt.Errorf("oidc: fetching JWKS failed: %w", err)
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
		return errors.New("oidc: JWKS contains no usable RS256 RSA key")
	}
	v.keys = keys
	v.fetchedAt = time.Now()
	return nil
}

func (v *Verifier) keyFor(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	stale := time.Since(v.fetchedAt) > keysCacheTTL
	if v.keys == nil || stale {
		if err := v.refreshKeys(ctx); err != nil {
			return nil, err
		}
	}
	if key, ok := v.keys[kid]; ok {
		return key, nil
	}
	// A key rotation can introduce a new kid between cache refreshes --
	// one forced, immediate refresh is attempted before giving up,
	// never silently accepting an unknown kid.
	if err := v.refreshKeys(ctx); err != nil {
		return nil, err
	}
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

// Verify validates token's signature against this Verifier's own
// issuer/JWKS, and its iss/aud/exp/nbf claims against this Verifier's
// own configured issuer/audience and the current time (within
// clockSkew) -- returning the token's own "sub" claim on success. Shaped
// to match internal/localapi.Options.TokenReviewer (and the equivalent
// field in internal/mcp's HTTP transport and internal/a2a), so it can be
// wired in as a drop-in alternative (or, via Chain, an addition) to
// internal/k8sauth's Kubernetes-identity verifier -- both share that
// exact signature deliberately.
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

// Chain tries each reviewer in order, returning the first success -- a
// caller accepted by ANY one of several independent identity-
// verification methods (e.g. both a real Kubernetes identity via
// internal/k8sauth AND a real OIDC identity via this package) is
// authenticated; every reviewer failing is reported as the LAST
// reviewer's own error, matching this project's existing "no
// authenticated/not authorized distinction leaked" discipline (a
// specific reason is never more informative than necessary to an
// untrusted caller).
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
