package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// testIssuer serves a discovery document and JWKS for a real RSA key, so
// the verifier's cryptography is exercised rather than mocked.
type testIssuer struct {
	srv     *httptest.Server
	priv    *rsa.PrivateKey
	kid     string
	issuer  string
	jwksURI string
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ti := &testIssuer{priv: priv, kid: "test-key-1"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, ti.issuer, ti.jwksURI)
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes())
		fmt.Fprintf(w, `{"keys":[{"kty":"RSA","kid":%q,"alg":"RS256","n":%q,"e":%q}]}`, ti.kid, n, e)
	})
	ti.srv = httptest.NewServer(mux)
	ti.issuer = ti.srv.URL
	ti.jwksURI = ti.srv.URL + "/keys"
	return ti
}

func (ti *testIssuer) close() { ti.srv.Close() }

func b64url(v any) string {
	raw, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// mint signs an RS256 JWT with the issuer's private key.
func (ti *testIssuer) mint(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := map[string]string{"alg": "RS256", "kid": ti.kid}
	signingInput := b64url(header) + "." + b64url(claims)
	hashed := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, ti.priv, crypto.SHA256, hashed[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func validClaims(issuer, audience, subject string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": issuer,
		"aud": audience,
		"sub": subject,
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
	}
}

func TestVerifyAcceptsARealRS256SignedToken(t *testing.T) {
	ti := newTestIssuer(t)
	defer ti.close()
	v, err := New(ti.issuer, "k8g-api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	token := ti.mint(t, validClaims(ti.issuer, "k8g-api", "alice"))
	sub, err := v.Verify(context.Background(), token)
	if err != nil || sub != "alice" {
		t.Fatalf("expected a real valid token to verify as %q, got %q %v", "alice", sub, err)
	}
}

func TestVerifyRejectsWrongSigningKey(t *testing.T) {
	ti := newTestIssuer(t)
	defer ti.close()
	v, err := New(ti.issuer, "k8g-api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Sign with an attacker key but claim the issuer's kid.
	other := newTestIssuer(t)
	defer other.close()
	other.kid = ti.kid // impersonate the real kid
	token := other.mint(t, validClaims(ti.issuer, "k8g-api", "attacker"))
	if _, err := v.Verify(context.Background(), token); err == nil {
		t.Fatal("expected a token signed by the wrong key to be rejected")
	}
}

func TestVerifyRejectsWrongIssuerAudienceOrExpiredToken(t *testing.T) {
	ti := newTestIssuer(t)
	defer ti.close()
	v, err := New(ti.issuer, "k8g-api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]map[string]any{
		"wrong-issuer":  {"iss": "https://not-the-real-issuer", "aud": "k8g-api", "sub": "alice", "exp": time.Now().Add(time.Hour).Unix()},
		"wrong-aud":     {"iss": ti.issuer, "aud": "some-other-service", "sub": "alice", "exp": time.Now().Add(time.Hour).Unix()},
		"expired":       {"iss": ti.issuer, "aud": "k8g-api", "sub": "alice", "exp": time.Now().Add(-time.Hour).Unix()},
		"no-expiry":     {"iss": ti.issuer, "aud": "k8g-api", "sub": "alice"},
		"not-yet-valid": {"iss": ti.issuer, "aud": "k8g-api", "sub": "alice", "exp": time.Now().Add(time.Hour).Unix(), "nbf": time.Now().Add(time.Hour).Unix()},
		"no-subject":    {"iss": ti.issuer, "aud": "k8g-api", "exp": time.Now().Add(time.Hour).Unix()},
	}
	for name, claims := range cases {
		t.Run(name, func(t *testing.T) {
			token := ti.mint(t, claims)
			if _, err := v.Verify(context.Background(), token); err == nil {
				t.Fatalf("expected %s to be rejected", name)
			}
		})
	}
}

func TestVerifyAcceptsAudienceAsArray(t *testing.T) {
	ti := newTestIssuer(t)
	defer ti.close()
	v, err := New(ti.issuer, "k8g-api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	claims := validClaims(ti.issuer, "", "alice")
	claims["aud"] = []string{"some-other-service", "k8g-api"}
	token := ti.mint(t, claims)
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatalf("expected the audience array to match, got %v", err)
	}
}

func TestVerifyRejectsNonRS256AndMalformedTokens(t *testing.T) {
	ti := newTestIssuer(t)
	defer ti.close()
	v, err := New(ti.issuer, "k8g-api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"not-a-jwt-at-all", "a.b", "a.b.c.d", b64url(map[string]string{"alg": "none"}) + "." + b64url(validClaims(ti.issuer, "k8g-api", "alice")) + ".sig"} {
		if _, err := v.Verify(context.Background(), bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestNewRejectsInvalidConfiguration(t *testing.T) {
	for _, bad := range []struct{ issuer, audience string }{
		{"not-a-url", "aud"},
		{"ftp://example.com", "aud"},
		{"http://user:pass@example.com", "aud"},
		{"https://example.com", ""},
	} {
		if _, err := New(bad.issuer, bad.audience, 0); err == nil {
			t.Fatalf("expected %+v to be rejected", bad)
		}
	}
}

func TestChainTriesEachReviewerInOrder(t *testing.T) {
	ok := func(ctx context.Context, token string) (string, error) { return "accepted-by-second", nil }
	fail := func(ctx context.Context, token string) (string, error) { return "", fmt.Errorf("denied") }
	user, err := Chain(fail, ok)(context.Background(), "tok")
	if err != nil || user != "accepted-by-second" {
		t.Fatalf("expected the chain to fall through to the second reviewer, got %q %v", user, err)
	}
	if _, err := Chain(fail, fail)(context.Background(), "tok"); err == nil {
		t.Fatal("expected Chain to fail when every reviewer fails")
	}
	if _, err := Chain()(context.Background(), "tok"); err == nil {
		t.Fatal("expected an empty Chain to fail")
	}
}

func TestVerifyRefreshesKeysOnUnknownKid(t *testing.T) {
	ti := newTestIssuer(t)
	defer ti.close()
	v, err := New(ti.issuer, "k8g-api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Prime the cache, then rotate the kid; Verify must refetch the JWKS.
	first := ti.mint(t, validClaims(ti.issuer, "k8g-api", "alice"))
	if _, err := v.Verify(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	ti.kid = "test-key-2"
	rotated := ti.mint(t, validClaims(ti.issuer, "k8g-api", "alice"))
	if _, err := v.Verify(context.Background(), rotated); err != nil {
		t.Fatalf("expected a forced refresh to find the rotated key, got %v", err)
	}
}

func TestNewRequiresHTTPSExceptForLoopbackIssuers(t *testing.T) {
	for _, ok := range []string{"https://issuer.example.com", "http://127.0.0.1:5556", "http://localhost:5556/dex", "http://[::1]:8080"} {
		if _, err := New(ok, "k8g-api", time.Second); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://issuer.example.com", "http://10.0.0.5", "https://u:p@issuer.example.com", "ftp://issuer.example.com", "https://"} {
		if _, err := New(bad, "k8g-api", time.Second); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

func TestVerifyRefusesAnInsecureJWKSURI(t *testing.T) {
	ti := newTestIssuer(t)
	defer ti.close()
	ti.jwksURI = "http://keys.example.com/jwks"
	v, err := New(ti.issuer, "k8g-api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), ti.mint(t, validClaims(ti.issuer, "k8g-api", "alice"))); err == nil {
		t.Fatal("a discovery document pointing jwks_uri at plain http must be refused")
	}
}

func TestUnknownKidRefreshesAreRateLimited(t *testing.T) {
	ti := newTestIssuer(t)
	defer ti.close()
	var fetches int
	inner := ti.srv.Config.Handler
	ti.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/keys" {
			fetches++
		}
		inner.ServeHTTP(w, r)
	})
	v, err := New(ti.issuer, "k8g-api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	good := ti.mint(t, validClaims(ti.issuer, "k8g-api", "alice"))
	if _, err := v.Verify(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	ti.kid = "made-up"
	forged := ti.mint(t, validClaims(ti.issuer, "k8g-api", "mallory"))
	ti.kid = "test-key-1"
	for i := 0; i < 20; i++ {
		if _, err := v.Verify(context.Background(), forged); err == nil {
			t.Fatal("an unknown kid must never verify")
		}
	}
	if fetches != 2 {
		t.Fatalf("want the initial fetch plus one forced refresh, got %d JWKS fetches", fetches)
	}
	// Once the interval has passed, a rotated key is picked up again.
	v.sinceForced = func(time.Time) time.Duration { return unknownKidRefreshInterval }
	ti.kid = "rotated"
	rotated := ti.mint(t, validClaims(ti.issuer, "k8g-api", "bob"))
	if sub, err := v.Verify(context.Background(), rotated); err != nil || sub != "bob" {
		t.Fatalf("a rotated key must verify after the interval: %q %v", sub, err)
	}
	if _, err := v.Verify(context.Background(), good); err == nil {
		t.Fatal("the old kid is gone after rotation")
	}
}

// TestADownIssuerIsNotAskedOncePerRequest: tokens are chosen by the
// client, so while the issuer is unreachable each request must not become
// a discovery request of its own.
func TestADownIssuerIsNotAskedOncePerRequest(t *testing.T) {
	ti := newTestIssuer(t)
	defer ti.close()
	var calls int
	ti.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Error(w, "down", http.StatusServiceUnavailable)
	})
	v, err := New(ti.issuer, "k8g-api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	token := ti.mint(t, validClaims(ti.issuer, "k8g-api", "alice"))
	for range 50 {
		if _, err := v.Verify(context.Background(), token); err == nil {
			t.Fatal("verified without keys")
		}
	}
	if calls != 1 {
		t.Fatalf("50 requests against a down issuer caused %d requests to it, want 1", calls)
	}
}

// TestAMovedJWKSIsFollowedOnTheNextRefresh: the issuer may move its
// jwks_uri; the next refresh must follow the discovery document instead of
// the address seen at startup.
func TestAMovedJWKSIsFollowedOnTheNextRefresh(t *testing.T) {
	ti := newTestIssuer(t)
	defer ti.close()
	v, err := New(ti.issuer, "k8g-api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), ti.mint(t, validClaims(ti.issuer, "k8g-api", "alice"))); err != nil {
		t.Fatal(err)
	}
	inner := ti.srv.Config.Handler
	ti.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/keys":
			http.NotFound(w, r)
		case "/keys-v2":
			r.URL.Path = "/keys"
			inner.ServeHTTP(w, r)
		default:
			inner.ServeHTTP(w, r)
		}
	})
	ti.jwksURI = ti.srv.URL + "/keys-v2"
	ti.kid = "test-key-2"
	v.mu.Lock()
	v.fetchedAt = time.Now().Add(-2 * keysCacheTTL)
	v.mu.Unlock()
	if sub, err := v.Verify(context.Background(), ti.mint(t, validClaims(ti.issuer, "k8g-api", "bob"))); err != nil || sub != "bob" {
		t.Fatalf("a JWKS moved by the issuer was not followed: %q %v", sub, err)
	}
}

// TestASlowIssuerDoesNotStallTokensWithKnownKeys: a refresh talks to the
// issuer over the network. While it waits, the verifier must not hold its
// lock, or one slow issuer (or a client sending unknown kids to force a
// refresh) would stall every OIDC request until the HTTP timeout.
func TestASlowIssuerDoesNotStallTokensWithKnownKeys(t *testing.T) {
	ti := newTestIssuer(t)
	defer ti.close()
	v, err := New(ti.issuer, "k8g-api", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	good := ti.mint(t, validClaims(ti.issuer, "k8g-api", "alice"))
	if _, err := v.Verify(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	inner := ti.srv.Config.Handler
	ti.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		inner.ServeHTTP(w, r)
	})
	defer close(release)

	// A token with an unknown kid forces a refresh that now hangs.
	ti.kid = "made-up"
	forged := ti.mint(t, validClaims(ti.issuer, "k8g-api", "mallory"))
	ti.kid = "test-key-1"
	go func() { _, _ = v.Verify(context.Background(), forged) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the forced refresh never reached the issuer")
	}

	done := make(chan error, 1)
	go func() { _, err := v.Verify(context.Background(), good); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a token with a cached key failed during a refresh: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("a token with a cached key waited for the slow issuer: the lock is held across the network call")
	}
}
