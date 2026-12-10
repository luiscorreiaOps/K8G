package cli

import (
	"context"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/oidc"
)

// oidcFlags holds --oidc-issuer-url/--oidc-audience, shared across every
// server mode (serve/mcp serve-http/a2a-serve) that accepts an
// additional TokenReviewer -- kept as one small struct so each command's
// own flag registration stays a one-line call.
type oidcFlags struct {
	issuerURL string
	audience  string
}

func (f *oidcFlags) reviewer() (func(ctx context.Context, token string) (string, error), error) {
	if f.issuerURL == "" {
		return nil, nil
	}
	v, err := oidc.New(f.issuerURL, f.audience, 10*time.Second)
	if err != nil {
		return nil, err
	}
	return v.Verify, nil
}
