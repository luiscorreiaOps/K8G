package cli

import (
	"context"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/oidc"
)

// oidcFlags holds --oidc-issuer-url/--oidc-audience, shared by the server
// modes (serve, mcp serve-http, a2a-serve) that accept an extra
// TokenReviewer.
type oidcFlags struct {
	issuerURL string
	audience  string
}

func (f *oidcFlags) reviewer(log *logx.Logger) (func(ctx context.Context, token string) (string, error), error) {
	if f.issuerURL == "" {
		return nil, nil
	}
	v, err := oidc.New(f.issuerURL, f.audience, 10*time.Second)
	if err != nil {
		return nil, err
	}
	v.Logger = log
	return v.Verify, nil
}
