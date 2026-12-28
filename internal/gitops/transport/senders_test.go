package transport_test

import (
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/gitops"
	"github.com/luiscorreiaOps/K8G/internal/gitops/gitea"
	"github.com/luiscorreiaOps/K8G/internal/gitops/github"
	"github.com/luiscorreiaOps/K8G/internal/gitops/gitlab"
)

// TestEverySenderChecksItsOwnURL: the token leaves in gitops.Clone (and
// its pushes) and in each pull request provider, so each refuses plain
// http to a network host itself. The gitea client used to accept it,
// relying on the CLI to have checked first.
func TestEverySenderChecksItsOwnURL(t *testing.T) {
	const clear = "http://git.example.com"
	// Refused before any connection: the error is the transport rule, not
	// an unreachable host.
	if _, err := gitops.Clone(clear+"/acme/deploy.git", "main", gitops.Credentials{Username: "u", Token: "t"}); err == nil || !strings.Contains(err.Error(), "clear text") {
		t.Errorf("gitops.Clone did not refuse plain http to a network host itself: %v", err)
	}
	for name, build := range map[string]func(string, string, time.Duration) error{
		"gitea":  func(u, tok string, d time.Duration) error { _, err := gitea.New(u, tok, d); return err },
		"github": func(u, tok string, d time.Duration) error { _, err := github.New(u, tok, d); return err },
		"gitlab": func(u, tok string, d time.Duration) error { _, err := gitlab.New(u, tok, d); return err },
	} {
		if err := build(clear, "token", time.Second); err == nil {
			t.Errorf("%s accepted plain http to a network host", name)
		}
		if err := build("http://127.0.0.1:3000", "token", time.Second); err != nil {
			t.Errorf("%s refused a loopback development host: %v", name, err)
		}
	}
}
