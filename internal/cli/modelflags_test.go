package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
)

func TestParseProfileParsesEveryKnownKey(t *testing.T) {
	p, err := parseProfile("name=big,endpoint=http://127.0.0.1:9,model=m,tier=2,rate=5,ratewindow=1m", 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.name != "big" || p.endpoint != "http://127.0.0.1:9" || p.model != "m" || p.tier != 2 || p.rate != 5 || p.rateWindow != time.Minute {
		t.Fatalf("got %+v", p)
	}
}

func TestParseProfileParsesTokenBudgetKeys(t *testing.T) {
	p, err := parseProfile("endpoint=http://127.0.0.1:9,model=m,tokenlimit=500,tokenwindow=30s", 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.tokenLimit != 500 || p.tokenWindow != 30*time.Second {
		t.Fatalf("got %+v", p)
	}
}

func TestParseProfileParsesTimeBudgetKeys(t *testing.T) {
	p, err := parseProfile("endpoint=http://127.0.0.1:9,model=m,timelimit=5m,timewindow=1h", 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.timeLimit != 5*time.Minute || p.timeWindow != time.Hour {
		t.Fatalf("got %+v", p)
	}
}

func TestParseProfileDefaultsNameFromPosition(t *testing.T) {
	p, err := parseProfile("endpoint=http://127.0.0.1:9,model=m", 3)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.name != "profile-3" {
		t.Fatalf("expected default name profile-3, got %q", p.name)
	}
}

func TestParseProfileRejectsMalformedEntries(t *testing.T) {
	cases := []string{
		"endpoint=http://127.0.0.1:9,model=m,tier=notanumber",
		"endpoint=http://127.0.0.1:9,model=m,bogus=x",
		"endpoint=http://127.0.0.1:9,model=m,rate=notanumber",
		"endpoint=http://127.0.0.1:9,model=m,ratewindow=notaduration",
		"endpoint=http://127.0.0.1:9,model=m,tokenlimit=notanumber",
		"endpoint=http://127.0.0.1:9,model=m,tokenwindow=notaduration",
		"endpoint=http://127.0.0.1:9,model=m,timelimit=notaduration",
		"endpoint=http://127.0.0.1:9,model=m,timewindow=notaduration",
		"justastring",
		"endpoint=http://127.0.0.1:9",
		"model=m",
	}
	for _, raw := range cases {
		if _, err := parseProfile(raw, 1); err == nil {
			t.Fatalf("expected an error for %q", raw)
		}
	}
}

func TestModelFlagsBuildReturnsNilWithNothingConfigured(t *testing.T) {
	m := &modelFlags{}
	adv, err := m.build()
	if err != nil || adv != nil {
		t.Fatalf("expected a nil advisor and no error, got %v %v", adv, err)
	}
}

func TestModelFlagsBuildRejectsMismatchedEndpointAndModel(t *testing.T) {
	m := &modelFlags{endpoint: "http://127.0.0.1:9"}
	if _, err := m.build(); err == nil {
		t.Fatal("expected an error when --model is missing but --model-endpoint is set")
	}
}

func TestModelFlagsBuildRejectsAMalformedProfile(t *testing.T) {
	m := &modelFlags{profiles: []string{"endpoint=http://127.0.0.1:9"}}
	if _, err := m.build(); err == nil {
		t.Fatal("expected an error for a profile missing its model")
	}
}

func TestModelFlagsBuildReturnsAPlainGuardedForExactlyOneProfile(t *testing.T) {
	m := &modelFlags{endpoint: "http://127.0.0.1:9", model: "m"}
	adv, err := m.build()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := adv.(*local.Router); ok {
		t.Fatal("expected a single configured profile not to involve a Router at all")
	}
	if _, ok := adv.(*local.Guarded); !ok {
		t.Fatalf("expected a *local.Guarded, got %T", adv)
	}
}

// TestModelFlagsBuildRoutesALoneRateLimitedProfileThroughTheRouter
// reproduces a real gap this closes: Router is the only place RateLimit/
// TokenLimit are ever enforced (see router.go's eligible), so a lone
// --model-endpoint/--model configured alongside --model-rate-limit with
// no --model-profile at all used to return the bare *local.Guarded
// Chooser, silently making --model-rate-limit (and the newer
// --model-token-limit) do nothing.
func TestModelFlagsBuildRoutesALoneRateLimitedProfileThroughTheRouter(t *testing.T) {
	m := &modelFlags{endpoint: "http://127.0.0.1:9", model: "m", rateLimit: 1, rateWindow: time.Minute}
	adv, err := m.build()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	router, ok := adv.(*local.Router)
	if !ok {
		t.Fatalf("expected a lone profile with a real rate limit to go through the Router, got %T", adv)
	}
	if router.Profiles()[0].RateLimit != 1 {
		t.Fatalf("expected the rate limit to reach the Router's own profile, got %+v", router.Profiles()[0])
	}
}

// TestModelFlagsBuildRoutesALoneTokenLimitedProfileThroughTheRouter is
// the same fix, for --model-token-limit instead of --model-rate-limit.
func TestModelFlagsBuildRoutesALoneTokenLimitedProfileThroughTheRouter(t *testing.T) {
	m := &modelFlags{endpoint: "http://127.0.0.1:9", model: "m", tokenLimit: 100, tokenWindow: time.Minute}
	adv, err := m.build()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	router, ok := adv.(*local.Router)
	if !ok {
		t.Fatalf("expected a lone profile with a real token limit to go through the Router, got %T", adv)
	}
	if router.Profiles()[0].TokenLimit != 100 || router.Profiles()[0].TokenWindow != time.Minute {
		t.Fatalf("expected the token limit to reach the Router's own profile, got %+v", router.Profiles()[0])
	}
}

// TestModelFlagsBuildRoutesALoneTimeLimitedProfileThroughTheRouter is the
// same fix, for --model-time-limit instead of --model-rate-limit/
// --model-token-limit.
func TestModelFlagsBuildRoutesALoneTimeLimitedProfileThroughTheRouter(t *testing.T) {
	m := &modelFlags{endpoint: "http://127.0.0.1:9", model: "m", timeLimit: 5 * time.Minute, timeWindow: time.Hour}
	adv, err := m.build()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	router, ok := adv.(*local.Router)
	if !ok {
		t.Fatalf("expected a lone profile with a real time limit to go through the Router, got %T", adv)
	}
	if router.Profiles()[0].TimeLimit != 5*time.Minute || router.Profiles()[0].TimeWindow != time.Hour {
		t.Fatalf("expected the time limit to reach the Router's own profile, got %+v", router.Profiles()[0])
	}
}

func TestModelFlagsBuildAppliesTheGlobalTimeLimitToThePrimaryProfileOnly(t *testing.T) {
	m := &modelFlags{endpoint: "http://127.0.0.1:9", model: "m", timeLimit: 5 * time.Minute, timeWindow: time.Hour, profiles: []string{"endpoint=http://127.0.0.1:10,model=big,tier=1"}}
	adv, err := m.build()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	router, ok := adv.(*local.Router)
	if !ok {
		t.Fatalf("expected a *local.Router, got %T", adv)
	}
	if router.Profiles()[0].TimeLimit != 5*time.Minute || router.Profiles()[0].TimeWindow != time.Hour {
		t.Fatalf("expected the primary profile to carry the global time limit, got %+v", router.Profiles()[0])
	}
	if router.Profiles()[1].TimeLimit != 0 {
		t.Fatalf("expected the additional profile to stay unlimited absent its own timelimit=..., got %+v", router.Profiles()[1])
	}
}

func TestModelFlagsBuildAppliesTheGlobalTokenLimitToThePrimaryProfileOnly(t *testing.T) {
	m := &modelFlags{endpoint: "http://127.0.0.1:9", model: "m", tokenLimit: 200, tokenWindow: time.Minute, profiles: []string{"endpoint=http://127.0.0.1:10,model=big,tier=1"}}
	adv, err := m.build()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	router, ok := adv.(*local.Router)
	if !ok {
		t.Fatalf("expected a *local.Router, got %T", adv)
	}
	if router.Profiles()[0].TokenLimit != 200 || router.Profiles()[0].TokenWindow != time.Minute {
		t.Fatalf("expected the primary profile to carry the global token limit, got %+v", router.Profiles()[0])
	}
	if router.Profiles()[1].TokenLimit != 0 {
		t.Fatalf("expected the additional profile to stay unlimited absent its own tokenlimit=..., got %+v", router.Profiles()[1])
	}
}

func TestModelFlagsBuildAppliesTheGlobalRateLimitToThePrimaryProfileOnly(t *testing.T) {
	m := &modelFlags{endpoint: "http://127.0.0.1:9", model: "m", rateLimit: 3, rateWindow: time.Minute, profiles: []string{"endpoint=http://127.0.0.1:10,model=big,tier=1"}}
	adv, err := m.build()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	router, ok := adv.(*local.Router)
	if !ok {
		t.Fatalf("expected a *local.Router, got %T", adv)
	}
	if router.Profiles()[0].RateLimit != 3 || router.Profiles()[0].RateWindow != time.Minute {
		t.Fatalf("expected the primary profile to carry the global rate limit, got %+v", router.Profiles()[0])
	}
	if router.Profiles()[1].RateLimit != 0 {
		t.Fatalf("expected the additional profile to stay unlimited absent its own rate=..., got %+v", router.Profiles()[1])
	}
}

func TestModelFlagsBuildReturnsARouterForTwoOrMoreProfiles(t *testing.T) {
	m := &modelFlags{endpoint: "http://127.0.0.1:9", model: "m", profiles: []string{"endpoint=http://127.0.0.1:10,model=big,tier=1"}}
	adv, err := m.build()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := adv.(*local.Router); !ok {
		t.Fatalf("expected a *local.Router once a second profile is configured, got %T", adv)
	}
}

// TestInvestigateRoutesBetweenTwoRealModelProfiles proves the Router is
// genuinely reachable end-to-end through the CLI, not only through
// direct package-level construction: the small profile only ever
// answers "A" (satisfies a plain A/B choice), the big one only ever
// answers "C" -- offline replay data forces a non-adaptive, A/B-only
// decision here, so this mainly proves --model-profile/--model-escalate
// parse and wire correctly into a live two-profile Router.
func TestInvestigateRoutesBetweenTwoRealModelProfiles(t *testing.T) {
	small := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": "A"}}}})
	}))
	defer small.Close()
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": "C"}}}})
	}))
	defer big.Close()

	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"investigate", "deployment/checkout",
		"--file", "../../testdata/replay.json",
		"--adaptive",
		"--llm", "choice",
		"--model-endpoint", small.URL, "--model", "small-model",
		"--model-profile", "endpoint=" + big.URL + ",model=big-model,tier=1",
		"--model-escalate",
		"-o", "json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "local-model-advisory") {
		t.Fatalf("expected the Router's chosen profile to produce an honored decision, got %s", out.String())
	}
}
