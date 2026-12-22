package selector

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func labels(known map[string]string, unknown ...string) Labels {
	return func(key string) (string, bool, bool) {
		for _, u := range unknown {
			if u == key {
				return "", false, false
			}
		}
		v, ok := known[key]
		return v, ok, true
	}
}

func TestParseAndEval(t *testing.T) {
	pod := labels(map[string]string{"app": "api", "tier": "back", "env": "prod"}, "team")
	cases := []struct {
		sel  string
		want State
	}{
		{"", Yes},
		{"all()", Yes},
		{"global()", No},
		{"app == 'api'", Yes},
		{`app == "web"`, No},
		{"app != 'web'", Yes},
		{"missing != 'x'", Yes},
		{"missing == 'x'", No},
		{"has(app)", Yes},
		{"!has(app)", No},
		{"has(missing)", No},
		{"!has(missing)", Yes},
		{"app in {'web', 'api'}", Yes},
		{"app in {}", No},
		{"app not in {'web'}", Yes},
		{"missing not in {'web'}", Yes},
		{"app == 'api' && tier == 'back'", Yes},
		{"app == 'api' && tier == 'front'", No},
		{"app == 'web' || tier == 'back'", Yes},
		{"app == 'web' || (tier == 'back' && env == 'dev')", No},
		{"!(app == 'web') && has(env)", Yes},
		{"app == 'a' || app == 'b' || app == 'api'", Yes},
		{"app contains 'p'", Yes},
		{"app starts with 'ap'", Yes},
		{"app ends with 'x'", No},
		// Three-valued logic over an unknown label.
		{"team == 'ops'", Unknown},
		{"has(team)", Unknown},
		{"team == 'ops' && app == 'web'", No},
		{"team == 'ops' || app == 'api'", Yes},
		{"team == 'ops' && app == 'api'", Unknown},
		{"!(team == 'ops')", Unknown},
	}
	for _, c := range cases {
		e, err := Parse(c.sel)
		if err != nil {
			t.Fatalf("%q: %v", c.sel, err)
		}
		if got := e.Eval(pod); got != c.want {
			t.Errorf("%q: got %v, want %v", c.sel, got, c.want)
		}
		// String round-trips to an equivalent expression.
		again, err := Parse(e.String())
		if err != nil || again.Eval(pod) != c.want {
			t.Errorf("%q: round trip %q: %v", c.sel, e.String(), err)
		}
	}
}

func TestPrecedence(t *testing.T) {
	// && binds tighter than ||.
	e, err := Parse("a == '1' || b == '1' && c == '1'")
	if err != nil {
		t.Fatal(err)
	}
	if e.Op != "||" || e.Kids[1].Op != "&&" {
		t.Fatalf("tree %q", e.String())
	}
	if e.Eval(labels(map[string]string{"a": "1"})) != Yes {
		t.Fatal("a alone must match")
	}
	if e.Eval(labels(map[string]string{"b": "1"})) != No {
		t.Fatal("b without c must not match")
	}
}

func TestParseErrors(t *testing.T) {
	for _, bad := range []string{
		"app ==", "app == api", "app = 'x'", "(app == 'x'", "app == 'x')", "has(app", "has()",
		"app in {'a' 'b'}", "app not {'a'}", "all(", "app == 'x' &&", "app starts 'x'", "&& app == 'x'",
		"app == 'unterminated", strings.Repeat("(", 101) + "all()" + strings.Repeat(")", 101), strings.Repeat("a", 1025),
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestHashed(t *testing.T) {
	e, _ := Parse("app in {'web', 'api'} && !has(canary) && projectcalico.org/name != 'kube-system'")
	h, err := e.Hashed(hash)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(h.String(), "web") || strings.Contains(h.String(), "canary") {
		t.Fatalf("raw labels leak: %s", h.String())
	}
	pod := labels(map[string]string{hash("app"): hash("api"), hash("projectcalico.org/name"): hash("shop")})
	parsed, err := Parse(h.String())
	if err != nil || parsed.Eval(pod) != Yes {
		t.Fatalf("hashed %q: %v", h.String(), err)
	}
	for _, sub := range []string{"app contains 'x'", "app starts with 'x'", "has(a) && b ends with 'x'"} {
		e, _ := Parse(sub)
		if _, err := e.Hashed(hash); err == nil {
			t.Errorf("%q: substring operator hashed", sub)
		}
	}
}

func TestFromLabelSelector(t *testing.T) {
	cases := []struct {
		labels map[string]string
		reqs   []Requirement
		pod    map[string]string
		want   State
	}{
		{nil, nil, map[string]string{"a": "1"}, Yes},
		{map[string]string{"app": "api"}, nil, map[string]string{"app": "api"}, Yes},
		{map[string]string{"app": "api", "tier": "x"}, nil, map[string]string{"app": "api"}, No},
		{nil, []Requirement{{"env", "In", []string{"prod", "stage"}}}, map[string]string{"env": "stage"}, Yes},
		{nil, []Requirement{{"env", "NotIn", []string{"prod"}}}, map[string]string{}, Yes},
		{nil, []Requirement{{"env", "NotIn", []string{"prod"}}}, map[string]string{"env": "prod"}, No},
		{nil, []Requirement{{"env", "Exists", nil}}, map[string]string{}, No},
		{nil, []Requirement{{"env", "DoesNotExist", nil}}, map[string]string{}, Yes},
	}
	for i, c := range cases {
		e, err := FromLabelSelector(c.labels, c.reqs)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.Eval(labels(c.pod)); got != c.want {
			t.Errorf("case %d (%s): got %v, want %v", i, e.String(), got, c.want)
		}
	}
	if _, err := FromLabelSelector(nil, []Requirement{{"a", "Gt", []string{"1"}}}); err == nil {
		t.Fatal("unknown operator accepted")
	}
}
