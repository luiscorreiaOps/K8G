package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestParseEndpoint(t *testing.T) {
	e, err := parseEndpoint("Deployment/api", "shop")
	if err != nil || e.Kind != "Deployment" || e.Namespace != "shop" || e.Name != "api" {
		t.Fatalf("%+v %v", e, err)
	}
	if e, err = parseEndpoint("ops/pod/probe", "shop"); err != nil || e.Namespace != "ops" || e.Kind != "Pod" {
		t.Fatalf("%+v %v", e, err)
	}
	for _, bad := range []string{"api", "configmap/api", "a/b/c/d", "/deployment/x"} {
		if _, err := parseEndpoint(bad, "shop"); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestReachCommandDeniedByDefaultDeny(t *testing.T) {
	var coverage []domain.Coverage
	for _, r := range collector.Resources {
		if r.Resource == "pods" || r.Resource == "networkpolicies" {
			coverage = append(coverage, domain.Coverage{Resource: r.String(), Namespace: "shop", Status: "complete"})
		}
	}
	pod := func(name, app string) domain.Evidence {
		return domain.Evidence{ID: name, Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Pod", Namespace: "shop", Name: name}, Phase: "Running", Labels: map[string]string{domain.Hash("app"): domain.Hash(app)}}}
	}
	b := domain.Bundle{Namespace: "shop", Coverage: coverage, Evidence: []domain.Evidence{
		pod("web-0", "web"), pod("api-0", "api"),
		{ID: "np", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "NetworkPolicy", Namespace: "shop", Name: "deny-all"}, NetPolPolicyTypes: []string{"Ingress"}}},
	}}
	ns, all, output := "shop", false, "table"
	var out bytes.Buffer
	cmd := reachCommand(&out, &output, &ns, &all, func(context.Context) (domain.Bundle, error) { return b, nil })
	cmd.SetArgs([]string{"pod/web-0", "pod/api-0", "--port", "8080"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "DENIED: shop/Pod/web-0 -> shop/Pod/api-0 TCP/8080") || !strings.Contains(out.String(), "ingress isolated by deny-all") {
		t.Fatalf("output:\n%s", out.String())
	}
	cmd = reachCommand(&out, &output, &ns, &all, nil)
	cmd.SetArgs([]string{"pod/web-0", "ops/pod/x", "--port", "8080"})
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	if err := cmd.Execute(); err == nil {
		t.Fatal("cross-namespace live check without --all-namespaces accepted")
	}
}

func TestReachCommandReportsL7Restriction(t *testing.T) {
	var coverage []domain.Coverage
	for _, r := range collector.Resources {
		if r.Resource == "pods" || r.Resource == "networkpolicies" {
			coverage = append(coverage, domain.Coverage{Resource: r.String(), Namespace: "shop", Status: "complete"})
		}
	}
	pod := func(name, app string) domain.Evidence {
		return domain.Evidence{ID: name, Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Pod", Namespace: "shop", Name: name}, Phase: "Running", Labels: map[string]string{domain.Hash("app"): domain.Hash(app)}}}
	}
	b := domain.Bundle{Namespace: "shop", Coverage: coverage, Evidence: []domain.Evidence{
		pod("web-0", "web"), pod("api-0", "api"),
		{ID: "cnp", Observation: domain.Observation{Ref: domain.ResourceRef{APIVersion: "cilium.io/v2", Kind: "CiliumNetworkPolicy", Namespace: "shop", Name: "api-http"}, NetPolPolicyTypes: []string{"Ingress"},
			NetPolIngress: []domain.NetPolRule{{Ports: []domain.NetPolPort{{Protocol: "TCP", Port: "8080", L7: []string{"HTTP method=GET path=/healthz"}}}}}}},
	}}
	ns, all, output := "shop", false, "table"
	var out bytes.Buffer
	cmd := reachCommand(&out, &output, &ns, &all, func(context.Context) (domain.Bundle, error) { return b, nil })
	cmd.SetArgs([]string{"pod/web-0", "pod/api-0", "--port", "8080"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.HasPrefix(got, "L7-RESTRICTED: ") || !strings.Contains(got, "restricted by L7 rules") || !strings.Contains(got, "L7: HTTP method=GET path=/healthz") || !strings.Contains(got, "Policy semantics: cilium") {
		t.Fatalf("output:\n%s", got)
	}
}
