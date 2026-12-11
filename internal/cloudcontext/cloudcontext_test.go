package cloudcontext

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func testClient(t *testing.T, handler http.HandlerFunc) dynamic.Interface {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	cfg := &rest.Config{Host: server.URL}
	client, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func nodeList(items string) string {
	return `{"apiVersion":"v1","kind":"NodeList","metadata":{},"items":[` + items + `]}`
}

func node(name, providerID string, labels string) string {
	return `{"apiVersion":"v1","kind":"Node","metadata":{"name":"` + name + `","labels":{` + labels + `}},"spec":{"providerID":"` + providerID + `"}}`
}

func TestDetectClassifiesKnownProviders(t *testing.T) {
	cases := []struct {
		providerID string
		want       string
	}{
		{"aws:///us-east-1a/i-abc123", "aws"},
		{"azure:///subscriptions/x/vm/y", "azure"},
		{"gce://project/zone/instance", "gcp"},
		{"oci://instance-id", "oci"},
		{"vsphere://uuid", "vsphere"},
		{"openstack:///uuid", "openstack"},
		{"digitalocean://123456", "digitalocean"},
		{"kind://docker/cluster/node", "kind"},
		{"", "unknown"},
		{"something-weird://x", "unrecognized"},
	}
	for _, c := range cases {
		t.Run(c.want, func(t *testing.T) {
			client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(nodeList(node("n1", c.providerID, ""))))
			})
			report, err := Detect(context.Background(), client)
			if err != nil {
				t.Fatal(err)
			}
			if len(report.Nodes) != 1 || report.Nodes[0].Provider != c.want {
				t.Fatalf("providerID %q: expected provider %q, got %+v", c.providerID, c.want, report.Nodes)
			}
			if len(report.Detected) != 1 || report.Detected[0] != c.want {
				t.Fatalf("expected Detected=[%q], got %v", c.want, report.Detected)
			}
		})
	}
}

func TestDetectExtractsRegionAndInstanceType(t *testing.T) {
	labels := `"topology.kubernetes.io/region":"us-east-1","node.kubernetes.io/instance-type":"m5.large","kubernetes.io/arch":"amd64"`
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(nodeList(node("n1", "aws:///us-east-1a/i-abc", labels))))
	})
	report, err := Detect(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	n := report.Nodes[0]
	if n.Region != "us-east-1" || n.InstanceType != "m5.large" || n.Architecture != "amd64" {
		t.Fatalf("unexpected node context: %+v", n)
	}
}

func TestDetectFallsBackToBetaLabels(t *testing.T) {
	labels := `"failure-domain.beta.kubernetes.io/region":"eu-west-1","beta.kubernetes.io/instance-type":"t2.micro"`
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(nodeList(node("n1", "aws:///eu-west-1a/i-abc", labels))))
	})
	report, err := Detect(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	n := report.Nodes[0]
	if n.Region != "eu-west-1" || n.InstanceType != "t2.micro" {
		t.Fatalf("expected fallback beta labels to be used, got %+v", n)
	}
}

func TestDetectDeduplicatesProvidersAndSortsNodes(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(nodeList(node("zzz", "aws:///x", "") + "," + node("aaa", "aws:///y", ""))))
	})
	report, err := Detect(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Detected) != 1 || report.Detected[0] != "aws" {
		t.Fatalf("expected deduplicated Detected=[aws], got %v", report.Detected)
	}
	if len(report.Nodes) != 2 || report.Nodes[0].Name != "aaa" || report.Nodes[1].Name != "zzz" {
		t.Fatalf("expected nodes sorted by name, got %+v", report.Nodes)
	}
}

func TestDetectAlwaysDisclaimsNoCloudAPICall(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(nodeList("")))
	})
	report, err := Detect(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if report.Disclaimer == "" {
		t.Fatal("expected a non-empty disclaimer on every report")
	}
}

// TestDetectPaginatesPastASinglePage reproduces a real gap: Detect used
// to make exactly one List call bounded by Limit, and simply NOTED a
// leftover Continue token as Partial without ever fetching the rest --
// so a cluster (or, here, a local simulation) with more Nodes than one
// page silently lost every Node past the first. 450 synthetic Nodes
// (more than two full pageSize=200 pages) are served across three real
// paginated requests, entirely locally -- no cloud API involved.
func TestDetectPaginatesPastASinglePage(t *testing.T) {
	const total = 450
	requests := 0
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		limit := 200
		if l := r.URL.Query().Get("limit"); l != "" {
			fmt.Sscanf(l, "%d", &limit)
		}
		offset := 0
		if c := r.URL.Query().Get("continue"); c != "" {
			fmt.Sscanf(c, "offset-%d", &offset)
		}
		end := offset + limit
		if end > total {
			end = total
		}
		var items []string
		for i := offset; i < end; i++ {
			items = append(items, node(fmt.Sprintf("n%04d", i), "kind://docker/cluster/node", ""))
		}
		w.Header().Set("Content-Type", "application/json")
		metadata := ""
		if end < total {
			metadata = fmt.Sprintf(`,"metadata":{"continue":"offset-%d"}`, end)
		}
		fmt.Fprintf(w, `{"apiVersion":"v1","kind":"NodeList","items":[%s]%s}`, strings.Join(items, ","), metadata)
	})
	report, err := Detect(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Nodes) != total {
		t.Fatalf("expected all %d Nodes across every page, got %d", total, len(report.Nodes))
	}
	if report.Partial {
		t.Fatalf("expected a fully-paginated walk under maxTotalNodes to NOT be marked partial, got %+v", report)
	}
	if requests < 3 {
		t.Fatalf("expected at least 3 real paginated requests for %d Nodes at pageSize=200, got %d", total, requests)
	}
}

func TestDetectReturnsErrorOnListFailure(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"apiVersion":"v1","kind":"Status","reason":"Forbidden","code":403}`))
	})
	if _, err := Detect(context.Background(), client); err == nil {
		t.Fatal("expected an error when Node list is forbidden")
	}
}
