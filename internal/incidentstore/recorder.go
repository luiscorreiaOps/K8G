package incidentstore

import (
	"fmt"
	"os"
	"strings"
	"sync"
)

// serviceAccountNamespaceFile is where Kubernetes (and the Helm chart's
// projected volume) puts the Pod's namespace.
const serviceAccountNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// recorderEnv is what recorderIdentity reads, so tests can supply it.
type recorderEnv struct {
	getenv   func(string) string
	readFile func(string) ([]byte, error)
	hostname func() (string, error)
	osUser   func() string
	uid      int
}

var (
	recorderOnce  sync.Once
	recorderValue string
)

// recorder is the identity of the process writing case events, recorded
// as recorded_by whatever actor a command was given. It is attribution,
// not proof: anyone who can write the database can write any row.
func recorder() string {
	recorderOnce.Do(func() {
		recorderValue = recorderIdentity(recorderEnv{getenv: os.Getenv, readFile: os.ReadFile, hostname: os.Hostname, osUser: principal, uid: os.Getuid()})
	})
	return recorderValue
}

// recorderIdentity names the Pod when the process runs in a cluster
// (KUBERNETES_SERVICE_HOST is set and the service account namespace file
// exists): "k8s:pod/<namespace>/<pod>", plus " sa=<name>" when the Pod
// declares K8G_POD_SERVICE_ACCOUNT through the downward API. The Pod name
// is K8G_POD_NAME (downward API) or else the hostname, which Kubernetes
// sets to the Pod name. Elsewhere it is the operating-system user
// ("os:<user>", or "os:uid=<n>" when the user has no name, as in a
// container without a passwd entry). Nothing here reads a token or calls
// the API server.
func recorderIdentity(env recorderEnv) string {
	if env.getenv("KUBERNETES_SERVICE_HOST") != "" {
		if raw, err := env.readFile(serviceAccountNamespaceFile); err == nil {
			ns := dnsText(string(raw))
			pod := dnsText(env.getenv("K8G_POD_NAME"))
			if pod == "" {
				if h, err := env.hostname(); err == nil {
					pod = dnsText(h)
				}
			}
			if ns != "" && pod != "" {
				id := "k8s:pod/" + ns + "/" + pod
				if sa := dnsText(env.getenv("K8G_POD_SERVICE_ACCOUNT")); sa != "" {
					id += " sa=" + sa
				}
				return id
			}
		}
	}
	if u := env.osUser(); u != "" && u != "os:unknown" {
		return u
	}
	return fmt.Sprintf("os:uid=%d", env.uid)
}

// dnsText keeps the characters of a Kubernetes name (lowercase letters,
// digits, '-' and '.'), at most 253 of them.
func dnsText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			return r
		}
		return -1
	}, strings.ToLower(strings.TrimSpace(s)))
	if len(s) > 253 {
		s = s[:253]
	}
	return s
}
