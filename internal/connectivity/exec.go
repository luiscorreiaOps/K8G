package connectivity

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
)

// execProbeScript is a POSIX sh script that receives host and port as
// positional arguments ($1, $2), never by interpolation, so they cannot be
// parsed as shell syntax. It uses the first available of bash /dev/tcp, nc
// and python3, and reports inconclusive when none exists (common in
// distroless images).
const execProbeScript = `
host="$1"
port="$2"
if command -v bash >/dev/null 2>&1; then
  if bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$host" "$port" 2>/dev/null; then
    echo "k8g-probe-result:reachable:bash-devtcp"
    exit 0
  fi
  echo "k8g-probe-result:refused:bash-devtcp"
  exit 0
fi
if command -v nc >/dev/null 2>&1; then
  if nc -z -w 3 "$host" "$port" 2>/dev/null; then
    echo "k8g-probe-result:reachable:nc"
    exit 0
  fi
  echo "k8g-probe-result:refused:nc"
  exit 0
fi
if command -v python3 >/dev/null 2>&1; then
  python3 - "$host" "$port" <<'EOF'
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3)
try:
    s.connect((host, port))
    print("k8g-probe-result:reachable:python3")
except socket.timeout:
    print("k8g-probe-result:timeout:python3")
except OSError as e:
    print("k8g-probe-result:refused:python3")
finally:
    s.close()
EOF
  exit 0
fi
echo "k8g-probe-result:inconclusive:no-tool-available"
`

// ExecProbe implements planner.ExternalProbe by running execProbeScript in
// an existing container through the pods/exec subresource. It needs the
// least RBAC of the three mechanisms (it creates nothing) but requires a
// shell in the target image; without one the result is inconclusive.
//
// The query is "namespace/pod/container->host:port" (see FormatExecQuery).
// The limit argument is ignored; Query returns one result line.
type ExecProbe struct {
	Config    *rest.Config
	Clientset kubernetes.Interface
	// Timeout bounds the exec stream and should be shorter than the
	// caller's NamedProbe.Timeout. Zero means 10 seconds.
	Timeout time.Duration
}

// FormatExecQuery builds the query string ExecProbe.Query accepts.
func FormatExecQuery(namespace, pod, container, hostPort string) string {
	return namespace + "/" + pod + "/" + container + "->" + hostPort
}

func (p ExecProbe) Query(ctx context.Context, query string, _ int) ([]string, error) {
	namespace, pod, container, hostPort, err := parseExecQuery(query)
	if err != nil {
		return nil, err
	}
	host, port, err := SplitHostPort(hostPort)
	if err != nil {
		return nil, err
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req := p.Clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Name(pod).
		Namespace(namespace).
		SubResource("exec")
	req.VersionedParams(&corev1.PodExecOptions{
		Container: container,
		Command:   []string{"sh", "-c", execProbeScript, "sh", host, port},
		Stdout:    true,
		Stderr:    true,
	}, scheme.ParameterCodec)

	executor, err := remotecommand.NewSPDYExecutor(p.Config, "POST", req.URL())
	if err != nil {
		return nil, fmt.Errorf("connectivity: build exec executor: %w", err)
	}
	var stdout, stderr bytes.Buffer
	streamErr := executor.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if streamErr != nil && stdout.Len() == 0 {
		return []string{FormatResultLine(StatusError, "exec stream failed: "+streamErr.Error())}, nil
	}
	status, detail := ParseResultLine(stdout.String())
	return []string{FormatResultLine(status, detail)}, nil
}

func parseExecQuery(query string) (namespace, pod, container, hostPort string, err error) {
	arrow := strings.Index(query, "->")
	if arrow < 0 {
		return "", "", "", "", fmt.Errorf("connectivity: malformed exec query %q, want namespace/pod/container->host:port", query)
	}
	target, hostPort := query[:arrow], query[arrow+2:]
	parts := strings.SplitN(target, "/", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", "", fmt.Errorf("connectivity: malformed exec query %q, want namespace/pod/container->host:port", query)
	}
	return parts[0], parts[1], parts[2], hostPort, nil
}
