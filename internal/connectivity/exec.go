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

// execProbeScript is a POSIX sh script, passed to the target container's
// shell entirely via positional arguments ($1=host, $2=port) -- never via
// string interpolation -- so a hostile or malformed host:port value can
// never be interpreted as shell syntax. It tries, in order, bash's /dev/tcp
// pseudo-device, then nc, then python3's socket module, and reports
// StatusInconclusive if none of those tools exist in the target container
// (expected for minimal/distroless application images) rather than ever
// guessing at reachability.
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

// ExecProbe implements planner.ExternalProbe by running execProbeScript
// inside an already-running container via the pods/exec subresource. This
// is the narrowest-RBAC of the three C2 connectivity mechanisms -- it
// creates and patches nothing, only attaches to a command execution in a
// container that already exists -- but it depends on a shell (or python3)
// being present in the target image, which a distroless/scratch-based
// application image will not have; that case is reported as
// StatusInconclusive, never as a false negative.
//
// Query must be formatted as "namespace/pod/container->host:port" (see
// FormatExecQuery). Limit is accepted to satisfy planner.ExternalProbe but
// ignored: this probe always returns exactly one result line.
type ExecProbe struct {
	Config    *rest.Config
	Clientset kubernetes.Interface
	// Timeout bounds the exec stream itself, distinct from (and
	// expected to be shorter than) any NamedProbe.Timeout the caller
	// also sets; zero means 10 seconds.
	Timeout time.Duration
}

// FormatExecQuery builds the one query string ExecProbe.Query accepts.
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
