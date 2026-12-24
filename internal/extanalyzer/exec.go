package extanalyzer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// execEnv is the whole environment of an exec analyzer: nothing of K8G's
// own environment (kubeconfig, cloud credentials, model keys) is inherited.
var execEnv = []string{
	"PATH=/usr/local/bin:/usr/bin:/bin",
	"LANG=C.UTF-8",
	"K8G_ANALYZER_PROTOCOL=" + ProtocolVersion,
}

// execWaitDelay bounds how long K8G waits for the output pipes after the
// process group was killed (a descendant could keep them open).
const execWaitDelay = time.Second

// execTransport runs a local program once per call, without a shell:
// "<path> describe" or "<path> analyze", with the request as protobuf JSON
// on stdin and the response as protobuf JSON on stdout.
type execTransport struct {
	name string
	path string
}

func newExecTransport(s Spec) (*execTransport, error) {
	if _, err := checkExecutable(s.Target); err != nil {
		return nil, fmt.Errorf("external analyzer %s: %w", s.Name, err)
	}
	return &execTransport{name: s.Name, path: s.Target}, nil
}

func (e *execTransport) Describe(ctx context.Context, req *pb.DescribeRequest) (*pb.DescribeResponse, error) {
	out := &pb.DescribeResponse{}
	return out, e.run(ctx, "describe", req, out)
}

func (e *execTransport) Analyze(ctx context.Context, req *pb.AnalyzeRequest) (*pb.AnalyzeResponse, error) {
	out := &pb.AnalyzeResponse{}
	return out, e.run(ctx, "analyze", req, out)
}

// Routines is not offered over exec: the capability is ignored there.
func (e *execTransport) Routines(context.Context, *pb.RoutinesRequest) (*pb.RoutinesResponse, error) {
	return nil, fail(reasonProtocol, errors.New("routines are only served over gRPC"))
}

func (e *execTransport) Close() error { return nil }

func (e *execTransport) run(ctx context.Context, verb string, req, resp proto.Message) error {
	// Checked again on every call: the file may have changed since startup.
	// The checked, resolved path is what runs, not e.path, which may be a
	// symlink someone else can repoint (see checkExecutable).
	resolved, err := checkExecutable(e.path)
	if err != nil {
		return fail(reasonError, err)
	}
	input, err := protojson.Marshal(req)
	if err != nil {
		return fail(reasonError, err)
	}
	if len(input) > MaxSendBytes {
		return fail(reasonRequestTooLarge, fmt.Errorf("request is %d bytes, over %d", len(input), MaxSendBytes))
	}
	dir, err := os.MkdirTemp("", "k8g-analyzer-")
	if err != nil {
		return fail(reasonError, err)
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// #nosec G204 -- the path is an explicit operator opt-in
	// (--external-analyzer-exec), resolved and checked by checkExecutable;
	// no shell is involved and the only argument is a fixed verb.
	cmd := exec.CommandContext(ctx, resolved, verb)
	cmd.Env = execEnv
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(input)
	stdout := &cappedBuffer{limit: MaxRecvBytes, onOverflow: cancel}
	stderr := &cappedBuffer{limit: maxStderrBytes}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = execWaitDelay
	isolateProcessGroup(cmd)
	runErr := cmd.Run()
	// Whatever happened, nothing the program started outlives the call:
	// under watch a leftover child would leak once per pass.
	killProcessGroup(cmd)
	if errors.Is(runErr, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		// The program exited 0 but a child it left behind held stdout
		// open; its pipes were closed after execWaitDelay and the child
		// killed above. What was written is judged like any output.
		runErr = nil
	}
	if stderr.Len() > 0 {
		logx.From(ctx).Named("extanalyzer").Debugf("external analyzer %s %s stderr: %s", e.name, verb, sanitize(stderr.String(), maxStderrLogRunes))
	}
	switch {
	case stdout.overflow:
		return fail(reasonOutputTooLarge, fmt.Errorf("stdout exceeded %d bytes", MaxRecvBytes))
	case ctx.Err() != nil && errors.Is(context.Cause(ctx), context.DeadlineExceeded):
		return fail(reasonTimeout, ctx.Err())
	case runErr != nil:
		return fail(reasonError, fmt.Errorf("%s failed: %s", verb, sanitize(runErr.Error(), 200)))
	}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(stdout.Bytes(), resp); err != nil {
		return fail(reasonInvalidResponse, fmt.Errorf("stdout is not a valid %s JSON message: %s", resp.ProtoReflect().Descriptor().Name(), sanitize(err.Error(), 200)))
	}
	return nil
}

// cappedBuffer keeps at most limit bytes. Past the limit it records the
// overflow, calls onOverflow once and keeps discarding, so the writer never
// blocks the child. It deliberately has no ReadFrom method, so io.Copy
// cannot bypass the limit.
type cappedBuffer struct {
	buf        bytes.Buffer
	limit      int
	overflow   bool
	onOverflow func()
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.limit - c.buf.Len(); room < len(p) {
		if room > 0 {
			c.buf.Write(p[:room])
		}
		if !c.overflow {
			c.overflow = true
			if c.onOverflow != nil {
				c.onOverflow()
			}
		}
		return len(p), nil
	}
	return c.buf.Write(p)
}

func (c *cappedBuffer) Len() int       { return c.buf.Len() }
func (c *cappedBuffer) Bytes() []byte  { return c.buf.Bytes() }
func (c *cappedBuffer) String() string { return c.buf.String() }

// isWritableByOthers reports group or world write permission.
func isWritableByOthers(mode os.FileMode) bool { return mode.Perm()&0o022 != 0 }
