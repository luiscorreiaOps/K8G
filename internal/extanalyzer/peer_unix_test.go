//go:build unix

package extanalyzer

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
	"google.golang.org/grpc"
)

// serveAt serves s on a Unix socket at path.
func serveAt(t *testing.T, path string, s *fakeServer) {
	t.Helper()
	lis, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterAnalyzerServer(srv, s)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
}

// socketDir is a fresh directory with a short path (Unix socket paths are
// limited to about 100 bytes) and the given mode.
func socketDir(t *testing.T, mode os.FileMode) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "k8g-peer")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	chmod(t, dir, mode)
	return dir
}

func uidSpec(name, target string, uid uint32) Spec {
	s := grpcSpec(name, target)
	s.PeerUID = &uid
	return s
}

func refusedAsUntrusted(t *testing.T, r *Runner, name string, s *fakeServer) {
	t.Helper()
	rep := analyze(t, r, testBundle())
	c := coverageFor(rep, name)
	if c == nil || c.Status != "unavailable" || c.Reason != "external-analyzer-untrusted-peer" || rep.Status != "partial" {
		t.Fatalf("coverage %+v status %s limitations %v", rep.Coverage, rep.Status, rep.Limitations)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.describes != 0 || len(s.requests) != 0 {
		t.Fatalf("the refused server was called: %d describes, %d analyze requests", s.describes, len(s.requests))
	}
}

// A socket that is not served by the declared UID is refused before any
// evidence is sent. The test cannot start a server as another user, so it
// declares a UID other than its own: the socket file's owner and, on
// Linux, the server's SO_PEERCRED UID both differ from it.
func TestSocketServedByAnotherUIDIsRefused(t *testing.T) {
	s := &fakeServer{describe: deploymentDescription(), analyze: func(*pb.AnalyzeRequest) *pb.AnalyzeResponse { return ok() }}
	path := filepath.Join(socketDir(t, 0o700), "a.sock")
	serveAt(t, path, s)
	other := uint32(os.Getuid()) + 1 // #nosec G115 -- test UID
	r := newRunner(t, Options{Timeout: 5 * time.Second}, uidSpec("impostor", "unix://"+path, other))
	started := time.Now()
	refusedAsUntrusted(t, r, "impostor", s)
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("refusal waited %s for the deadline", elapsed)
	}
	// The dialer gRPC uses refuses it too, not only the check before a call.
	peer := unixPeer{path: path, uid: &other}
	if c, err := peer.dial(t.Context()); err == nil {
		_ = c.Close()
		t.Fatal("dialer connected to a socket of another UID")
	}
}

// The declared UID is accepted when it is the server's, and on Linux the
// kernel reports the server's UID on the connection.
func TestSocketServedByDeclaredUIDIsAccepted(t *testing.T) {
	s := &fakeServer{describe: deploymentDescription(), analyze: func(*pb.AnalyzeRequest) *pb.AnalyzeResponse { return ok() }}
	path := filepath.Join(socketDir(t, 0o700), "a.sock")
	serveAt(t, path, s)
	self := uint32(os.Getuid()) // #nosec G115 -- test UID
	r := newRunner(t, Options{Timeout: 5 * time.Second}, uidSpec("mine", "unix://"+path, self))
	rep := analyze(t, r, testBundle())
	if coverageFor(rep, "mine") != nil || s.analyzeCalls() != 1 {
		t.Fatalf("coverage %+v limitations %v", rep.Coverage, rep.Limitations)
	}
	if runtime.GOOS != "linux" {
		return
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if uid, err := peerUID(c); err != nil || uid != self {
		t.Fatalf("peer UID %d %v, want %d", uid, err, self)
	}
}

// Without a declared UID, a socket in a directory group or others can
// write (not sticky) is refused: anyone there could have replaced it. A
// declared UID checked on the connection (Linux) makes such a directory,
// like a Pod emptyDir, acceptable. A symlink is never followed.
func TestSocketFileAndDirectoryChecks(t *testing.T) {
	s := &fakeServer{describe: deploymentDescription(), analyze: func(*pb.AnalyzeRequest) *pb.AnalyzeResponse { return ok() }}
	open := socketDir(t, 0o777)
	path := filepath.Join(open, "a.sock")
	serveAt(t, path, s)
	refusedAsUntrusted(t, newRunner(t, Options{Timeout: 5 * time.Second}, grpcSpec("open", "unix://"+path)), "open", s)
	if runtime.GOOS == "linux" {
		self := uint32(os.Getuid()) // #nosec G115 -- test UID
		rep := analyze(t, newRunner(t, Options{Timeout: 5 * time.Second}, uidSpec("pinned", "unix://"+path, self)), testBundle())
		if coverageFor(rep, "pinned") != nil {
			t.Fatalf("coverage %+v limitations %v", rep.Coverage, rep.Limitations)
		}
	}
	link := filepath.Join(socketDir(t, 0o700), "link.sock")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := checkSocketFile(link, nil); err == nil || !strings.Contains(err.Error(), "not a Unix socket") {
		t.Fatalf("symlink accepted: %v", err)
	}
}

func TestPeerUIDFlagValue(t *testing.T) {
	if name, uid, err := ParsePeerUID("learned=65533"); err != nil || name != "learned" || uid != 65533 {
		t.Fatalf("%s %d %v", name, uid, err)
	}
	for _, bad := range []string{"learned", "learned=", "learned=-1", "learned=x", "Bad=1", "a=4294967296", "a=2147483648"} {
		if _, _, err := ParsePeerUID(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	uid := uint32(1)
	for _, s := range []Spec{
		{Name: "a", Transport: TransportGRPC, Target: "127.0.0.1:9000", PeerUID: &uid},
		{Name: "a", Transport: TransportExec, Target: "/bin/true", PeerUID: &uid},
	} {
		if err := s.validate(); err == nil {
			t.Fatalf("UID accepted for %+v", s)
		}
	}
}

// TestSocketIsDialedWhereItWasChecked: a directory reached through a
// symlink is resolved once; the check and the dial use the resolved path,
// so repointing the symlink after the check cannot send the connection to
// a socket that was never checked.
func TestSocketIsDialedWhereItWasChecked(t *testing.T) {
	real := socketDir(t, 0o700)
	sock := filepath.Join(real, "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	link := filepath.Join(t.TempDir(), "dir")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	got, err := checkSocketFile(filepath.Join(link, "a.sock"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(sock)
	if got != want {
		t.Fatalf("dial path %q, want the checked path %q", got, want)
	}
	// Repointing the link at an open directory now changes nothing for a
	// path already checked, and a new check of it is refused.
	open := socketDir(t, 0o777)
	other, err := net.Listen("unix", filepath.Join(open, "a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(open, link); err != nil {
		t.Fatal(err)
	}
	if _, err := checkSocketFile(filepath.Join(link, "a.sock"), nil); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("an open directory behind a symlink was accepted: %v", err)
	}
}
