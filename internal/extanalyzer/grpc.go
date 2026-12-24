package extanalyzer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/status"
)

// transport is one analyzer connection. Implementations bound message
// sizes; the caller bounds time with ctx.
type transport interface {
	Describe(ctx context.Context, req *pb.DescribeRequest) (*pb.DescribeResponse, error)
	Analyze(ctx context.Context, req *pb.AnalyzeRequest) (*pb.AnalyzeResponse, error)
	Routines(ctx context.Context, req *pb.RoutinesRequest) (*pb.RoutinesResponse, error)
	Close() error
}

// failure is an analyzer error with a stable reason, used as the coverage
// reason of the unavailable entry.
type failure struct {
	reason string
	err    error
}

func (f *failure) Error() string { return f.reason + ": " + f.err.Error() }
func (f *failure) Unwrap() error { return f.err }

func fail(reason string, err error) error { return &failure{reason: reason, err: err} }

// Failure reasons.
const (
	reasonTimeout         = "timeout"
	reasonUnavailable     = "unavailable"
	reasonError           = "error"
	reasonInvalidResponse = "invalid-response"
	reasonOutputTooLarge  = "output-too-large"
	reasonRequestTooLarge = "request-too-large"
	reasonProtocol        = "protocol-mismatch"
	reasonAnalyzerError   = "analyzer-error"
	reasonUntrustedPeer   = "untrusted-peer"
)

func reasonOf(err error) string {
	var f *failure
	if errors.As(err, &f) {
		return f.reason
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return reasonTimeout
	}
	return reasonError
}

type grpcTransport struct {
	conn   *grpc.ClientConn
	client pb.AnalyzerClient
	// peer is the Unix socket, checked before every call; nil for TCP.
	peer *unixPeer
}

func splitHostPort(target string) (string, int, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return "", 0, errors.New("gRPC target must be unix:///path or host:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("gRPC target port must be 1-65535")
	}
	if strings.ContainsAny(host, "/?#@") {
		return "", 0, errors.New("gRPC target host is invalid")
	}
	return host, port, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// newGRPCTransport builds a client without connecting. Unix sockets and
// loopback addresses without a CA use local credentials (which refuse a
// non-local peer); any other address requires TLS with o.CAFile. A Unix
// socket is dialed through unixPeer, which checks the socket file and the
// server's UID on every connection.
func newGRPCTransport(s Spec, o Options) (*grpcTransport, error) {
	target := s.Target
	var creds credentials.TransportCredentials
	var peer *unixPeer
	var dialOpts []grpc.DialOption
	if path, ok := strings.CutPrefix(target, "unix://"); ok {
		creds = local.NewCredentials()
		peer = &unixPeer{path: path, uid: s.PeerUID}
		// The dialer ignores the address: the target only names the
		// authority, as gRPC's own unix resolver does.
		target = "passthrough:///localhost"
		dialOpts = append(dialOpts, grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return peer.dial(ctx)
		}))
	} else {
		host, _, err := splitHostPort(target)
		if err != nil {
			return nil, err
		}
		target = "passthrough:///" + target
		switch {
		case o.CAFile != "":
			cfg, err := clientTLS(host, o)
			if err != nil {
				return nil, err
			}
			creds = credentials.NewTLS(cfg)
		case isLoopback(host):
			creds = local.NewCredentials()
		default:
			return nil, fmt.Errorf("external analyzer %s: a non-loopback gRPC target requires TLS (--external-analyzer-ca)", s.Name)
		}
	}
	conn, err := grpc.NewClient(target, append(dialOpts,
		grpc.WithTransportCredentials(creds),
		grpc.WithNoProxy(),
		grpc.WithDisableRetry(),
		grpc.WithDisableServiceConfig(),
		grpc.WithUserAgent("k8g-extanalyzer/"+ProtocolVersion),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(MaxSendBytes), grpc.MaxCallRecvMsgSize(MaxRecvBytes)),
	)...)
	if err != nil {
		return nil, fmt.Errorf("external analyzer %s: %w", s.Name, err)
	}
	return &grpcTransport{conn: conn, client: pb.NewAnalyzerClient(conn), peer: peer}, nil
}

func clientTLS(host string, o Options) (*tls.Config, error) {
	pem, err := os.ReadFile(o.CAFile)
	if err != nil {
		return nil, fmt.Errorf("cannot read external analyzer CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("external analyzer CA file has no PEM certificate")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: host}
	if o.CertFile != "" {
		pair, err := tls.LoadX509KeyPair(o.CertFile, o.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("cannot load external analyzer client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}

// call runs fn, waiting for the connection to become ready within ctx, and
// retries once when the analyzer was unavailable and time remains.
func grpcCall[T any](ctx context.Context, fn func(context.Context, ...grpc.CallOption) (T, error)) (T, error) {
	out, err := fn(ctx, grpc.WaitForReady(true))
	if status.Code(err) == codes.Unavailable && ctx.Err() == nil {
		out, err = fn(ctx, grpc.WaitForReady(true))
	}
	if err != nil {
		var zero T
		return zero, grpcFailure(ctx, err)
	}
	return out, nil
}

func grpcFailure(ctx context.Context, err error) error {
	switch status.Code(err) {
	case codes.DeadlineExceeded:
		return fail(reasonTimeout, err)
	case codes.Canceled:
		if ctx.Err() != nil {
			return fail(reasonTimeout, err)
		}
	case codes.Unavailable:
		return fail(reasonUnavailable, err)
	case codes.ResourceExhausted:
		return fail(reasonOutputTooLarge, err)
	}
	return fail(reasonError, err)
}

// verify refuses an untrusted Unix socket before a call; see
// unixPeer.verify.
func (g *grpcTransport) verify(ctx context.Context) error {
	if g.peer == nil {
		return nil
	}
	return g.peer.verify(ctx)
}

func (g *grpcTransport) Describe(ctx context.Context, req *pb.DescribeRequest) (*pb.DescribeResponse, error) {
	if err := g.verify(ctx); err != nil {
		return nil, err
	}
	return grpcCall(ctx, func(ctx context.Context, opts ...grpc.CallOption) (*pb.DescribeResponse, error) {
		return g.client.Describe(ctx, req, opts...)
	})
}

func (g *grpcTransport) Analyze(ctx context.Context, req *pb.AnalyzeRequest) (*pb.AnalyzeResponse, error) {
	if err := g.verify(ctx); err != nil {
		return nil, err
	}
	return grpcCall(ctx, func(ctx context.Context, opts ...grpc.CallOption) (*pb.AnalyzeResponse, error) {
		return g.client.Analyze(ctx, req, opts...)
	})
}

func (g *grpcTransport) Routines(ctx context.Context, req *pb.RoutinesRequest) (*pb.RoutinesResponse, error) {
	if err := g.verify(ctx); err != nil {
		return nil, err
	}
	return grpcCall(ctx, func(ctx context.Context, opts ...grpc.CallOption) (*pb.RoutinesResponse, error) {
		return g.client.Routines(ctx, req, opts...)
	})
}

func (g *grpcTransport) Close() error { return g.conn.Close() }
