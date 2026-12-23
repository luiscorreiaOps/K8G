package httpserve

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestRunWaitsForInFlightRequests(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, "done")
	})}
	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan error, 1)
	go func() { returned <- Run(ctx, server, 5*time.Second, func() error { return server.Serve(listener) }) }()

	body := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + listener.Addr().String())
		if err != nil {
			body <- "error: " + err.Error()
			return
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		body <- string(raw)
	}()
	<-started
	cancel()
	select {
	case err := <-returned:
		t.Fatalf("Run returned (%v) while a request was still in flight", err)
	case <-time.After(100 * time.Millisecond):
	}
	if got := <-body; got != "done" {
		t.Fatalf("in-flight request was cut off: %q", got)
	}
	if err := <-returned; err != nil {
		t.Fatalf("clean shutdown returned %v", err)
	}
}

func TestRunReturnsServeError(t *testing.T) {
	boom := errors.New("listen failed")
	err := Run(context.Background(), &http.Server{}, time.Second, func() error { return boom })
	if !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}

func TestRunReportsShutdownTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
	})}
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan error, 1)
	go func() {
		returned <- Run(ctx, server, 50*time.Millisecond, func() error { return server.Serve(listener) })
	}()
	go func() { _, _ = http.Get("http://" + listener.Addr().String()) }()
	<-started
	cancel()
	if err := <-returned; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected the grace period to expire, got %v", err)
	}
}
