package cli

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/connectivity"
)

func TestProbeTCPCommandIsHidden(t *testing.T) {
	cmd := probeTCPCommand(&bytes.Buffer{})
	if !cmd.Hidden {
		t.Fatal("probe-tcp must stay hidden: it is not an operator-facing feature")
	}
}

func TestProbeTCPCommandReportsReachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			conn.Close()
		}
	}()
	var buf bytes.Buffer
	cmd := probeTCPCommand(&buf)
	cmd.SetArgs([]string{ln.Addr().String()})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v", err)
	}
	status, _ := connectivity.ParseResultLine(buf.String())
	if status != connectivity.StatusReachable {
		t.Fatalf("got status=%q, want reachable (output=%q)", status, buf.String())
	}
}

func TestProbeTCPCommandReportsRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens here anymore -> connection refused

	var buf bytes.Buffer
	cmd := probeTCPCommand(&buf)
	cmd.SetArgs([]string{addr})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v", err)
	}
	status, _ := connectivity.ParseResultLine(buf.String())
	if status != connectivity.StatusRefused {
		t.Fatalf("got status=%q, want refused (output=%q)", status, buf.String())
	}
}

func TestProbeTCPCommandReportsTimeout(t *testing.T) {
	// 10.255.255.1 is a non-routable address reserved for documentation/test
	// use (RFC 5737-style unreachable target): the dial should hang until
	// our own short --timeout fires, never actively refuse.
	var buf bytes.Buffer
	cmd := probeTCPCommand(&buf)
	cmd.SetArgs([]string{"10.255.255.1:80", "--timeout", "200ms"})
	start := time.Now()
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("took too long: %v (timeout flag may not be honored)", elapsed)
	}
	status, _ := connectivity.ParseResultLine(buf.String())
	if status != connectivity.StatusTimeout && status != connectivity.StatusRefused {
		t.Fatalf("got status=%q, want timeout or refused (output=%q)", status, buf.String())
	}
}

func TestProbeTCPCommandReportsErrorForMalformedDestination(t *testing.T) {
	var buf bytes.Buffer
	cmd := probeTCPCommand(&buf)
	cmd.SetArgs([]string{"not-a-host-port"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v", err)
	}
	status, _ := connectivity.ParseResultLine(buf.String())
	if status != connectivity.StatusError {
		t.Fatalf("got status=%q, want error (output=%q)", status, buf.String())
	}
}

func TestProbeTCPCommandRejectsWrongArgCount(t *testing.T) {
	cmd := probeTCPCommand(&bytes.Buffer{})
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error for missing positional argument")
	}
	cmd2 := probeTCPCommand(&bytes.Buffer{})
	cmd2.SetArgs([]string{"a:1", "b:2"})
	if err := cmd2.Execute(); err == nil {
		t.Fatal("expected error for too many positional arguments")
	}
}

func TestProbeTCPCommandOutputIsSingleLine(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			conn.Close()
		}
	}()
	var buf bytes.Buffer
	cmd := probeTCPCommand(&buf)
	cmd.SetArgs([]string{ln.Addr().String()})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if lines := strings.Count(strings.TrimRight(buf.String(), "\n"), "\n"); lines != 0 {
		t.Fatalf("expected exactly one output line, got %d newlines in %q", lines, buf.String())
	}
}
