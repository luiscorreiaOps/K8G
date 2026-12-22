package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/spf13/cobra"
)

func TestInvalidLogSettingsExitWithUsageError(t *testing.T) {
	for _, args := range [][]string{
		{"--log-level", "loud", "version"},
		{"--log-format", "xml", "version"},
	} {
		var out, errOut bytes.Buffer
		if code := Execute(context.Background(), args, &out, &errOut); code != 2 {
			t.Fatalf("%v: expected exit 2, got %d (%s)", args, code, errOut.String())
		}
	}
	t.Setenv("K8G_LOG_LEVEL", "verbose")
	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), []string{"version"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "verbose") {
		t.Fatalf("an invalid K8G_LOG_LEVEL must be reported, got %d: %s", code, errOut.String())
	}
}

func TestLogSettingsAreAcceptedFromFlagsAndEnvironment(t *testing.T) {
	t.Setenv("K8G_LOG_FORMAT", "json")
	for _, args := range [][]string{{"--debug", "version"}, {"--log-level", "warn", "version"}} {
		var out, errOut bytes.Buffer
		if code := Execute(context.Background(), args, &out, &errOut); code != 0 {
			t.Fatalf("%v: expected exit 0, got %d (%s)", args, code, errOut.String())
		}
	}
}

func loggedCommand(ctx context.Context, buf *bytes.Buffer) (*cobra.Command, *logx.Logger) {
	cmd := &cobra.Command{}
	log := logx.New(buf, logx.Options{})
	cmd.SetContext(logx.WithLogger(ctx, log))
	return cmd, logFor(cmd, "test")
}

func TestRunLoggedFramesACleanRun(t *testing.T) {
	var buf bytes.Buffer
	cmd, log := loggedCommand(context.Background(), &buf)
	err := runLogged(cmd, log, "unit-server", []logx.Field{logx.F("listen", "127.0.0.1:1"), logx.F("token", "file /secret.json")}, func() error {
		log.Infof("ready")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{"=== K8G unit-server ===", "listen", "127.0.0.1:1", "version", ":: ready", "unit-server stopped cleanly after"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "shutdown requested") {
		t.Fatalf("a run that was not cancelled must not log a shutdown section:\n%s", got)
	}
}

func TestRunLoggedReportsFailuresAndShutdown(t *testing.T) {
	var buf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	cmd, log := loggedCommand(ctx, &buf)
	err := runLogged(cmd, log, "unit-server", nil, func() error {
		cancel()
		<-ctx.Done()
		return errors.New("listener closed unexpectedly")
	})
	if err == nil {
		t.Fatal("the run's error must be returned")
	}
	got := buf.String()
	for _, want := range []string{"--- ", "shutdown requested; finishing in-flight work", "ERROR", "unit-server failed after", "listener closed unexpectedly", "unit-server stopped with an error after"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
}
