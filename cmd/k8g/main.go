package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/luiscorreiaOps/K8G/internal/aisandbox"
	"github.com/luiscorreiaOps/K8G/internal/cli"
	"github.com/luiscorreiaOps/K8G/internal/welcome"
)

func main() {
	// The terminal AI CLI sandbox re-executes k8g as its Landlock helper;
	// that run never reaches the commands.
	aisandbox.HelperMain()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if len(os.Args) == 1 {
		welcome.Show(os.Stderr, "")
	}
	os.Exit(cli.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
