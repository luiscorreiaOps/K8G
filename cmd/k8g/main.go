package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/luiscorreiaOps/K8G/internal/cli"
	"github.com/luiscorreiaOps/K8G/internal/welcome"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	welcome.ShowOnce(os.Stderr, welcome.StateDir(), "")
	os.Exit(cli.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
