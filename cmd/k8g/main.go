package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/luiscorreiaOps/K8G/internal/cli"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(cli.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
