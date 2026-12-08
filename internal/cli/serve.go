package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/spf13/cobra"
)

func apiCommands(out, errOut io.Writer, cfg *config.Config, collect func(context.Context) (domain.Bundle, error)) []*cobra.Command {
	var tokenPath string
	token := &cobra.Command{Use: "api-token", Short: "Create a new private local API token file without printing the token", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if tokenPath == "" {
			return fail(2, "api-token requires --file")
		}
		if err := localapi.GenerateToken(tokenPath); err != nil {
			return fail(1, "cannot create token file: "+err.Error())
		}
		_, err := fmt.Fprintf(out, "Created private API token file %q\n", tokenPath)
		return err
	}}
	token.Flags().StringVar(&tokenPath, "file", "", "New token JSON file (0600), never overwritten")
	var credential, address string
	serve := &cobra.Command{Use: "serve", Short: "Serve authenticated read-only diagnostics on loopback; execution is unavailable", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if credential == "" {
			return fail(2, "serve requires explicit --token-file")
		}
		token, err := localapi.LoadToken(credential)
		if err != nil {
			return fail(2, err.Error())
		}
		timeout, _ := time.ParseDuration(cfg.Timeout)
		handler, err := localapi.New(localapi.Options{Token: token, Timeout: timeout, Version: Version, Collect: collect})
		if err != nil {
			return fail(2, err.Error())
		}
		if err = localapi.Serve(cmd.Context(), address, handler, func(address string) { fmt.Fprintln(errOut, "Authenticated read-only API listening on", address) }); err != nil {
			return fail(1, err.Error())
		}
		return nil
	}}
	serve.Flags().StringVar(&credential, "token-file", "", "Private API token file")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8099", "Literal loopback IP and port")
	var healthToken, healthAddress string
	health := &cobra.Command{Use: "api-health", Short: "Check the authenticated loopback API without printing credentials", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if healthToken == "" {
			return fail(2, "api-health requires --token-file")
		}
		token, err := localapi.LoadToken(healthToken)
		if err != nil {
			return fail(2, err.Error())
		}
		if err = localapi.Health(cmd.Context(), healthAddress, token); err != nil {
			return fail(3, "API health check failed")
		}
		return nil
	}}
	health.Flags().StringVar(&healthToken, "token-file", "", "Private API token file")
	health.Flags().StringVar(&healthAddress, "address", "127.0.0.1:8099", "Literal loopback API address")
	return []*cobra.Command{token, serve, health}
}
