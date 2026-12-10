package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/mcp"
	"github.com/spf13/cobra"
)

func mcpCommand(cfg *config.Config, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	root := &cobra.Command{Use: "mcp", Short: "Serve read-only MCP tools (scan, incidents, investigate, plan) over stdio; no execution/approval tool exists", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		timeout, _ := time.ParseDuration(cfg.Timeout)
		var in io.Reader = cmd.InOrStdin()
		if err := mcp.Serve(cmd.Context(), in, cmd.OutOrStdout(), mcp.Options{Version: Version, Timeout: timeout, Collect: collect}); err != nil {
			return fail(1, err.Error())
		}
		return nil
	}}
	var credential, address string
	serveHTTP := &cobra.Command{Use: "serve-http", Short: "Serve the same read-only MCP tools as an authenticated HTTP JSON-RPC endpoint on loopback instead of stdio", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if credential == "" {
			return fail(2, "serve-http requires explicit --token-file")
		}
		token, err := localapi.LoadToken(credential)
		if err != nil {
			return fail(2, err.Error())
		}
		timeout, _ := time.ParseDuration(cfg.Timeout)
		handler, err := mcp.NewHTTP(mcp.HTTPOptions{Options: mcp.Options{Version: Version, Timeout: timeout, Collect: collect}, Token: token})
		if err != nil {
			return fail(2, err.Error())
		}
		out := cmd.OutOrStdout()
		if err = mcp.ServeHTTPTransport(cmd.Context(), address, handler, false, func(addr string) { fmt.Fprintln(out, "Authenticated MCP HTTP endpoint listening on", addr) }); err != nil {
			return fail(1, err.Error())
		}
		return nil
	}}
	serveHTTP.Flags().StringVar(&credential, "token-file", "", "Private API token file (same format as 'k8g api-token')")
	serveHTTP.Flags().StringVar(&address, "listen", "127.0.0.1:8098", "Literal loopback IP and port")
	root.AddCommand(serveHTTP)
	return root
}
