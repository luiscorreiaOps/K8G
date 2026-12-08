package cli

import (
	"context"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/mcp"
	"github.com/spf13/cobra"
)

func mcpCommand(cfg *config.Config, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	return &cobra.Command{Use: "mcp", Short: "Serve read-only MCP tools (scan, incidents, investigate, plan) over stdio; no execution/approval tool exists", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		timeout, _ := time.ParseDuration(cfg.Timeout)
		var in io.Reader = cmd.InOrStdin()
		if err := mcp.Serve(cmd.Context(), in, cmd.OutOrStdout(), mcp.Options{Version: Version, Timeout: timeout, Collect: collect}); err != nil {
			return fail(1, err.Error())
		}
		return nil
	}}
}
