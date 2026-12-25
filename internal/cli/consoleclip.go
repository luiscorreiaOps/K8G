package cli

import (
	"context"
	"errors"

	"github.com/luiscorreiaOps/K8G/internal/clipboard"
	"github.com/luiscorreiaOps/K8G/internal/console"
)

// The console's Copy command button: the console runs no program, so the
// desktop's clipboard tool runs here.
var _ console.Clipboard = (*consoleAI)(nil)

// CopyText copies one command line with wl-copy or xsel; "" when neither
// is available (the console has sent OSC 52 to the terminal already).
func (c *consoleAI) CopyText(ctx context.Context, text string) (string, error) {
	how, err := clipboard.Copy(ctx, text)
	if errors.Is(err, clipboard.ErrNoTool) {
		return "", nil
	}
	return how, err
}
