// Package clipboard puts one line of text on the desktop's clipboard, for
// the console's Copy command button in terminals that ignore OSC 52 (VTE
// ones such as GNOME's). It runs wl-copy (Wayland) or xsel (X11) directly,
// never through a shell, with the text on stdin; the text is checked to be
// one line without control characters first.
package clipboard

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"
)

// MaxBytes bounds what one copy puts on the clipboard.
const MaxBytes = 16 << 10

// ErrNoTool says no clipboard tool was found.
var ErrNoTool = errors.New("no clipboard tool (wl-copy or xsel) found")

// Valid reports whether text may be copied: one line, without control
// characters, within MaxBytes.
func Valid(text string) bool {
	return text != "" && len(text) <= MaxBytes && strings.IndexFunc(text, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) }) < 0
}

// Copy copies text with the desktop's clipboard tool and says which one.
func Copy(ctx context.Context, text string) (string, error) {
	if !Valid(text) {
		return "", errors.New("the text holds control characters, several lines or is too long")
	}
	name, args := tool(os.Getenv("WAYLAND_DISPLAY") != "", os.Getenv("DISPLAY") != "")
	if name == "" {
		return "", ErrNoTool
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return "", ErrNoTool
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- path is wl-copy or xsel found on PATH, args are fixed; no shell
	cmd.Stdin = strings.NewReader(text)
	if err := cmd.Run(); err != nil {
		return "", errors.New(name + " failed: " + err.Error())
	}
	return name, nil
}

// tool is the clipboard program of the session: wl-copy on Wayland, xsel
// on X11, none without a display.
func tool(wayland, x11 bool) (string, []string) {
	switch {
	case wayland:
		return "wl-copy", nil
	case x11:
		return "xsel", []string{"--clipboard", "--input"}
	}
	return "", nil
}
