package console

import (
	"context"
	"encoding/base64"
	"strings"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// maxCopy bounds what one copy puts on the clipboard.
const maxCopy = 16 << 10

// Clipboard is what copies a command with the desktop's clipboard tool,
// for terminals that ignore OSC 52. The console runs no program itself:
// the k8g command that starts it may implement this. It returns the
// tool's name, or "" when none is available.
type Clipboard interface {
	CopyText(ctx context.Context, text string) (string, error)
}

// copyText checks text for the clipboard: one command line the console
// built, without control characters, so neither the terminal sequence nor
// a paste can carry an escape or a second line.
func copyText(text string) (string, bool) {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > maxCopy || strings.IndexFunc(text, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) }) >= 0 {
		return "", false
	}
	return text, true
}

// osc52 is the terminal sequence that puts text on the clipboard of
// terminals that support it (and through tmux with set-clipboard on);
// base64, so the text cannot end the sequence.
func osc52(text string) string {
	return "\x1b]52;c;" + base64.StdEncoding.EncodeToString([]byte(text)) + "\x07"
}

// clipboardTool copies text with the source's Clipboard, if it has one.
func clipboardTool(ctx context.Context, src Source, text string) (string, error) {
	c, ok := src.(Clipboard)
	if !ok {
		return "", nil
	}
	return c.CopyText(ctx, text)
}

// copyCommand is the button that copies a shown command, as one line.
func copyCommand(args ...string) button {
	text := commandLine(args...)
	return button{"e", "Copy command", func(st *state) *job { return &job{kind: "copy", target: text} }}
}

// commandLine is args as one shell line, each word quoted as needed.
func commandLine(args ...string) string {
	words := make([]string, len(args))
	for i, a := range args {
		words[i] = shellWord(a)
	}
	return strings.Join(words, " ")
}

// copyMsg is the end of a copy: the tool that copied, or why none did.
type copyMsg struct {
	how   string
	err   error
	plain bool
}

// copied says how a copy went.
func (s *state) copied(msg copyMsg) {
	switch {
	case msg.err != nil:
		s.fail("copy failed: " + safe(msg.err.Error()))
	case msg.how != "":
		s.flash, s.flashRole = "copied to the clipboard ("+msg.how+"): paste it in a terminal", tui.OK
	case !msg.plain:
		s.say("sent to the terminal's clipboard; if nothing was copied, t (text mode) lets you select it")
	default:
		s.say("no clipboard tool (wl-copy or xsel): select the command above")
	}
}
