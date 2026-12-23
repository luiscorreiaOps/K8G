//go:build windows

package console

import (
	"os"

	"golang.org/x/sys/windows"
)

// enableVT turns on escape-sequence processing for out (Windows 10 and
// later) and returns the function that puts the previous mode back.
func enableVT(out *os.File) (func(), error) {
	h := windows.Handle(out.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return func() {}, err
	}
	if err := windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING|windows.DISABLE_NEWLINE_AUTO_RETURN); err != nil {
		return func() {}, err
	}
	return func() { _ = windows.SetConsoleMode(h, mode) }, nil
}
