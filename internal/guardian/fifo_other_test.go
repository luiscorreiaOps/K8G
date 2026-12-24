//go:build !unix

package guardian

import "errors"

// mkfifo is unavailable without unix named pipes.
func mkfifo(string) error { return errors.New("no FIFOs on this platform") }
