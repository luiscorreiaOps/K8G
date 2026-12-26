//go:build !(linux || darwin || freebsd)

package learnedpack

import "errors"

// availableBytes is not measured here; writes still fail cleanly when
// the disk is full.
func availableBytes(string) (uint64, error) {
	return 0, errors.New("free space is not measured on this platform")
}
