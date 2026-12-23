//go:build !unix

package learnedpack

import (
	"errors"
	"os"
)

// availableBytes is not measured here; writes still fail cleanly when
// the disk is full.
func availableBytes(string) (uint64, error) {
	return 0, errors.New("free space is not measured on this platform")
}

// ownedByUserOrRoot relies on the permission checks alone here.
func ownedByUserOrRoot(os.FileInfo) error { return nil }
