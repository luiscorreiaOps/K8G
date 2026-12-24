//go:build !unix

package cli

import "os"

// ownedByUserOrRoot relies on the permission checks alone here.
func ownedByUserOrRoot(os.FileInfo) error { return nil }
