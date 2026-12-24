//go:build !unix

package runbookdocs

import "io/fs"

// ownedByUserOrRoot relies on the permission checks alone here.
func ownedByUserOrRoot(fs.FileInfo) error { return nil }
