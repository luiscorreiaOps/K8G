//go:build !unix

package cli

import "io/fs"

// rootOwned has no owner to check here, so a system policy file is never
// trusted as root-owned: it is refused rather than accepted unchecked.
func rootOwned(fs.FileInfo) bool { return false }
