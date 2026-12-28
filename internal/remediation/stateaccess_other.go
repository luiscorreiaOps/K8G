//go:build !unix

package remediation

import "os"

// fileGroup cannot read a group here, so group bits are never accepted.
func fileGroup(os.FileInfo) (int, bool) { return 0, false }
