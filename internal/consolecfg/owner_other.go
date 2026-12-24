//go:build !unix

package consolecfg

import "os"

// testOtherOwner is unused here.
var testOtherOwner bool

// ownedByUser relies on the permission checks alone here.
func ownedByUser(os.FileInfo, string) error { return nil }

// noFollow is not available here; the Lstat check stands alone.
const noFollow = 0
