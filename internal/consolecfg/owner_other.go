//go:build !unix

package consolecfg

import "os"

// testOtherOwner is unused here.
var testOtherOwner bool

// ownedByUser relies on the permission checks alone here.
func ownedByUser(os.FileInfo, string) error { return nil }
