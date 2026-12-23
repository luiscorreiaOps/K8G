//go:build !windows

package console

import "os"

// enableVT is a no-op where terminals process escape sequences natively.
func enableVT(*os.File) (func(), error) { return func() {}, nil }
