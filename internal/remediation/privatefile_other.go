//go:build !unix

package remediation

import (
	"errors"
	"os"
)

func privateOwnerAndMode(st os.FileInfo) error {
	if st.Mode().Perm()&0o077 != 0 {
		return errors.New("trusted input must be a private regular file")
	}
	return nil
}
