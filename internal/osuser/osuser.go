// Package osuser names the operating-system user running this process,
// the one identity every audit record falls back to.
package osuser

import (
	"os"
	"os/user"
	"strconv"
)

// Name is the account name of the user running this process, or
// "uid-<n>" when the user database has no entry for it, as in a container
// image without /etc/passwd: an audit record never says "unknown" for a
// process whose user id is known.
func Name() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "uid-" + strconv.Itoa(os.Getuid())
}
