package remediation

import (
	"errors"
	"os"
	"slices"
)

// StateAccess loosens OpenState's privacy rule for a state directory on a
// volume whose group the kubelet manages. With a Pod fsGroup, the kubelet
// gives the volume root and every file on it that group, with group read
// and write (and setgid and group search on directories), so a state
// directory there can never be 0700. GroupID declares that group: group
// bits are then accepted on a directory or file whose group is exactly
// GroupID, and the process must hold it. Access for others is never
// accepted. A negative GroupID (StrictStateAccess) keeps the rule private
// to the owner, as on a workstation, where a group may be shared.
type StateAccess struct {
	GroupID int
}

// StrictStateAccess accepts owner-only permissions.
var StrictStateAccess = StateAccess{GroupID: -1}

// check reports whether the process may hold the declared group, so a
// declaration that cannot apply fails at startup instead of at the first
// file.
func (a StateAccess) check() error {
	if a.GroupID < 0 {
		return nil
	}
	if a.GroupID == os.Getegid() {
		return nil
	}
	groups, err := os.Getgroups()
	if err != nil || !slices.Contains(groups, a.GroupID) {
		return errors.New("the declared state group is not one of this process's groups")
	}
	return nil
}

// private reports whether info's permissions keep the state private under
// a: nothing for others, and group bits only for the declared group.
func (a StateAccess) private(info os.FileInfo) bool {
	perm := info.Mode().Perm()
	if perm&0o007 != 0 {
		return false
	}
	if perm&0o070 == 0 {
		return true
	}
	gid, ok := fileGroup(info)
	return a.GroupID >= 0 && ok && gid == a.GroupID
}
