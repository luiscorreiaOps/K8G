//go:build unix

package extanalyzer

import (
	"os"
	"path/filepath"
	"syscall"
)

// checkSocketFile checks a Unix socket before K8G connects to it. The path
// must be a socket, not a symlink. With a declared UID the socket must be
// owned by it; without one, by the current user or root. Its directory
// must be owned by the socket's owner, the current user or root, and not
// writable by group or others unless it is sticky (only an entry's owner
// can replace it) or the declared UID is checked on the connection itself
// (Linux SO_PEERCRED). In that last case a writable directory, such as the
// root of a Pod emptyDir that only the scanner and that one sidecar mount,
// cannot let another account impersonate the server: its process would
// not have the declared UID. A missing socket is returned as is, for
// gRPC to wait for it.
//
// Symlinks in the directory part are resolved first, and the resolved path
// is returned for the caller to dial: checking a directory through a
// symlink and dialing through it again would let whoever owns the symlink
// point it elsewhere in between.
func checkSocketFile(path string, uid *uint32) (string, error) {
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	path = filepath.Join(dir, filepath.Base(path))
	st, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if st.Mode()&os.ModeSocket == 0 {
		return "", untrusted("%s is not a Unix socket (a symlink or another file type)", path)
	}
	owner, ok := ownerOf(st)
	if !ok {
		return "", untrusted("cannot read the owner of %s", path)
	}
	self := uint32(os.Getuid()) // #nosec G115 -- a UID fits in uint32
	switch {
	case uid != nil && owner != *uid:
		return "", untrusted("socket %s is owned by UID %d, not the declared UID %d", path, owner, *uid)
	case uid == nil && owner != self && owner != 0:
		return "", untrusted("socket %s is owned by UID %d, not by the current user or root; declare the server's UID with --external-analyzer-uid", path, owner)
	}
	dst, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if dirOwner, ok := ownerOf(dst); !ok || (dirOwner != owner && dirOwner != self && dirOwner != 0) {
		return "", untrusted("socket directory %s must be owned by the socket's owner, the current user or root", dir)
	}
	writable := dst.Mode().Perm()&0o022 != 0 && dst.Mode()&os.ModeSticky == 0
	if writable && (uid == nil || !peerCredentials) {
		return "", untrusted("socket directory %s is writable by group or others: another account could replace the socket", dir)
	}
	return path, nil
}

func ownerOf(st os.FileInfo) (uint32, bool) {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return sys.Uid, true
}
