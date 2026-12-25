//go:build !unix

package cli

// refsFileOpenFlags is empty where O_NOFOLLOW does not exist; the Lstat
// check and the SameFile comparison of readRefsFile still apply.
const refsFileOpenFlags = 0
