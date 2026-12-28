//go:build !unix

package extanalyzer

import "errors"

// checkSocketFile cannot read file owners here: a declared UID is refused,
// and without one the socket is used as before.
func checkSocketFile(path string, uid *uint32) (string, error) {
	if uid != nil {
		return "", &untrustedError{err: errors.New("--external-analyzer-uid is supported only on Unix")}
	}
	return path, nil
}
