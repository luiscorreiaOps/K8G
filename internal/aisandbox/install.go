package aisandbox

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// systemPrefixes are already mounted read-only in every sandbox.
var systemPrefixes = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"}

func underSystem(p string) bool {
	for _, s := range systemPrefixes {
		if strings.HasPrefix(p, s) {
			return true
		}
	}
	return false
}

// InstallRoots returns what a CLI at real (its absolute path, symlinks
// resolved) needs mounted read-only beyond the system directories, and
// directories to put first on its PATH. An npm-installed CLI gets the
// node_modules tree it lives in and, when it is a node script and node is
// outside the system directories, node's own install tree. Any other
// binary gets only its own file. lookPath finds a program on the caller's
// PATH ("" when absent).
func InstallRoots(real string, lookPath func(string) string) (ro, pathDirs []string) {
	if underSystem(real) {
		return nil, nil
	}
	i := strings.Index(real, "/node_modules/")
	if i < 0 {
		return []string{real}, nil
	}
	ro = []string{real[:i+len("/node_modules")]}
	if !nodeScript(real) || lookPath == nil {
		return ro, nil
	}
	node := lookPath("node")
	if node == "" {
		return ro, nil
	}
	nodeReal, err := filepath.EvalSymlinks(node)
	if err != nil || underSystem(nodeReal) {
		return ro, nil
	}
	bin := filepath.Dir(nodeReal)
	root := filepath.Dir(bin)
	if root == "/" || root == filepath.Dir(root) {
		return append(ro, nodeReal), []string{bin}
	}
	return append(ro, root), []string{bin}
}

// nodeScript reports whether the file starts with a node shebang. Only the
// first line of the CLI's own install file is read.
func nodeScript(path string) bool {
	f, err := os.Open(path) // #nosec G304 -- the CLI's own executable
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 256)
	n, _ := io.ReadFull(f, head)
	line, _, _ := bytes.Cut(head[:n], []byte("\n"))
	if !bytes.HasPrefix(line, []byte("#!")) {
		return false
	}
	fields := strings.Fields(string(line[2:]))
	for _, f := range fields {
		if f == "node" || strings.HasSuffix(f, "/node") {
			return true
		}
	}
	return false
}
