package aisandbox

import (
	"bytes"
	"fmt"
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
// directories to put first on its PATH: the narrowest tree that holds it
// and its runtime. An npm-installed CLI gets its own package directory
// (node_modules/NAME or node_modules/@SCOPE/NAME, which holds its
// dependencies) and, when it is a node script and node is outside the
// system directories, node's own install tree (the directory above its
// bin) or, when that is a shared or refused directory, the node program
// alone. Any other binary gets only its own file. Every root is checked
// by CheckReadOnlyPath against home. lookPath finds a program on the
// caller's PATH ("" when absent).
func InstallRoots(home, real string, lookPath func(string) string) (ro, pathDirs []string, err error) {
	if underSystem(real) {
		return nil, nil, nil
	}
	root := real
	if i := strings.Index(real, "/node_modules/"); i >= 0 {
		if pkg := packageDir(real, i+len("/node_modules/")); pkg != "" {
			root = pkg
		}
	}
	if err := CheckReadOnlyPath(home, root); err != nil {
		return nil, nil, fmt.Errorf("the CLI's install tree: %w", err)
	}
	ro = []string{root}
	if root == real || !nodeScript(real) || lookPath == nil {
		return ro, nil, nil
	}
	node := lookPath("node")
	if node == "" {
		return ro, nil, nil
	}
	nodeReal, err := filepath.EvalSymlinks(node)
	if err != nil || underSystem(nodeReal) {
		return ro, nil, nil
	}
	bin := filepath.Dir(nodeReal)
	if nodeRoot := filepath.Dir(bin); filepath.Base(bin) == "bin" && CheckReadOnlyPath(home, nodeRoot) == nil {
		return append(ro, nodeRoot), []string{bin}, nil
	}
	if err := CheckReadOnlyPath(home, nodeReal); err != nil {
		return nil, nil, fmt.Errorf("the node program the CLI runs on: %w", err)
	}
	return append(ro, nodeReal), []string{bin}, nil
}

// packageDir is the package directory of p whose node_modules entry
// starts at i: NAME, or @SCOPE/NAME; "" when p is not inside one.
func packageDir(p string, i int) string {
	rest := strings.Split(p[i:], "/")
	n := 1
	if strings.HasPrefix(rest[0], "@") {
		n = 2
	}
	if len(rest) <= n || rest[0] == "" || (n == 2 && rest[1] == "") {
		return ""
	}
	return p[:i] + strings.Join(rest[:n], "/")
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
