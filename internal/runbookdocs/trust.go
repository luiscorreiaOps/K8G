package runbookdocs

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Runbook text reaches model prompts and MCP/A2A clients, so the
// collection is trusted configuration, held to the rules local rule files
// follow (internal/localrules): the directory given must not be a symbolic
// link, and it, every directory below it and every Markdown file in it
// must be owned by the current user or root and not writable by group or
// others. Otherwise another account could plant or change the text a
// model is shown. Symbolic links below the root are never followed:
// symlinked Markdown files are refused and symlinked directories are not
// entered.

// checkTrusted refuses info (at path) when another account could change
// it. what is "directory" or "file", for the message.
func checkTrusted(path string, info fs.FileInfo, what string) error {
	if info.Mode().Perm()&0o022 != 0 {
		// The path is named once, in the fix, so the message stays short
		// enough to print whole.
		return fmt.Errorf("runbookdocs: runbook %s writable by group or others; fix: chmod go-w %s", what, shellQuote(path))
	}
	if err := ownedByUserOrRoot(info); err != nil {
		return fmt.Errorf("runbookdocs: runbook %s %s %w", what, path, err)
	}
	return nil
}

// checkRoot checks the directory a caller named before it is resolved:
// a symbolic link is refused, like a local rules file.
func checkRoot(abs string) error {
	st, err := os.Lstat(abs)
	if err != nil {
		return err
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("runbookdocs: runbook path %s is a symbolic link; give the directory it points to", abs)
	}
	if !st.IsDir() {
		return fmt.Errorf("runbookdocs: runbook path %s is not a directory", abs)
	}
	return checkTrusted(abs, st, "directory")
}

// checkTree checks every directory and Markdown file below canonical
// without reading any content (see Load for the reading walk).
func checkTree(canonical string) error {
	files := 0
	return filepath.WalkDir(canonical, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			if strings.EqualFold(filepath.Ext(entry.Name()), ".md") {
				return fmt.Errorf("runbookdocs: refusing symlinked Markdown file %q", entry.Name())
			}
			return nil
		}
		if !entry.IsDir() && !strings.EqualFold(filepath.Ext(entry.Name()), ".md") {
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return checkTrusted(path, info, "directory")
		}
		if files++; files > MaxDocuments {
			return fmt.Errorf("runbookdocs: collection exceeds %d documents", MaxDocuments)
		}
		return checkTrusted(path, info, "file")
	})
}

// shellQuote quotes path for a command a person copies from the message.
func shellQuote(path string) string {
	if path != "" && strings.IndexFunc(path, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+:@,", r))
	}) < 0 {
		return path
	}
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}
