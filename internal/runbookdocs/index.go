// Package runbookdocs loads a bounded, local-only Markdown collection as
// untrusted reference data. It never executes Markdown or embedded code.
package runbookdocs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	MaxDocuments  = 500
	MaxDocument   = 256 << 10
	MaxCollection = 10 << 20
)

type Document struct {
	ID          string
	Path        string
	Title       string
	Content     string
	ContentHash string
}

// CollectionID returns a stable non-reversible identifier for a canonical
// root path, so the database need not persist a user's absolute local path.
func CollectionID(root string) (string, error) {
	canonical, err := canonicalRoot(root)
	if err != nil {
		return "", err
	}
	return digest(canonical), nil
}

// Load reads only regular .md files below root. Symlinked Markdown files,
// path escapes, invalid UTF-8 and size excesses fail the complete load so an
// incomplete source tree cannot silently erase previously indexed entries.
func Load(root string) (string, []Document, error) {
	canonical, err := canonicalRoot(root)
	if err != nil {
		return "", nil, err
	}
	collectionID := digest(canonical)
	rootHandle, err := os.OpenRoot(canonical)
	if err != nil {
		return "", nil, err
	}
	defer rootHandle.Close()
	docs := make([]Document, 0)
	total := 0
	err = filepath.WalkDir(canonical, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !strings.EqualFold(filepath.Ext(entry.Name()), ".md") {
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("runbookdocs: refusing symlinked Markdown file %q", entry.Name())
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("runbookdocs: Markdown path is not a regular file: %q", entry.Name())
		}
		rel, err := filepath.Rel(canonical, path)
		if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return errors.New("runbookdocs: Markdown path escaped collection root")
		}
		if info.Size() > MaxDocument {
			return fmt.Errorf("runbookdocs: %q exceeds the %d byte document limit", rel, MaxDocument)
		}
		if len(docs) >= MaxDocuments {
			return fmt.Errorf("runbookdocs: collection exceeds %d documents", MaxDocuments)
		}
		file, err := rootHandle.Open(filepath.FromSlash(filepath.ToSlash(rel)))
		if err != nil {
			return err
		}
		openedInfo, err := file.Stat()
		if err != nil || !os.SameFile(info, openedInfo) || !openedInfo.Mode().IsRegular() {
			file.Close()
			return fmt.Errorf("runbookdocs: Markdown file changed during indexing: %q", rel)
		}
		content, err := io.ReadAll(io.LimitReader(file, MaxDocument+1))
		closeErr := file.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if len(content) > MaxDocument {
			return fmt.Errorf("runbookdocs: %q exceeds the %d byte document limit", rel, MaxDocument)
		}
		if !utf8.Valid(content) || strings.IndexByte(string(content), 0) >= 0 {
			return fmt.Errorf("runbookdocs: %q is not valid UTF-8 Markdown", rel)
		}
		total += len(content)
		if total > MaxCollection {
			return fmt.Errorf("runbookdocs: collection exceeds %d bytes", MaxCollection)
		}
		rel = filepath.ToSlash(rel)
		title := filepath.Base(rel)
		for _, line := range strings.Split(string(content), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "# ") {
				title = strings.TrimSpace(strings.TrimPrefix(line, "# "))
				break
			}
		}
		if title == "" {
			title = filepath.Base(rel)
		}
		docs = append(docs, Document{ID: digest(rel), Path: rel, Title: title, Content: string(content), ContentHash: digest(string(content))})
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	return collectionID, docs, nil
}

func canonicalRoot(root string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", errors.New("runbookdocs: collection path must not be empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(canonical)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("runbookdocs: collection path must be a directory")
	}
	return canonical, nil
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
