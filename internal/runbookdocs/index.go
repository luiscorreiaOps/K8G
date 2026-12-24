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
	"regexp"
	"sort"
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
	EntityLinks []EntityLink
}

// CollectionID returns a stable non-reversible identifier for a canonical
// root path, so the database need not persist a user's absolute local path.
// Every command that names a collection gets it from here, so each also
// checks that no other account can change the collection (see trust.go).
func CollectionID(root string) (string, error) {
	canonical, err := canonicalRoot(root)
	if err != nil {
		return "", err
	}
	if err := checkTree(canonical); err != nil {
		return "", err
	}
	return digest(canonical), nil
}

// Load reads only regular .md files below root. Symlinked Markdown files,
// path escapes, invalid UTF-8, size excesses and directories or files
// another account could change (see trust.go) fail the complete load so an
// incomplete or tampered source tree cannot silently erase or replace
// previously indexed entries.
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
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}
			return checkTrusted(path, info, "directory")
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
		if err := checkTrusted(path, info, "file"); err != nil {
			return err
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
			_ = file.Close()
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
		docs = append(docs, Document{ID: digest(rel), Path: rel, Title: title, Content: string(content), ContentHash: digest(string(content)), EntityLinks: ExtractEntityLinks(string(content))})
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	return collectionID, docs, nil
}

// MaxEntityLinks bounds how many distinct resource references a single
// document contributes, so one adversarial or malformed file cannot inflate
// the entity index.
const MaxEntityLinks = 64

// entityKinds is a fixed whitelist of Kubernetes Kind strings recognized in
// runbook prose. It is deliberately not exhaustive (CRDs are never
// recognized): an unbounded Kind alphabet would turn ordinary English words
// followed by a slash into false resource links.
var entityKinds = []string{
	"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob",
	"Service", "Ingress", "ConfigMap", "Secret", "PersistentVolumeClaim", "PersistentVolume",
	"Node", "Namespace", "HorizontalPodAutoscaler", "NetworkPolicy", "Endpoints",
}

// CanonicalKind returns the entity-link spelling of kind, matched without
// regard to case ("deployment" gives "Deployment"), and whether kind is one
// of the Kinds entity links recognize.
func CanonicalKind(kind string) (string, bool) {
	for _, k := range entityKinds {
		if strings.EqualFold(k, kind) {
			return k, true
		}
	}
	return "", false
}

// entityLinkPattern matches "Kind/name" or "Kind/namespace/name". Segments
// follow DNS-1123 subdomain syntax (lowercase alphanumerics, '-' and '.',
// up to 253 characters).
var entityLinkPattern = regexp.MustCompile(
	`\b(` + strings.Join(entityKinds, "|") + `)/([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)(?:/([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?))?\b`,
)

// EntityLink is a Kubernetes resource reference found in a runbook
// document. Namespace is empty when the document names only Kind and name.
type EntityLink struct {
	Kind      string
	Namespace string
	Name      string
}

// Token renders link in the exact delimited form used by the incident store
// to index and match entity links (see internal/incidentstore).
func (link EntityLink) Token() string {
	return link.Kind + "/" + link.Namespace + "/" + link.Name
}

// ExtractEntityLinks returns the whitelisted resource references in
// content, deduplicated and capped at MaxEntityLinks. It only
// pattern-matches text.
func ExtractEntityLinks(content string) []EntityLink {
	matches := entityLinkPattern.FindAllStringSubmatch(content, -1)
	seen := make(map[EntityLink]bool, len(matches))
	links := make([]EntityLink, 0, len(matches))
	for _, m := range matches {
		link := EntityLink{Kind: m[1], Name: m[2]}
		if m[3] != "" {
			link.Namespace, link.Name = m[2], m[3]
		}
		if seen[link] {
			continue
		}
		seen[link] = true
		links = append(links, link)
		if len(links) >= MaxEntityLinks {
			break
		}
	}
	sort.Slice(links, func(i, j int) bool {
		if links[i].Kind != links[j].Kind {
			return links[i].Kind < links[j].Kind
		}
		if links[i].Namespace != links[j].Namespace {
			return links[i].Namespace < links[j].Namespace
		}
		return links[i].Name < links[j].Name
	})
	return links
}

func canonicalRoot(root string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", errors.New("runbookdocs: collection path must not be empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if err := checkRoot(abs); err != nil {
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
