// Package learnedpack is the on-disk format of what K8G learned about one
// cluster (ADR 0003): a directory with a manifest, local rules, hourly
// routines and their provenance. It is the source of truth for learning,
// kept outside the incidents database, which may be trimmed or reset. Each
// generation is a new directory; files are owner-only and the manifest
// pins every file by SHA-256, so a pack edited after it was written is
// refused.
package learnedpack

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/luiscorreiaOps/K8G/internal/routine"
)

// SchemaVersion is the only accepted manifest version.
const SchemaVersion = "k8g.io/learned-pack/v1alpha1"

// File names inside a pack.
const (
	ManifestFile   = "manifest.json"
	RulesFile      = "rules.json"
	RoutinesFile   = "routines.json"
	ProvenanceFile = "provenance.json"
)

// Limits of a pack. Learning reorganizes its entries to fit them (see
// internal/learn); a pack over them is refused.
const (
	MaxPackBytes = 4 << 20
	MaxNotes     = 256
	MaxNoteBytes = 512
)

// Manifest identifies a pack generation.
type Manifest struct {
	SchemaVersion string    `json:"schemaVersion"`
	Generation    int       `json:"generation"`
	Cluster       string    `json:"cluster,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
	K8GVersion    string    `json:"k8gVersion"`
	// Files maps each other file of the pack to its SHA-256.
	Files map[string]string `json:"files"`
	// Paused entries stay in the pack but are not used until resumed.
	Paused []string `json:"paused,omitempty"`
	// Keep is how many generations the directory keeps; 0 means the
	// default.
	Keep int `json:"keep,omitempty"`
}

// EntryPattern is the shape of an entry name: a rule ID (local.<name>) or
// routine:<series>.
var EntryPattern = regexp.MustCompile(`^(local\.[a-z0-9][a-z0-9-]{0,47}|routine:[a-z0-9][a-z0-9._-]{0,63})$`)

// IsPaused reports whether entry is paused in this generation.
func (m Manifest) IsPaused(entry string) bool {
	for _, p := range m.Paused {
		if p == entry {
			return true
		}
	}
	return false
}

// Source is one input learning read.
type Source struct {
	Kind   string    `json:"kind"`
	Detail string    `json:"detail"`
	From   time.Time `json:"from,omitempty"`
	To     time.Time `json:"to,omitempty"`
}

// Gate is one gate result an entry passed or failed.
type Gate struct {
	Entry  string `json:"entry"`
	Gate   string `json:"gate"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// Note is text a model wrote about an entry: advisory, never evaluated.
type Note struct {
	Entry    string `json:"entry"`
	Text     string `json:"text"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Template string `json:"template"`
}

// Provenance records how a generation was made.
type Provenance struct {
	Sources []Source `json:"sources"`
	Gates   []Gate   `json:"gates"`
	Notes   []Note   `json:"notes,omitempty"`
	// Reorganized lists what was merged or dropped to fit the limits.
	Reorganized []string `json:"reorganized,omitempty"`
	// Changes is who changed the pack, when and how: every build, pause,
	// resume, delete, edit and rollback, carried from one generation to
	// the next (the newest MaxChanges).
	Changes []Change `json:"changes,omitempty"`
}

// Change is one recorded change to a pack.
type Change struct {
	At         time.Time `json:"at"`
	By         string    `json:"by"`
	Action     string    `json:"action"`
	Generation int       `json:"generation"`
}

// MaxChanges bounds the change history a pack carries.
const MaxChanges = 1024

// Pack is a read, verified pack.
type Pack struct {
	Dir      string
	Manifest Manifest
	Rules    *localrules.Set
	// RulesFile is the decoded rules file, for deriving a new generation.
	RulesFile  *localrules.File
	Routines   *routine.File
	Provenance Provenance
	// Signature is the generation's signature, nil when unsigned; see
	// Verify.
	Signature   *Signature
	manifestRaw []byte
}

var entryPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.:/_-]{0,127}$`)

// Contents is what Write puts in a new pack.
type Contents struct {
	Generation int
	Cluster    string
	K8GVersion string
	CreatedAt  time.Time
	// Rules is a local rules file's content; nil for none.
	Rules      []byte
	Routines   *routine.File
	Provenance Provenance
	Paused     []string
	Keep       int
	// Signer, when set, signs the manifest (SignatureFile).
	Signer ed25519.PrivateKey
}

// ErrNoSpace means the file system had no room for a new pack. Nothing
// was left behind: the previous generation, if any, is untouched.
var ErrNoSpace = errors.New("no room for a new learned pack (disk full, over quota or over a file size limit)")

// freeBytes reports the space available to this user in dir's file
// system; tests replace it.
var freeBytes = availableBytes

// spaceMargin is kept free beyond the pack itself, so writing a pack never
// takes the last bytes another K8G writer (the database, the evidence
// vault) needs.
const spaceMargin = 8 << 20

// Write writes a new pack to dir, which must not exist. The pack is
// written to a temporary directory beside dir and renamed into place
// only when complete, so a crash or a full disk never leaves a partial
// pack, and a reader sees either no pack or the whole one.
func Write(dir string, c Contents) error {
	if c.Generation < 1 {
		return errors.New("generation must be at least 1")
	}
	if err := validateProvenance(c.Provenance); err != nil {
		return err
	}
	files := map[string][]byte{}
	if c.Rules != nil {
		if _, err := localrules.Parse(c.Rules, c.CreatedAt); err != nil {
			return fmt.Errorf("rules: %w", err)
		}
		files[RulesFile] = c.Rules
	}
	if c.Routines != nil {
		raw, err := json.MarshalIndent(c.Routines, "", "  ")
		if err != nil {
			return err
		}
		if _, err := routine.Parse(raw); err != nil {
			return fmt.Errorf("routines: %w", err)
		}
		files[RoutinesFile] = append(raw, '\n')
	}
	if len(files) == 0 {
		return errors.New("a pack needs rules, routines or both")
	}
	prov, err := json.MarshalIndent(c.Provenance, "", "  ")
	if err != nil {
		return err
	}
	files[ProvenanceFile] = append(prov, '\n')
	if len(c.Paused) > MaxNotes {
		return errors.New("too many paused entries")
	}
	for _, e := range c.Paused {
		if !EntryPattern.MatchString(e) {
			return fmt.Errorf("invalid paused entry %q", e)
		}
	}
	m := Manifest{SchemaVersion: SchemaVersion, Generation: c.Generation, Cluster: c.Cluster, CreatedAt: c.CreatedAt.UTC(), K8GVersion: c.K8GVersion, Files: map[string]string{}, Paused: c.Paused, Keep: c.Keep}
	total := 0
	for name, raw := range files {
		total += len(raw)
		m.Files[name] = digest(raw)
	}
	if total > MaxPackBytes {
		return fmt.Errorf("pack is %d bytes, above the %d-byte limit", total, MaxPackBytes)
	}
	manifest, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	files[ManifestFile] = append(manifest, '\n')
	if c.Signer != nil {
		sig, err := sign(c.Signer, files[ManifestFile])
		if err != nil {
			return err
		}
		files[SignatureFile] = sig
	}
	if _, err := os.Lstat(dir); err == nil {
		return fmt.Errorf("%s already exists; a pack generation is never overwritten", dir)
	}
	parent := filepath.Dir(dir)
	if free, err := freeBytes(parent); err == nil && free < uint64(total+len(manifest))+spaceMargin {
		return fmt.Errorf("%w: %s has %d bytes free, the pack needs %d plus a %d-byte margin", ErrNoSpace, parent, free, total+len(manifest), spaceMargin)
	}
	// MkdirTemp creates the directory 0700.
	tmp, err := os.MkdirTemp(parent, "."+filepath.Base(dir)+".tmp-")
	if err != nil {
		return noSpace(err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(tmp)
		}
	}()
	for _, name := range []string{RulesFile, RoutinesFile, ProvenanceFile, ManifestFile, SignatureFile} {
		if raw, present := files[name]; present {
			if err := writeFile(filepath.Join(tmp, name), raw); err != nil {
				return noSpace(err)
			}
		}
	}
	if err := os.Rename(tmp, dir); err != nil {
		return noSpace(err)
	}
	ok = true
	return nil
}

// noSpace marks a full file system or quota as ErrNoSpace.
func noSpace(err error) error {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) || errors.Is(err, syscall.EFBIG) {
		return fmt.Errorf("%w: %v", ErrNoSpace, err)
	}
	return err
}

// writeFile is writeNew; tests replace it to fail mid-pack.
var writeFile = writeNew

// writeNew creates path and writes raw to it, synced to disk: a file
// system that accepted the write only into its cache could still run out
// of space later, and the rename must only publish what is stored.
func writeNew(path string, raw []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// CheckDir refuses a directory another account could change: it must be
// a real directory (not a symlink), owned by this user or root, and not
// writable by group or others.
func CheckDir(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0o022 != 0 {
		return errors.New("must be a directory, not a symlink, not writable by group or others")
	}
	return ownedByUserOrRoot(st)
}

// Read verifies and loads the pack in dir. now decides rule validity
// (expired rules are kept and skipped at evaluation).
func Read(dir string, now time.Time) (*Pack, error) {
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || st.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("learned pack must be a directory, not a symlink, not writable by group or others")
	}
	if err := ownedByUserOrRoot(st); err != nil {
		return nil, fmt.Errorf("learned pack directory: %w", err)
	}
	rawManifest, err := readTrusted(filepath.Join(dir, ManifestFile))
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	p := &Pack{Dir: dir, manifestRaw: rawManifest}
	if p.Signature, err = readSignature(dir); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	if err := decodeStrict(rawManifest, &p.Manifest); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	m := p.Manifest
	if m.SchemaVersion != SchemaVersion || m.Generation < 1 || m.CreatedAt.IsZero() || len(m.Files) == 0 || len(m.Files) > 3 {
		return nil, fmt.Errorf("manifest must be %s with a generation, a creation time and its files", SchemaVersion)
	}
	if len(m.Paused) > MaxNotes || m.Keep < 0 || m.Keep > 50 {
		return nil, errors.New("manifest pauses too many entries or keeps an invalid number of generations")
	}
	for _, e := range m.Paused {
		if !EntryPattern.MatchString(e) {
			return nil, errors.New("manifest pauses an invalid entry")
		}
	}
	if _, ok := m.Files[ProvenanceFile]; !ok {
		return nil, errors.New("manifest does not list provenance.json")
	}
	total := 0
	for name, want := range m.Files {
		if name != RulesFile && name != RoutinesFile && name != ProvenanceFile {
			return nil, fmt.Errorf("manifest lists an unknown file %q", name)
		}
		raw, err := readTrusted(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		total += len(raw)
		if total > MaxPackBytes {
			return nil, errors.New("pack is larger than its limit")
		}
		if digest(raw) != want {
			return nil, fmt.Errorf("%s does not match its SHA-256 in the manifest: the pack was changed after it was written", name)
		}
		switch name {
		case RulesFile:
			if p.Rules, err = localrules.Parse(raw, now); err != nil {
				return nil, err
			}
			p.RulesFile = new(localrules.File)
			if err := json.Unmarshal(raw, p.RulesFile); err != nil {
				return nil, err
			}
		case RoutinesFile:
			f, err := routine.Parse(raw)
			if err != nil {
				return nil, err
			}
			p.Routines = &f
		case ProvenanceFile:
			if err := decodeStrict(raw, &p.Provenance); err != nil {
				return nil, fmt.Errorf("provenance: %w", err)
			}
			if err := validateProvenance(p.Provenance); err != nil {
				return nil, err
			}
		}
	}
	return p, nil
}

func validateProvenance(p Provenance) error {
	if len(p.Notes) > MaxNotes || len(p.Gates) > 4096 || len(p.Sources) > 256 || len(p.Reorganized) > 4096 || len(p.Changes) > MaxChanges {
		return errors.New("provenance is over its limits")
	}
	for _, c := range p.Changes {
		if len(c.By) > 128 || len(c.Action) > 512 || c.By != evidence.Safe(c.By) || c.Action != evidence.Safe(c.Action) {
			return errors.New("provenance has an invalid change record")
		}
	}
	// Text is printed by 'learn show' and attached to findings: a pack
	// whose text carries control or format characters (terminal escape
	// sequences) is refused even when its hashes match.
	for _, n := range p.Notes {
		if !entryPattern.MatchString(n.Entry) || len(n.Text) > MaxNoteBytes || !plain(n.Text, MaxNoteBytes) || !plain(n.Provider, 64) || !plain(n.Model, 128) || !plain(n.Template, 128) {
			return errors.New("provenance has an invalid note")
		}
	}
	for _, r := range p.Reorganized {
		if !plain(r, MaxNoteBytes) {
			return errors.New("provenance has an invalid reorganization record")
		}
	}
	for _, g := range p.Gates {
		if !plain(g.Entry, 128) || !plain(g.Gate, 128) || !plain(g.Detail, 1024) {
			return errors.New("provenance has an invalid gate record")
		}
	}
	for _, s := range p.Sources {
		if !plain(s.Kind, 64) || !plain(s.Detail, 1024) {
			return errors.New("provenance has an invalid source record")
		}
	}
	return nil
}

// plain reports whether s is at most max bytes with no control or format
// characters.
func plain(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) })
}

func readTrusted(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("must be a regular file, not writable by group or others")
	}
	if err := ownedByUserOrRoot(st); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) {
		return nil, errors.New("changed while it was being opened")
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxPackBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxPackBytes {
		return nil, errors.New("too large")
	}
	return raw, nil
}

func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("data after the JSON object")
	}
	return nil
}
