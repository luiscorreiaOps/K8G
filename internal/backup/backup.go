// Package backup is the archive format of 'k8g config export' and
// 'k8g config import': a tar.gz holding a manifest.json and the user's
// settings files, each listed in the manifest with its kind, where it came
// from, its size and its SHA-256. It can be sealed with an AES-256 key
// file from 'k8g store new-key'.
//
// The format never decides what is safe to restore: Read verifies the
// archive itself (every name, type, size and checksum, within bounds),
// and the caller validates each entry with its owner's own checks before
// writing anything.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Format is the archive format version this K8G writes and the newest
// it reads.
const Format = 1

// ManifestName is the archive's first entry.
const ManifestName = "manifest.json"

// sealedMagic starts a sealed archive; it is also the AES-GCM additional
// data, so a sealed archive cannot be passed off as another format.
var sealedMagic = []byte("K8G-BACKUP-SEALED-1\n")

// Kind is what an entry is, which decides its checks and where it is
// restored.
type Kind string

// Kinds of entries.
const (
	KindConsole Kind = "console" // the console settings file
	KindCLI     Kind = "cli"     // the --config file
	KindModels  Kind = "models"  // the --model-config profiles file
	KindRules   Kind = "rules"   // a --local-rules file
	KindLearned Kind = "learned" // the files of a --learned-pack directory
	KindDB      Kind = "db"      // the incidents SQLite database
)

// Kinds are every kind, in restore order.
var Kinds = []Kind{KindConsole, KindCLI, KindModels, KindRules, KindLearned, KindDB}

// Known reports whether k is a kind of this format.
func Known(k Kind) bool {
	for _, x := range Kinds {
		if x == k {
			return true
		}
	}
	return false
}

// Limits bound what Read accepts.
type Limits struct {
	// MaxEntry bounds one settings entry; MaxDB the database entry.
	MaxEntry, MaxDB int64
	// MaxTotal bounds the uncompressed archive (and the sealed file).
	MaxTotal int64
	// MaxEntries bounds the number of entries.
	MaxEntries int
}

// DefaultLimits are generous for settings and a database, and still keep
// a hostile archive from filling the disk or memory.
var DefaultLimits = Limits{MaxEntry: 8 << 20, MaxDB: 512 << 20, MaxTotal: 768 << 20, MaxEntries: 4096}

// maxManifest bounds the manifest.
const maxManifest = 1 << 20

// Entry is one file of the archive.
type Entry struct {
	Kind Kind `json:"kind"`
	// Name is the file's path inside the archive, under its kind:
	// "console/console.json", "learned/1/gen-0003/rules.json".
	Name string `json:"name"`
	// Origin is where the file was: "~/..." under the home directory,
	// otherwise an absolute path. Group is the directory a learned pack
	// file belongs to, written the same way.
	Origin string `json:"origin"`
	Group  string `json:"group,omitempty"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest describes an archive.
type Manifest struct {
	Format     int       `json:"format"`
	K8GVersion string    `json:"k8gVersion"`
	CreatedAt  time.Time `json:"createdAt"`
	// Actor is the OS account and host that made it.
	Actor   string  `json:"actor"`
	Entries []Entry `json:"entries"`
}

// File is an entry with its content.
type File struct {
	Entry
	Data []byte
}

// Sum is the SHA-256 of data, hex-encoded.
func Sum(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// Encode writes the archive of files to w, sealed with key when key is
// not nil. Each File's size and checksum are set from its data.
func Encode(w io.Writer, m Manifest, files []File, key []byte) error {
	m.Format = Format
	m.Entries = m.Entries[:0]
	for i := range files {
		files[i].Size, files[i].SHA256 = int64(len(files[i].Data)), Sum(files[i].Data)
		if err := checkEntry(files[i].Entry); err != nil {
			return err
		}
		m.Entries = append(m.Entries, files[i].Entry)
	}
	manifest, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	put := func(name string, data []byte) error {
		h := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: m.CreatedAt.UTC().Truncate(time.Second), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := put(ManifestName, manifest); err != nil {
		return err
	}
	for _, f := range files {
		if err := put(f.Name, f.Data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	out := buf.Bytes()
	if key != nil {
		if out, err = seal(key, out); err != nil {
			return err
		}
	}
	_, err = w.Write(out)
	return err
}

// Sealed reports whether raw is a sealed archive.
func Sealed(raw []byte) bool { return bytes.HasPrefix(raw, sealedMagic) }

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(key, plain []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte(nil), sealedMagic...)
	out = append(out, nonce...)
	return g.Seal(out, nonce, plain, sealedMagic), nil
}

func unseal(key, raw []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	body := raw[len(sealedMagic):]
	if len(body) < g.NonceSize() {
		return nil, errors.New("the sealed backup is truncated")
	}
	plain, err := g.Open(nil, body[:g.NonceSize()], body[g.NonceSize():], sealedMagic)
	if err != nil {
		return nil, errors.New("the backup does not open with this key, or was changed")
	}
	return plain, nil
}

// Read verifies and decodes an archive: a sealed one needs key, a plain
// one refuses a key (so a missing seal is noticed). It refuses any entry
// that is not a regular file, a name that is absolute, has "..", is not
// clean or repeats, an unknown kind, a newer format, an entry the
// manifest does not list (or one it lists that is missing), a size or
// checksum that differs, and anything beyond limits.
func Read(r io.Reader, key []byte, lim Limits) (Manifest, []File, error) {
	var m Manifest
	raw, err := io.ReadAll(io.LimitReader(r, lim.MaxTotal+1))
	if err != nil {
		return m, nil, err
	}
	if int64(len(raw)) > lim.MaxTotal {
		return m, nil, fmt.Errorf("the backup exceeds %d bytes", lim.MaxTotal)
	}
	switch {
	case Sealed(raw) && key == nil:
		return m, nil, errors.New("the backup is encrypted: give the key file it was made with")
	case Sealed(raw):
		if raw, err = unseal(key, raw); err != nil {
			return m, nil, err
		}
	case key != nil:
		return m, nil, errors.New("the backup is not encrypted, but a key file was given")
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return m, nil, errors.New("not a K8G backup (not gzip)")
	}
	gz.Multistream(false)
	// total counts every uncompressed byte, headers included: a small
	// archive that expands beyond the bound stops here.
	counted := &limitedReader{r: gz, left: lim.MaxTotal}
	tr := tar.NewReader(counted)
	seen := map[string]bool{}
	var files []File
	byName := map[string]Entry{}
	for i := 0; ; i++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if counted.over {
				return m, nil, fmt.Errorf("the backup expands beyond %d bytes", lim.MaxTotal)
			}
			return m, nil, fmt.Errorf("damaged archive: %w", err)
		}
		if err := checkName(h.Name); err != nil {
			return m, nil, err
		}
		if h.Typeflag != tar.TypeReg {
			return m, nil, fmt.Errorf("entry %q is not a regular file (links, devices and directories are refused)", h.Name)
		}
		if seen[h.Name] {
			return m, nil, fmt.Errorf("entry %q appears twice", h.Name)
		}
		seen[h.Name] = true
		if i == 0 {
			if h.Name != ManifestName || h.Size > maxManifest {
				return m, nil, errors.New("the first entry must be a manifest.json of at most 1 MiB")
			}
			data, err := readExactly(tr, h.Size, counted)
			if err != nil {
				return m, nil, err
			}
			if m, err = decodeManifest(data, lim); err != nil {
				return m, nil, err
			}
			for _, e := range m.Entries {
				byName[e.Name] = e
			}
			continue
		}
		e, ok := byName[h.Name]
		if !ok {
			return m, nil, fmt.Errorf("entry %q is not in the manifest", h.Name)
		}
		if h.Size != e.Size {
			return m, nil, fmt.Errorf("entry %q is %d bytes, the manifest says %d", h.Name, h.Size, e.Size)
		}
		data, err := readExactly(tr, h.Size, counted)
		if err != nil {
			return m, nil, err
		}
		if Sum(data) != e.SHA256 {
			return m, nil, fmt.Errorf("entry %q does not match its checksum", h.Name)
		}
		files = append(files, File{Entry: e, Data: data})
	}
	if m.Format == 0 {
		return m, nil, errors.New("the backup has no manifest")
	}
	if len(files) != len(m.Entries) {
		return m, nil, fmt.Errorf("the manifest lists %d entries, the archive holds %d", len(m.Entries), len(files))
	}
	return m, files, nil
}

type limitedReader struct {
	r    io.Reader
	left int64
	over bool
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		l.over = true
		return 0, errors.New("size bound reached")
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

func readExactly(r io.Reader, size int64, counted *limitedReader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, size+1))
	if err != nil {
		if counted.over {
			return nil, errors.New("the backup expands beyond its size bound")
		}
		return nil, fmt.Errorf("damaged archive: %w", err)
	}
	if int64(len(data)) != size {
		return nil, errors.New("damaged archive: an entry is truncated")
	}
	return data, nil
}

func decodeManifest(data []byte, lim Limits) (Manifest, error) {
	var m Manifest
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return m, fmt.Errorf("invalid manifest: %w", err)
	}
	if d.More() {
		return m, errors.New("invalid manifest: more than one JSON value")
	}
	switch {
	case m.Format > Format:
		return m, fmt.Errorf("the backup is format %d, newer than this K8G reads (%d): update K8G to restore it", m.Format, Format)
	case m.Format < 1:
		return m, errors.New("invalid manifest: no format version")
	case len(m.Entries) > lim.MaxEntries:
		return m, fmt.Errorf("the backup has more than %d entries", lim.MaxEntries)
	}
	names := map[string]bool{}
	var total int64
	for _, e := range m.Entries {
		if err := checkEntry(e); err != nil {
			return m, err
		}
		if names[e.Name] {
			return m, fmt.Errorf("the manifest lists %q twice", e.Name)
		}
		names[e.Name] = true
		max := lim.MaxEntry
		if e.Kind == KindDB {
			max = lim.MaxDB
		}
		if e.Size < 0 || e.Size > max {
			return m, fmt.Errorf("entry %q is %d bytes, beyond the %d-byte bound of a %s entry", e.Name, e.Size, max, e.Kind)
		}
		total += e.Size
		if total > lim.MaxTotal {
			return m, fmt.Errorf("the backup's entries exceed %d bytes", lim.MaxTotal)
		}
	}
	return m, nil
}

// checkEntry checks one manifest entry.
func checkEntry(e Entry) error {
	if !Known(e.Kind) {
		return fmt.Errorf("entry %q has an unknown kind %q", e.Name, e.Kind)
	}
	if err := checkName(e.Name); err != nil {
		return err
	}
	if e.Name == ManifestName || !strings.HasPrefix(e.Name, string(e.Kind)+"/") {
		return fmt.Errorf("entry %q must be under %s/", e.Name, e.Kind)
	}
	if len(e.SHA256) != 64 || strings.Trim(e.SHA256, "0123456789abcdef") != "" {
		return fmt.Errorf("entry %q has an invalid checksum", e.Name)
	}
	if err := CheckOrigin(e.Origin); err != nil {
		return fmt.Errorf("entry %q: %w", e.Name, err)
	}
	if e.Group != "" {
		if err := CheckOrigin(e.Group); err != nil {
			return fmt.Errorf("entry %q: %w", e.Name, err)
		}
		if e.Kind != KindLearned || !strings.HasPrefix(e.Origin, strings.TrimSuffix(e.Group, "/")+"/") {
			return fmt.Errorf("entry %q: its origin is not inside its group", e.Name)
		}
	} else if e.Kind == KindLearned {
		return fmt.Errorf("entry %q: a learned pack file needs its group", e.Name)
	}
	return nil
}

// checkName refuses an archive name that is not a short, clean, relative
// path of printable characters.
func checkName(name string) error {
	switch {
	case name == "" || len(name) > 255 || !utf8.ValidString(name):
		return fmt.Errorf("entry name %q is empty, too long or not UTF-8", name)
	case strings.HasPrefix(name, "/") || strings.Contains(name, `\`) || (len(name) > 1 && name[1] == ':'):
		return fmt.Errorf("entry name %q is absolute", name)
	case path.Clean(name) != name || name == "." || strings.HasPrefix(name, "../") || name == ".." || strings.Contains(name, "/../"):
		return fmt.Errorf("entry name %q is not a clean relative path", name)
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("entry name %q has a control character", name)
		}
	}
	return nil
}

// CheckOrigin refuses an origin that is not "~/..." or absolute, clean,
// short and printable.
func CheckOrigin(o string) error {
	rest, home := strings.CutPrefix(o, "~/")
	switch {
	case o == "" || len(o) > 1024 || !utf8.ValidString(o):
		return fmt.Errorf("origin %q is empty, too long or not UTF-8", o)
	case !home && !strings.HasPrefix(o, "/"):
		return fmt.Errorf("origin %q is neither under ~/ nor absolute", o)
	case home && (rest == "" || path.Clean(rest) != rest || strings.HasPrefix(rest, "../") || rest == ".." || strings.HasPrefix(rest, "/")):
		return fmt.Errorf("origin %q is not a clean path under ~/", o)
	case !home && path.Clean(o) != o:
		return fmt.Errorf("origin %q is not a clean path", o)
	case strings.Contains(o, `\`):
		return fmt.Errorf("origin %q has a backslash", o)
	}
	for _, r := range o {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("origin %q has a control character", o)
		}
	}
	return nil
}
