package rag

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Chunking bounds, in bytes of Markdown. Chunks aim for TargetChunkBytes
// and never exceed MaxChunkBytes unless a single fenced code block is
// larger, in which case the block is kept whole up to MaxFenceBytes before
// it is split by lines.
const (
	TargetChunkBytes = 1000
	MaxChunkBytes    = 1200
	MaxFenceBytes    = 4000
	OverlapBytes     = 120
	// MaxChunksPerDocument and MaxChunks bound the chunk table. The
	// runbook loader caps a collection at 500 documents and 10 MiB, which
	// at the target size is about 10k chunks.
	MaxChunksPerDocument = 1024
	MaxChunks            = 20000
	MaxHeadingDepth      = 6
	maxHeadingText       = 200
)

// Chunk is one retrievable passage of a document.
type Chunk struct {
	// ID is sha256(document content hash ":" ordinal): stable while the
	// document is unchanged, so embeddings can be reused across reindexes.
	ID          string
	DocumentID  string
	Path        string
	Title       string
	Ordinal     int
	HeadingPath []string
	Text        string
	// ContentHash is sha256 of SearchText, the exact text that is indexed
	// and embedded (title, heading path and Text); an embedding is reused
	// only when it was computed for the same ContentHash. Hashing Text alone
	// would reuse a vector after a title change, such as renaming a document
	// whose title falls back to its file name.
	ContentHash string
}

// Citation renders "path#Heading > Sub", or the bare path for text before
// the first heading.
func (c Chunk) Citation() string {
	return Citation(c.Path, c.HeadingPath)
}

// Citation renders a chunk citation from its parts.
func Citation(path string, headings []string) string {
	if len(headings) == 0 {
		return path
	}
	return path + "#" + strings.Join(headings, " > ")
}

// SearchText is what the lexical index and the embedder see: title and
// heading path give a passage its context, which matters most for short
// sections.
func (c Chunk) SearchText() string {
	var b strings.Builder
	b.WriteString(c.Title)
	for _, h := range c.HeadingPath {
		if h == c.Title {
			continue
		}
		b.WriteString(" / ")
		b.WriteString(h)
	}
	b.WriteString("\n")
	b.WriteString(c.Text)
	return b.String()
}

// SourceDocument is the input to ChunkDocument.
type SourceDocument struct {
	ID, Path, Title, ContentHash, Content string
}

type block struct {
	text  string
	fence bool
}

type section struct {
	headings []string
	blocks   []block
}

// ChunkDocument splits Markdown by ATX headings into sections and packs
// each section's paragraphs and fenced code blocks into chunks of about
// TargetChunkBytes, carrying OverlapBytes of prose from one chunk into the
// next within a section. Headings inside fenced code blocks are ignored.
// Output is deterministic for a given input.
func ChunkDocument(doc SourceDocument) []Chunk {
	sections := splitSections(doc.Content)
	var chunks []Chunk
	for _, s := range sections {
		for _, text := range packSection(s.blocks) {
			if len(chunks) >= MaxChunksPerDocument {
				return chunks
			}
			text = strings.TrimSpace(text)
			if text == "" {
				continue
			}
			ordinal := len(chunks)
			c := Chunk{
				ID:          digest(doc.ContentHash + ":" + strconv.Itoa(ordinal)),
				DocumentID:  doc.ID,
				Path:        doc.Path,
				Title:       doc.Title,
				Ordinal:     ordinal,
				HeadingPath: append([]string(nil), s.headings...),
				Text:        text,
			}
			c.ContentHash = digest(c.SearchText())
			chunks = append(chunks, c)
		}
	}
	return chunks
}

func splitSections(content string) []section {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(content, "\n")
	var sections []section
	current := section{}
	var stack []string
	var paragraph []string
	var fenceLines []string
	fenceMarker := ""
	flushParagraph := func() {
		if len(paragraph) > 0 {
			current.blocks = append(current.blocks, block{text: strings.Join(paragraph, "\n")})
			paragraph = nil
		}
	}
	flushSection := func() {
		flushParagraph()
		if len(current.blocks) > 0 {
			sections = append(sections, current)
		}
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if fenceMarker != "" {
			fenceLines = append(fenceLines, line)
			if strings.HasPrefix(trimmed, fenceMarker) && strings.Trim(trimmed, fenceMarker[:1]) == "" {
				current.blocks = append(current.blocks, block{text: strings.Join(fenceLines, "\n"), fence: true})
				fenceLines, fenceMarker = nil, ""
			}
			continue
		}
		if marker := fenceOpen(trimmed); marker != "" {
			flushParagraph()
			fenceMarker = marker
			fenceLines = []string{line}
			continue
		}
		if level, text, ok := atxHeading(line); ok {
			flushSection()
			if level > len(stack)+1 {
				level = len(stack) + 1
			}
			stack = append(stack[:level-1], text)
			current = section{headings: append([]string(nil), stack...)}
			continue
		}
		if trimmed == "" {
			flushParagraph()
			continue
		}
		paragraph = append(paragraph, line)
	}
	if fenceMarker != "" {
		// An unterminated fence runs to the end of the document, as in
		// CommonMark.
		current.blocks = append(current.blocks, block{text: strings.Join(fenceLines, "\n"), fence: true})
	}
	flushSection()
	return sections
}

func fenceOpen(trimmed string) string {
	for _, marker := range []string{"```", "~~~"} {
		if strings.HasPrefix(trimmed, marker) {
			return marker
		}
	}
	return ""
}

// atxHeading parses "# Title" through "###### Title" with at most three
// leading spaces.
func atxHeading(line string) (int, string, bool) {
	indent := len(line) - len(strings.TrimLeft(line, " "))
	if indent > 3 {
		return 0, "", false
	}
	rest := line[indent:]
	level := 0
	for level < len(rest) && rest[level] == '#' {
		level++
	}
	if level == 0 || level > MaxHeadingDepth {
		return 0, "", false
	}
	if level < len(rest) && rest[level] != ' ' && rest[level] != '\t' {
		return 0, "", false
	}
	text := strings.TrimSpace(rest[level:])
	text = strings.TrimSpace(strings.TrimRight(text, "#"))
	if text == "" {
		return 0, "", false
	}
	return level, truncateBytes(strings.Join(strings.Fields(text), " "), maxHeadingText), true
}

// packSection greedily packs blocks into chunks. A prose block longer than
// MaxChunkBytes is split at sentence or word boundaries; a fenced block is
// kept whole up to MaxFenceBytes.
func packSection(blocks []block) []string {
	var pieces []block
	for _, b := range blocks {
		switch {
		case b.fence && len(b.text) <= MaxFenceBytes:
			pieces = append(pieces, b)
		case b.fence:
			for _, part := range splitLines(b.text, MaxChunkBytes) {
				pieces = append(pieces, block{text: part, fence: true})
			}
		case len(b.text) > MaxChunkBytes:
			for _, part := range splitProse(b.text, TargetChunkBytes) {
				pieces = append(pieces, block{text: part})
			}
		default:
			pieces = append(pieces, b)
		}
	}
	var out []string
	var current strings.Builder
	lastFence := false
	for _, p := range pieces {
		if current.Len() > 0 && current.Len()+2+len(p.text) > MaxChunkBytes {
			previous := current.String()
			out = append(out, previous)
			current.Reset()
			if !lastFence && !p.fence {
				if tail := overlapTail(previous); tail != "" && len(tail)+2+len(p.text) <= MaxChunkBytes {
					current.WriteString(tail)
				}
			}
		}
		if current.Len() > 0 {
			current.WriteString("\n\n")
		}
		current.WriteString(p.text)
		lastFence = p.fence
	}
	if current.Len() > 0 {
		out = append(out, current.String())
	}
	return out
}

// overlapTail returns up to OverlapBytes from the end of s, starting at a
// word boundary.
func overlapTail(s string) string {
	if len(s) <= OverlapBytes {
		return ""
	}
	tail := s[len(s)-OverlapBytes:]
	for !utf8.RuneStart(tail[0]) {
		tail = tail[1:]
	}
	if i := strings.IndexAny(tail, " \n"); i >= 0 && i+1 < len(tail) {
		tail = tail[i+1:]
	}
	return "... " + strings.TrimSpace(tail)
}

func splitProse(text string, target int) []string {
	var out []string
	for len(text) > target {
		cut := -1
		for _, sep := range []string{". ", ".\n", "\n", "; ", " "} {
			if i := strings.LastIndex(text[:target], sep); i > target/2 {
				cut = i + len(sep)
				break
			}
		}
		if cut < 0 {
			cut = target
			for cut > 0 && !utf8.RuneStart(text[cut]) {
				cut--
			}
		}
		out = append(out, strings.TrimSpace(text[:cut]))
		text = text[cut:]
	}
	if strings.TrimSpace(text) != "" {
		out = append(out, strings.TrimSpace(text))
	}
	return out
}

func splitLines(text string, limit int) []string {
	var out []string
	var current strings.Builder
	for _, line := range strings.Split(text, "\n") {
		for len(line) > limit {
			cut := limit
			for cut > 0 && !utf8.RuneStart(line[cut]) {
				cut--
			}
			if current.Len() > 0 {
				out = append(out, current.String())
				current.Reset()
			}
			out = append(out, line[:cut])
			line = line[cut:]
		}
		if current.Len() > 0 && current.Len()+1+len(line) > limit {
			out = append(out, current.String())
			current.Reset()
		}
		if current.Len() > 0 {
			current.WriteString("\n")
		}
		current.WriteString(line)
	}
	if current.Len() > 0 {
		out = append(out, current.String())
	}
	return out
}

func truncateBytes(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
