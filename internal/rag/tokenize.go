// Package rag implements bounded, local retrieval over runbook chunks and
// past-incident records: a heading-aware Markdown chunker, an EN/PT-BR
// tokenizer, Okapi BM25, exact cosine search over normalized vectors and
// Reciprocal Rank Fusion. It holds no I/O: callers load chunks and vectors
// from the incident store and embed text through an Embedder.
//
// Retrieved text is reference data for an advisory model. Nothing in this
// package changes findings or severity.
package rag

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxTokensPerText bounds the tokens kept from one text so a pathological
// document cannot inflate the in-memory index.
const MaxTokensPerText = 8192

// foldTable maps precomposed Latin letters to their base letter so
// "memória", "memoria" and "MEMÓRIA" produce the same token. It covers
// Latin-1 and the Latin Extended-A letters used by Portuguese, Spanish and
// French, which is all the tokenizer claims to fold.
var foldTable = map[rune]rune{
	'á': 'a', 'à': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a', 'ā': 'a',
	'ç': 'c', 'ć': 'c', 'č': 'c',
	'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e', 'ē': 'e', 'ę': 'e', 'ě': 'e',
	'í': 'i', 'ì': 'i', 'î': 'i', 'ï': 'i', 'ī': 'i',
	'ñ': 'n', 'ń': 'n',
	'ó': 'o', 'ò': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ø': 'o', 'ō': 'o',
	'ú': 'u', 'ù': 'u', 'û': 'u', 'ü': 'u', 'ū': 'u',
	'ý': 'y', 'ÿ': 'y',
	'Á': 'a', 'À': 'a', 'Â': 'a', 'Ã': 'a', 'Ä': 'a', 'Å': 'a',
	'Ç': 'c', 'É': 'e', 'È': 'e', 'Ê': 'e', 'Ë': 'e',
	'Í': 'i', 'Ì': 'i', 'Î': 'i', 'Ï': 'i', 'Ñ': 'n',
	'Ó': 'o', 'Ò': 'o', 'Ô': 'o', 'Õ': 'o', 'Ö': 'o', 'Ø': 'o',
	'Ú': 'u', 'Ù': 'u', 'Û': 'u', 'Ü': 'u', 'Ý': 'y',
}

// stopwords are short English and Portuguese function words. The lists are
// deliberately small: words such as "not", "no", "sem" or "off" carry
// meaning in operational text and are kept.
var stopwords = func() map[string]bool {
	words := []string{
		// English
		"a", "an", "and", "are", "as", "at", "be", "been", "by", "for", "from", "has", "have", "if", "in", "into", "is", "it", "its", "of", "on", "or", "that", "the", "their", "then", "there", "these", "this", "to", "was", "were", "when", "which", "while", "with", "you", "your", "can", "will", "how", "what", "why", "do", "does",
		// Portuguese (diacritics already folded)
		"o", "os", "as", "um", "uma", "uns", "umas", "de", "do", "da", "dos", "das", "em", "no", "na", "nos", "nas", "por", "pelo", "pela", "para", "com", "que", "se", "ao", "aos", "e", "ou", "como", "mais", "mas", "ja", "esta", "este", "isso", "isto", "essa", "esse", "seu", "sua", "quando", "onde", "qual", "porque", "foi", "ser", "sao", "tem",
	}
	set := make(map[string]bool, len(words))
	for _, w := range words {
		set[w] = true
	}
	return set
}()

// Fold lowercases s and removes the diacritics listed in foldTable, and
// drops combining marks (Unicode category Mn), so decomposed text (NFD, as
// some editors and macOS file systems write it: "memo\u0301ria") folds like
// its precomposed form.
func Fold(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if f, ok := foldTable[r]; ok {
			b.WriteRune(f)
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// Tokenize splits text into search tokens. Kubernetes identifiers are kept
// whole and also split into their parts, so "pod.oom-killed" yields
// "pod.oom-killed", "pod", "oom" and "killed", and "CrashLoopBackOff" yields
// "crashloopbackoff", "crash", "loop", "back" and "off". Plain words are
// folded, filtered against the stopword lists and lightly de-pluralized.
func Tokenize(text string) []string {
	tokens := make([]string, 0, 16)
	emit := func(t string) bool {
		if len(tokens) >= MaxTokensPerText {
			return false
		}
		tokens = append(tokens, t)
		return true
	}
	start := -1
	for i, r := range text {
		if isWordRune(r) || (start >= 0 && isJoiner(r)) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if !emitWord(text[start:i], emit) {
				return tokens
			}
			start = -1
		}
	}
	if start >= 0 {
		emitWord(text[start:], emit)
	}
	return tokens
}

// isWordRune reports letters, digits and combining marks; a mark belongs
// to the letter before it, so decomposed accents do not split a word.
func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.Mn, r)
}

// isJoiner reports runes that join the parts of one identifier
// ("kube-system", "pod.oom-killed", "max_surge"). A slash is not a joiner:
// "Deployment/payments/api" is three tokens.
func isJoiner(r rune) bool {
	return r == '-' || r == '.' || r == '_'
}

func emitWord(word string, emit func(string) bool) bool {
	word = strings.TrimRight(word, "-._")
	if word == "" {
		return true
	}
	parts := strings.FieldsFunc(word, isJoiner)
	if len(parts) > 1 {
		whole := Fold(word)
		if !emit(whole) {
			return false
		}
		for _, p := range parts {
			if !emitPlain(p, emit) {
				return false
			}
		}
		return true
	}
	return emitPlain(word, emit)
}

// emitPlain emits one joiner-free word; a camelCase word is emitted whole
// and as its parts.
func emitPlain(word string, emit func(string) bool) bool {
	camel := camelParts(word)
	folded := Fold(word)
	if len(camel) > 1 {
		if !emit(folded) {
			return false
		}
		for _, p := range camel {
			if t, ok := normalizeWord(Fold(p)); ok {
				if !emit(t) {
					return false
				}
			}
		}
		return true
	}
	if t, ok := normalizeWord(folded); ok {
		return emit(t)
	}
	return true
}

// normalizeWord drops stopwords and one-character tokens and strips a
// plural "s" from longer alphabetic words, so "pods" and "pod" or
// "reinicios" and "reinicio" match.
func normalizeWord(w string) (string, bool) {
	if utf8.RuneCountInString(w) < 2 || stopwords[w] {
		return "", false
	}
	if len(w) > 4 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && !strings.HasSuffix(w, "us") && !strings.HasSuffix(w, "is") && alphabetic(w) {
		w = w[:len(w)-1]
	}
	return w, true
}

func alphabetic(s string) bool {
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.Is(unicode.Mn, r) {
			return false
		}
	}
	return true
}

// camelParts splits "CrashLoopBackOff" into Crash, Loop, Back, Off and
// "HTTPServerError" into HTTP, Server, Error. A word that is all one case
// returns itself.
func camelParts(word string) []string {
	runes := []rune(word)
	if len(runes) < 4 {
		return []string{word}
	}
	var parts []string
	start := 0
	for i := 1; i < len(runes); i++ {
		prev, cur := runes[i-1], runes[i]
		boundary := false
		switch {
		case unicode.IsLower(prev) && unicode.IsUpper(cur):
			boundary = true
		case unicode.IsUpper(prev) && unicode.IsUpper(cur) && i+1 < len(runes) && unicode.IsLower(runes[i+1]):
			boundary = true
		case unicode.IsLetter(prev) && unicode.IsDigit(cur), unicode.IsDigit(prev) && unicode.IsLetter(cur):
			boundary = true
		}
		if boundary {
			parts = append(parts, string(runes[start:i]))
			start = i
		}
	}
	parts = append(parts, string(runes[start:]))
	return parts
}
