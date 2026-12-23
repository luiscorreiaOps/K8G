package local

import "strings"

// reasoningTags are the inline reasoning blocks some servers leave in the
// answer when no reasoning parser is configured (for example llama.cpp
// serving qwen3 or DeepSeek-R1 distills).
var reasoningTags = [][2]string{{"<think>", "</think>"}, {"<thinking>", "</thinking>"}, {"<reasoning>", "</reasoning>"}}

// StripReasoning removes leading inline reasoning blocks from a model
// answer, so a reasoning model's "<think>...</think>B" parses as "B". An
// unterminated block means the model never reached its answer, and yields
// "". Text that does not start with a reasoning tag is returned trimmed and
// otherwise untouched.
func StripReasoning(content string) string {
	rest := strings.TrimSpace(content)
	for {
		stripped := false
		for _, tag := range reasoningTags {
			if len(rest) < len(tag[0]) || !strings.EqualFold(rest[:len(tag[0])], tag[0]) {
				continue
			}
			end := indexFoldASCII(rest, tag[1])
			if end < 0 {
				return ""
			}
			rest = strings.TrimSpace(rest[end+len(tag[1]):])
			stripped = true
		}
		if !stripped {
			return rest
		}
	}
}

// indexFoldASCII returns the byte index in s of the first match of the
// ASCII needle, ignoring ASCII case, or -1. It never changes s, so the
// index stays valid for slicing s: strings.ToLower can change the byte
// length of some runes (U+023A grows, U+0130 shrinks), and an index into
// the lowered copy could cut the answer at the wrong place or panic.
func indexFoldASCII(s, needle string) int {
	for i := 0; i+len(needle) <= len(s); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			if lowerASCII(s[i+j]) != lowerASCII(needle[j]) {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}
