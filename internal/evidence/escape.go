package evidence

import (
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// unsafeRune reports whether r can change how a terminal or a text viewer
// shows the text around it: C0 and C1 controls (ESC starts terminal escape
// sequences, CSI U+009B and OSC U+009D do the same on some terminals), DEL,
// Unicode format characters (bidirectional overrides such as U+202E,
// zero-width characters) and the line and paragraph separators.
func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf) || r == '\u2028' || r == '\u2029'
}

// EscapeUnsafe makes s safe to write to a terminal without losing what it
// held: every unsafe rune (see unsafeRune) and every byte that is not
// valid UTF-8 is written as a visible escape, \xNN below U+0100 and
// \uNNNN or \UNNNNNNNN above. Other text is unchanged.
func EscapeUnsafe(s string) string {
	i := strings.IndexFunc(s, func(r rune) bool { return r == utf8.RuneError || unsafeRune(r) })
	if i < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	b.WriteString(s[:i])
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case !unsafeRune(r):
			b.WriteString(s[i : i+size])
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r <= 0xFFFF:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
		i += size
	}
	return b.String()
}

// EscapeJSON returns raw, a JSON document as encoding/json writes it, with
// every unsafe rune (see unsafeRune) that encoding/json leaves as is (DEL,
// C1 controls, format characters such as U+202E) written as a \uNNNN
// escape. The decoded data is unchanged; a terminal showing the document
// can no longer be driven by it. Such runes can only occur inside JSON
// strings, where \uNNNN is a valid escape. JSON whitespace between
// tokens (indentation) is kept.
func EscapeJSON(raw []byte) []byte {
	i := strings.IndexFunc(string(raw), jsonUnsafe)
	if i < 0 {
		return raw
	}
	out := make([]byte, 0, len(raw)+16)
	out = append(out, raw[:i]...)
	for i < len(raw) {
		r, size := utf8.DecodeRune(raw[i:])
		if size == 1 && r == utf8.RuneError || !jsonUnsafe(r) {
			out = append(out, raw[i:i+size]...)
		} else if r > 0xFFFF {
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
		} else {
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		i += size
	}
	return out
}

// jsonUnsafe is unsafeRune without JSON's insignificant whitespace.
func jsonUnsafe(r rune) bool {
	return r != '\n' && r != '\r' && r != '\t' && unsafeRune(r)
}

// JSONWriter returns a writer that applies EscapeJSON to every Write, for
// a json.Encoder writing to a terminal, a file or an HTTP response:
// encoding/json escapes C0 controls but leaves DEL, C1 controls and
// format characters such as U+202E as they are. An Encoder writes each
// value in one call, so a rune is never split between two writes.
func JSONWriter(w io.Writer) io.Writer { return jsonWriter{w} }

type jsonWriter struct{ w io.Writer }

func (j jsonWriter) Write(p []byte) (int, error) {
	if _, err := j.w.Write(EscapeJSON(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}
