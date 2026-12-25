package console

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// keyMsg is a key press: a named key ("up", "enter", "esc", "ctrl+c") or
// printable text in runes. A bracketed paste arrives as one keyMsg with
// paste set.
type keyMsg struct {
	key   string
	runes []rune
	paste bool
}

// Mouse buttons, as in the SGR mouse protocol.
const (
	mouseLeft      = 0
	mouseRight     = 2
	mouseWheelUp   = 64
	mouseWheelDown = 65
)

// mouseMsg is a mouse press (or wheel step) at a 0-based cell.
type mouseMsg struct {
	x, y   int
	button int
	press  bool
	// shift is held: a Shift+click marks a range.
	shift bool
}

type sizeMsg struct{ w, h int }

// Bounds on input the parser holds, so a stream of garbage or an endless
// paste cannot grow memory.
const (
	maxSequence = 64
	maxPaste    = 64 << 10
)

// parser turns terminal input bytes into key and mouse messages. It knows
// the sequences xterm-compatible terminals send for keys, SGR (1006) and
// X10 mouse reports and bracketed paste; anything else is dropped.
type parser struct {
	buf     []byte
	inPaste bool
	paste   []byte
}

func (p *parser) feed(b []byte) []any {
	p.buf = append(p.buf, b...)
	var out []any
	for len(p.buf) > 0 {
		if p.inPaste {
			end := strings.Index(string(p.buf), "\x1b[201~")
			if end < 0 {
				keep := max(0, len(p.buf)-5)
				p.paste = appendBounded(p.paste, p.buf[:keep])
				p.buf = p.buf[keep:]
				return out
			}
			p.paste = appendBounded(p.paste, p.buf[:end])
			out = append(out, keyMsg{runes: []rune(string(p.paste)), paste: true})
			p.buf, p.paste, p.inPaste = p.buf[end+6:], nil, false
			continue
		}
		msg, n := p.next()
		if n == 0 {
			if len(p.buf) > maxSequence {
				p.buf = p.buf[1:]
				continue
			}
			return out
		}
		p.buf = p.buf[n:]
		if msg != nil {
			out = append(out, msg)
		}
	}
	return out
}

// flush is called when no more input arrived shortly after a partial
// sequence: a lone ESC is the Esc key, anything else is dropped.
func (p *parser) flush() []any {
	if p.inPaste {
		return nil
	}
	defer func() { p.buf = p.buf[:0] }()
	if string(p.buf) == "\x1b" {
		return []any{keyMsg{key: "esc"}}
	}
	return nil
}

func appendBounded(dst, src []byte) []byte {
	room := maxPaste - len(dst)
	if room <= 0 {
		return dst
	}
	return append(dst, src[:min(len(src), room)]...)
}

var controlKeys = map[byte]string{'\r': "enter", '\n': "enter", '\t': "tab", 0x7f: "backspace", 0x08: "backspace", 0x03: "ctrl+c", 0x04: "ctrl+d", 0x1a: "ctrl+z"}

// next parses one message from the start of p.buf; n is 0 when more
// bytes are needed.
func (p *parser) next() (any, int) {
	b := p.buf
	switch c := b[0]; {
	case c == 0x1b:
		return p.escape()
	case c < 0x20 || c == 0x7f:
		if k, ok := controlKeys[c]; ok {
			return keyMsg{key: k}, 1
		}
		return nil, 1
	}
	// Printable text: as many complete runes as are buffered.
	var runes []rune
	i := 0
	for i < len(b) && b[i] >= 0x20 && b[i] != 0x7f {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size <= 1 {
			if !utf8.FullRune(b[i:]) {
				break
			}
			i++
			continue
		}
		runes = append(runes, r)
		i += size
	}
	if i == 0 {
		return nil, 0
	}
	if len(runes) == 0 {
		return nil, i
	}
	if len(runes) == 1 {
		return keyMsg{key: string(runes), runes: runes}, i
	}
	return keyMsg{runes: runes}, i
}

var csiKeys = map[byte]string{'A': "up", 'B': "down", 'C': "right", 'D': "left", 'H': "home", 'F': "end", 'Z': "shift+tab"}
var tildeKeys = map[string]string{"1": "home", "7": "home", "4": "end", "8": "end", "5": "pgup", "6": "pgdown", "3": "delete", "2": "insert"}

func (p *parser) escape() (any, int) {
	b := p.buf
	if len(b) == 1 {
		return nil, 0
	}
	switch b[1] {
	case '[':
		// X10 mouse: ESC [ M Cb Cx Cy.
		if len(b) >= 3 && b[2] == 'M' {
			if len(b) < 6 {
				return nil, 0
			}
			raw, x, y := int(b[3])-32, int(b[4])-33, int(b[5])-33
			if raw&32 != 0 { // motion
				return nil, 6
			}
			base := raw &^ 0x1c
			return mouseMsg{x: x, y: y, button: base, press: base&3 != 3 || base >= 64, shift: raw&4 != 0}, 6
		}
		end := 2
		for end < len(b) && (b[end] < 0x40 || b[end] > 0x7e) {
			end++
		}
		if end == len(b) {
			return nil, 0
		}
		params, final := string(b[2:end]), b[end]
		n := end + 1
		switch {
		case strings.HasPrefix(params, "<") && (final == 'M' || final == 'm'):
			f := strings.Split(params[1:], ";")
			if len(f) != 3 {
				return nil, n
			}
			btn, e1 := strconv.Atoi(f[0])
			x, e2 := strconv.Atoi(f[1])
			y, e3 := strconv.Atoi(f[2])
			if e1 != nil || e2 != nil || e3 != nil {
				return nil, n
			}
			if btn&32 != 0 { // motion
				return nil, n
			}
			return mouseMsg{x: x - 1, y: y - 1, button: btn &^ 0x1c, press: final == 'M', shift: btn&4 != 0}, n
		case params == "200" && final == '~':
			p.inPaste = true
			return nil, n
		case final == '~':
			key := params
			if i := strings.IndexByte(key, ';'); i >= 0 {
				key = key[:i]
			}
			if k, ok := tildeKeys[key]; ok {
				return keyMsg{key: k}, n
			}
			return nil, n
		}
		if k, ok := csiKeys[final]; ok && params == "1;2" && final >= 'A' && final <= 'D' {
			// Shift with an arrow (xterm modifier 2).
			return keyMsg{key: "shift+" + k}, n
		}
		if k, ok := csiKeys[final]; ok && !strings.ContainsAny(params, "?>") {
			return keyMsg{key: k}, n
		}
		return nil, n
	case 'O':
		if len(b) < 3 {
			return nil, 0
		}
		if k, ok := csiKeys[b[2]]; ok {
			return keyMsg{key: k}, 3
		}
		return nil, 3
	}
	// ESC then another byte (Alt+key or a slow Esc): Esc, and the byte is
	// parsed on its own.
	return keyMsg{key: "esc"}, 1
}
