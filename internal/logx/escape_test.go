package logx

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode"
)

// hostile carries an OSC title sequence, a CSI clear screen, C1 CSI and
// OSC, a right-to-left override and a zero-width space.
const hostile = "/\x1b]0;owned\x07\x1b[2J\u009b31m\u009d0;x\u202etxt.exe\u200b"

func assertNoUnsafe(t *testing.T, out string) {
	t.Helper()
	for _, r := range out {
		if r == '\n' {
			continue
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			t.Fatalf("unsafe rune %U reached the log: %q", r, out)
		}
	}
}

func TestPrettyLogEscapesControlAndFormatCharacters(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, Options{Level: Debug})
	l.Infof("GET %s", hostile)
	l.Log(Warn, "rejected"+hostile, F("path"+hostile, hostile), F("plain", "a\u202eb"))
	l.Banner("title"+hostile, F("k"+hostile, hostile))
	l.Section("s%s", hostile)
	l.Closing("c%s", hostile)
	assertNoUnsafe(t, out.String())
	for _, want := range []string{`\x1b]0;owned\x07`, `\x9b31m`, `\x9d0;x`, `\u202etxt.exe`, `\u200b`} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("expected the visible escape %s in %q", want, out.String())
		}
	}
}

func TestJSONLogEscapesC1AndFormatCharactersAndKeepsData(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, Options{Format: JSON})
	l.Log(Info, "msg"+hostile, F("path", hostile))
	assertNoUnsafe(t, out.String())
	var ev map[string]string
	if err := json.Unmarshal(out.Bytes(), &ev); err != nil {
		t.Fatalf("not one JSON object: %v: %q", err, out.String())
	}
	if ev["msg"] != "msg"+hostile || ev["path"] != hostile {
		t.Fatalf("data changed: %q", ev)
	}
}

// A request path such as "/%1b]0;..." reaches the access log decoded; it
// must not reach the terminal as an escape sequence.
func TestAccessLogEscapesARequestPath(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, Options{Level: Debug})
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	AccessLog(l, next).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/%1b]0;owned%07%e2%80%ae", nil))
	assertNoUnsafe(t, out.String())
	if !strings.Contains(out.String(), `/\x1b]0;owned\x07\u202e`) {
		t.Fatalf("path not shown escaped: %q", out.String())
	}
}
