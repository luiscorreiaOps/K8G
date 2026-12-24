// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// hostile builds a tar.gz from raw headers and bodies, manifest included
// as given: nothing is fixed up.
func hostile(t *testing.T, m any, entries ...struct {
	h    tar.Header
	body []byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if m != nil {
		raw, _ := json.Marshal(m)
		_ = tw.WriteHeader(&tar.Header{Name: ManifestName, Mode: 0o600, Size: int64(len(raw)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(raw)
	}
	for _, e := range entries {
		h := e.h
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			_, _ = tw.Write(e.body)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

type ent = struct {
	h    tar.Header
	body []byte
}

func reg(name string, body []byte) ent {
	return ent{tar.Header{Name: name, Mode: 0o600, Typeflag: tar.TypeReg}, body}
}

func manifestOf(entries ...Entry) Manifest {
	return Manifest{Format: Format, K8GVersion: "test", CreatedAt: time.Unix(0, 0), Actor: "a", Entries: entries}
}

func entryFor(kind Kind, name, origin string, body []byte) Entry {
	return Entry{Kind: kind, Name: name, Origin: origin, Size: int64(len(body)), SHA256: Sum(body)}
}

func TestReadRefusesHostileArchives(t *testing.T) {
	body := []byte(`{"apiVersion":"k8g.console/v1"}`)
	good := entryFor(KindConsole, "console/console.json", "~/.config/k8g/console.json", body)
	small := Limits{MaxEntry: 1 << 10, MaxDB: 2 << 10, MaxTotal: 64 << 10, MaxEntries: 8}
	bomb := bytes.Repeat([]byte{0}, 200<<10)
	cases := map[string]struct {
		raw  []byte
		want string
	}{
		"traversal name":              {hostile(t, manifestOf(entryFor(KindConsole, "console/../../.bashrc", "~/.bashrc", body)), reg("console/../../.bashrc", body)), "not a clean relative path"},
		"absolute name":               {hostile(t, manifestOf(entryFor(KindCLI, "/etc/passwd", "/etc/passwd", body)), reg("/etc/passwd", body)), "absolute"},
		"symlink":                     {hostile(t, manifestOf(good), ent{tar.Header{Name: "console/console.json", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}, nil}), "not a regular file"},
		"hard link":                   {hostile(t, manifestOf(good), ent{tar.Header{Name: "console/console.json", Typeflag: tar.TypeLink, Linkname: "manifest.json"}, nil}), "not a regular file"},
		"device":                      {hostile(t, manifestOf(good), ent{tar.Header{Name: "console/console.json", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}, nil}), "not a regular file"},
		"directory":                   {hostile(t, manifestOf(good), ent{tar.Header{Name: "console", Typeflag: tar.TypeDir, Mode: 0o755}, nil}), "not a regular file"},
		"bad checksum":                {hostile(t, manifestOf(good), reg("console/console.json", []byte(`{"apiVersion":"k8g.console/v2"}`))), "checksum"},
		"size mismatch":               {hostile(t, manifestOf(good), reg("console/console.json", append(body, ' '))), "bytes, the manifest says"},
		"unlisted entry":              {hostile(t, manifestOf(good), reg("console/console.json", body), reg("console/extra.json", body)), "not in the manifest"},
		"missing entry":               {hostile(t, manifestOf(good, entryFor(KindCLI, "cli/config.json", "~/k8g.json", body)), reg("console/console.json", body)), "lists 2 entries"},
		"duplicate entry":             {hostile(t, manifestOf(good), reg("console/console.json", body), reg("console/console.json", body)), "twice"},
		"unknown kind":                {hostile(t, manifestOf(entryFor("ssh", "ssh/authorized_keys", "~/.ssh/authorized_keys", body)), reg("ssh/authorized_keys", body)), "unknown kind"},
		"kind outside its folder":     {hostile(t, manifestOf(entryFor(KindCLI, "console/x.json", "~/x.json", body)), reg("console/x.json", body)), "must be under cli/"},
		"newer format":                {hostile(t, Manifest{Format: Format + 1, Entries: []Entry{good}}, reg("console/console.json", body)), "newer than this K8G"},
		"no manifest":                 {hostile(t, nil, reg("console/console.json", body)), "manifest"},
		"manifest not first":          {hostile(t, nil, reg("console/console.json", body), reg(ManifestName, []byte("{}"))), "first entry must be a manifest"},
		"unknown manifest field":      {hostile(t, map[string]any{"format": 1, "entries": []any{}, "run": "rm -rf ~"}, reg("x", nil)), "unknown field"},
		"relative origin":             {hostile(t, manifestOf(entryFor(KindCLI, "cli/config.json", "config.json", body)), reg("cli/config.json", body)), "neither under ~/ nor absolute"},
		"origin traversal":            {hostile(t, manifestOf(entryFor(KindCLI, "cli/config.json", "~/../../etc/cron.d/x.json", body)), reg("cli/config.json", body)), "not a clean path"},
		"control character":           {hostile(t, manifestOf(entryFor(KindCLI, "cli/con\x1b[2Jfig.json", "~/x.json", body)), reg("cli/con\x1b[2Jfig.json", body)), "control character"},
		"learned without group":       {hostile(t, manifestOf(entryFor(KindLearned, "learned/1/gen-000001/rules.json", "~/p/gen-000001/rules.json", body)), reg("learned/1/gen-000001/rules.json", body)), "needs its group"},
		"learned outside group":       {hostile(t, manifestOf(Entry{Kind: KindLearned, Name: "learned/1/x", Origin: "~/.ssh/authorized_keys", Group: "~/p", Size: int64(len(body)), SHA256: Sum(body)}), reg("learned/1/x", body)), "not inside its group"},
		"oversize entry":              {hostile(t, manifestOf(entryFor(KindCLI, "cli/config.json", "~/k.json", bytes.Repeat([]byte("a"), 2<<10)))), "beyond the"},
		"too many entries":            {hostile(t, manifestOf(good, good, good, good, good, good, good, good, good)), "more than 8"},
		"bomb within declared bounds": {hostile(t, manifestOf(entryFor(KindDB, "db/incidents.db", "~/i.db", bomb[:1<<10])), ent{tar.Header{Name: "db/incidents.db", Mode: 0o600, Typeflag: tar.TypeReg, Format: tar.FormatPAX, PAXRecords: map[string]string{"comment": string(bytes.Repeat([]byte("A"), 200<<10))}}, bomb[:1<<10]}), "expands beyond"},
		"not gzip":                    {[]byte("PK\x03\x04 zip"), "not gzip"},
	}
	for name, tc := range cases {
		_, _, err := Read(bytes.NewReader(tc.raw), nil, small)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

func TestEncodeReadRoundTripAndSeal(t *testing.T) {
	files := []File{
		{Entry: Entry{Kind: KindConsole, Name: "console/console.json", Origin: "~/.config/k8g/console.json"}, Data: []byte(`{"apiVersion":"k8g.console/v1"}`)},
		{Entry: Entry{Kind: KindLearned, Name: "learned/1/gen-000001/rules.json", Origin: "~/p/gen-000001/rules.json", Group: "~/p"}, Data: []byte(`{}`)},
	}
	m := Manifest{K8GVersion: "t", CreatedAt: time.Now(), Actor: "a@h"}
	key := bytes.Repeat([]byte{7}, 32)
	for _, k := range [][]byte{nil, key} {
		var buf bytes.Buffer
		if err := Encode(&buf, m, files, k); err != nil {
			t.Fatal(err)
		}
		if Sealed(buf.Bytes()) != (k != nil) {
			t.Fatal("seal state")
		}
		if k != nil && bytes.Contains(buf.Bytes(), []byte("k8g.console")) {
			t.Fatal("a sealed backup shows its content")
		}
		got, out, err := Read(bytes.NewReader(buf.Bytes()), k, DefaultLimits)
		if err != nil || len(out) != 2 || !bytes.Equal(out[0].Data, files[0].Data) || got.Actor != "a@h" || got.Format != Format {
			t.Fatalf("round trip: %v %+v", err, got)
		}
		if k != nil {
			if _, _, err := Read(bytes.NewReader(buf.Bytes()), nil, DefaultLimits); err == nil || !strings.Contains(err.Error(), "encrypted") {
				t.Fatalf("no key: %v", err)
			}
			wrong := bytes.Repeat([]byte{8}, 32)
			if _, _, err := Read(bytes.NewReader(buf.Bytes()), wrong, DefaultLimits); err == nil {
				t.Fatal("a wrong key opened it")
			}
			tampered := append([]byte(nil), buf.Bytes()...)
			tampered[len(tampered)-1] ^= 1
			if _, _, err := Read(bytes.NewReader(tampered), k, DefaultLimits); err == nil {
				t.Fatal("a changed sealed backup opened")
			}
		} else if _, _, err := Read(bytes.NewReader(buf.Bytes()), key, DefaultLimits); err == nil {
			t.Fatal("a plain backup accepted a key silently")
		}
	}
	if err := Encode(&bytes.Buffer{}, m, []File{{Entry: Entry{Kind: "ssh", Name: "ssh/x", Origin: "~/x"}}}, nil); err == nil {
		t.Fatal("an unknown kind was written")
	}
}
