package runbookdocs

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadIndexesNestedMarkdownAndIgnoresOtherFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "ops"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ops", "recovery.MD"), []byte("# Restart recovery\nRestart the worker safely.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ignored.txt"), []byte("not indexed"), 0o600); err != nil {
		t.Fatal(err)
	}

	collectionID, docs, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(collectionID) != 64 || len(docs) != 1 {
		t.Fatalf("unexpected collection result: id length %d, docs %d", len(collectionID), len(docs))
	}
	if docs[0].Path != "ops/recovery.MD" || docs[0].Title != "Restart recovery" || !strings.Contains(docs[0].Content, "worker safely") {
		t.Fatalf("unexpected indexed document: %+v", docs[0])
	}
}

func TestLoadRejectsSymlinkedMarkdown(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(target, []byte("# external"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "linked.md")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, _, err := Load(root); err == nil {
		t.Fatal("expected symlinked Markdown to be rejected")
	}
}

func TestLoadRejectsInvalidMarkdownAndOversizedFile(t *testing.T) {
	tests := []struct {
		name    string
		content []byte
	}{
		{name: "invalid UTF-8", content: []byte{0xff, 0xfe}},
		{name: "NUL byte", content: []byte("# title\x00body")},
		{name: "oversized", content: []byte(strings.Repeat("x", MaxDocument+1))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "doc.md"), tt.content, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Load(root); err == nil {
				t.Fatal("expected unsafe or oversized Markdown to be rejected")
			}
		})
	}
}

func TestLoadEnforcesCollectionDocumentAndByteLimits(t *testing.T) {
	t.Run("document count", func(t *testing.T) {
		root := t.TempDir()
		for i := 0; i <= MaxDocuments; i++ {
			path := filepath.Join(root, fmt.Sprintf("%03d.md", i))
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := Load(root); err == nil {
			t.Fatal("expected more than MaxDocuments files to be rejected")
		}
	})

	t.Run("collection byte size", func(t *testing.T) {
		root := t.TempDir()
		content := []byte(strings.Repeat("x", MaxDocument))
		for i := 0; i < MaxCollection/MaxDocument+1; i++ {
			path := filepath.Join(root, string(rune('a'+i))+".md")
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := Load(root); err == nil {
			t.Fatal("expected collection exceeding MaxCollection to be rejected")
		}
	})
}

func TestExtractEntityLinksRecognizesWhitelistedKindsOnly(t *testing.T) {
	content := "Restart Deployment/checkout and check Pod/checkout-7f8/worker-1 for OOM kills.\n" +
		"Not a resource: Widget/checkout. Also see Deployment/checkout again.\n"
	links := ExtractEntityLinks(content)
	want := []EntityLink{
		{Kind: "Deployment", Name: "checkout"},
		{Kind: "Pod", Namespace: "checkout-7f8", Name: "worker-1"},
	}
	if len(links) != len(want) {
		t.Fatalf("got %d links, want %d: %+v", len(links), len(want), links)
	}
	for i, w := range want {
		if links[i] != w {
			t.Fatalf("link %d = %+v, want %+v", i, links[i], w)
		}
	}
}

func TestExtractEntityLinksDeduplicatesAndBoundsCount(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxEntityLinks+10; i++ {
		fmt.Fprintf(&b, "Deployment/service-%d ", i%5)
	}
	links := ExtractEntityLinks(b.String())
	if len(links) != 5 {
		t.Fatalf("expected deduplication down to 5 distinct names, got %d: %+v", len(links), links)
	}
}

func TestEntityLinkTokenRoundTrip(t *testing.T) {
	link := EntityLink{Kind: "Pod", Namespace: "ns", Name: "name"}
	if got, want := link.Token(), "Pod/ns/name"; got != want {
		t.Fatalf("Token() = %q, want %q", got, want)
	}
}

func TestCanonicalKindMatchesEntityKindsWithoutCase(t *testing.T) {
	for in, want := range map[string]string{"deployment": "Deployment", "STATEFULSET": "StatefulSet", "Pod": "Pod"} {
		if got, ok := CanonicalKind(in); !ok || got != want {
			t.Fatalf("CanonicalKind(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "Widget", "deploy%", "Deployment/"} {
		if _, ok := CanonicalKind(in); ok {
			t.Fatalf("CanonicalKind(%q) accepted an unknown Kind", in)
		}
	}
}
