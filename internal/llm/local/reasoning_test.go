package local

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestStripReasoning(t *testing.T) {
	for in, want := range map[string]string{
		"B":                                      "B",
		"  <think>\nweigh A vs B\n</think>\n\nB": "B",
		"<THINK>x</THINK>A":                      "A",
		"<think>a</think><thinking>b</thinking> ABSTAIN": "ABSTAIN",
		"<think>never finished":                          "",
		"A <think>late</think>":                          "A <think>late</think>",
		// Runes whose lowercase form has another byte length must not
		// shift the cut: U+023A grows, U+0130 and the Kelvin sign shrink.
		"<think>\u023a</think>AB":          "AB",
		"<think>\u023a</think>":            "",
		"<think>\u0130\u0130</think>B":     "B",
		"<think>\u212a</THINK>C":           "C",
		"<think>\u023a\u023a\u023a</think": "",
	} {
		if got := StripReasoning(in); got != want {
			t.Errorf("StripReasoning(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestChooseRetriesWithoutReasoningWhenThinkingAteTheBudget reproduces
// qwen3 on Ollama: enable_thinking:false is ignored, the 10-token budget
// goes to the reasoning field and content is empty. The client retries
// once with reasoning_effort "none" and gets the answer; inline <think>
// blocks are stripped as well.
func TestChooseRetriesWithoutReasoningWhenThinkingAteTheBudget(t *testing.T) {
	var mu sync.Mutex
	var efforts []any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		mu.Lock()
		efforts = append(efforts, req["reasoning_effort"])
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if req["reasoning_effort"] == "none" {
			_, _ = io.WriteString(w, `{"model":"qwen3","choices":[{"message":{"content":"<think></think>B"},"finish_reason":"stop"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"model":"qwen3","choices":[{"message":{"content":"","reasoning":"Okay, the user wants"},"finish_reason":"length"}]}`)
	}))
	defer srv.Close()
	a := Advisor{Endpoint: srv.URL, Model: "qwen3:8b"}
	got, err := a.Choose(context.Background(), "Pick A or B.", []string{"A", "B"})
	if err != nil || got != "B" {
		t.Fatalf("Choose = %q, %v; want B", got, err)
	}
	if len(efforts) != 2 || efforts[0] != nil || efforts[1] != "none" {
		t.Fatalf("expected one plain request then one with reasoning_effort none, got %v", efforts)
	}

	// A normal answer is never retried.
	efforts = nil
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		efforts = append(efforts, nil)
		mu.Unlock()
		_, _ = io.WriteString(w, `{"model":"m","choices":[{"message":{"content":"A"},"finish_reason":"stop"}]}`)
	}))
	defer plain.Close()
	if got, err := (Advisor{Endpoint: plain.URL, Model: "m"}).Choose(context.Background(), "Pick.", []string{"A", "B"}); err != nil || got != "A" || len(efforts) != 1 {
		t.Fatalf("plain answer: %q %v after %d request(s)", got, err, len(efforts))
	}
}

func FuzzStripReasoning(f *testing.F) {
	for _, seed := range []string{"<think>\u023a</think>B", "<THINK>x</think>A", "<thinking>\u0130</thinking>", "B"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := StripReasoning(s)
		if !strings.Contains(s, got) {
			t.Fatalf("StripReasoning(%q) = %q, not a substring of the input", s, got)
		}
	})
}
