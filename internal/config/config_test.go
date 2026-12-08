package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStrictConfig(t *testing.T) {
	for _, raw := range []string{`{"llm":"tools"}`, `{"unknown":true}`, `{"pageSize":0}`, `{"timeout":"0s"}`, `{"namespace":"../prod"}`, `{"llm":"off","llm":"off"}`, `{} {}`} {
		p := filepath.Join(t.TempDir(), "config")
		os.WriteFile(p, []byte(raw), 0600)
		if _, err := Load(p); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	p := filepath.Join(t.TempDir(), "config")
	if err := Save(p); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	if err := Save(p); err == nil {
		t.Fatal("overwrote config")
	}
}
