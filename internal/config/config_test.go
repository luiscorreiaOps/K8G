package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

func TestValidateNamespaceList(t *testing.T) {
	c := Default()
	for _, ok := range []string{"a", "a,b", "team-a, team-b"} {
		c.Namespace = ok
		if err := c.Validate(); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	many := strings.Repeat("n,", 50) + "last"
	for i := range 51 {
		many = strings.Replace(many, "n,", fmt.Sprintf("n%d,", i), 1)
	}
	for _, bad := range []string{"", ",", "a,../prod", "a,B", "a,b c", many} {
		c.Namespace = bad
		if c.Validate() == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
