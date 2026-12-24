package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestExternalAnalyzersMaxSeverityDeclaration(t *testing.T) {
	write := func(section string) string {
		path := filepath.Join(t.TempDir(), "k8g.json")
		raw := `{"apiVersion":"` + domain.Version + `","namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off"` + section + `}`
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for section, ok := range map[string]bool{
		``:                        true,
		`,"externalAnalyzers":{}`: true,
		`,"externalAnalyzers":{"maxSeverity":"info"}`:     true,
		`,"externalAnalyzers":{"maxSeverity":"warning"}`:  true,
		`,"externalAnalyzers":{"maxSeverity":"critical"}`: true,
		`,"externalAnalyzers":{"maxSeverity":"page"}`:     false,
		`,"externalAnalyzers":{"maxSeverity":"Critical"}`: false,
		`,"externalAnalyzers":{"timeout":"10s"}`:          false,
	} {
		c, err := Load(write(section))
		if (err == nil) != ok {
			t.Errorf("%s: err %v, want ok=%v", section, err, ok)
		}
		if ok && section != "" && section != `,"externalAnalyzers":{}` && (c.ExternalAnalyzers == nil || c.ExternalAnalyzers.MaxSeverity == "") {
			t.Errorf("%s: declaration lost: %+v", section, c.ExternalAnalyzers)
		}
	}
}
