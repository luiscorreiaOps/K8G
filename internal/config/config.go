package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"k8s.io/apimachinery/pkg/util/validation"
)

type Config struct {
	APIVersion string `json:"apiVersion"`
	Context    string `json:"context"`
	Namespace  string `json:"namespace"`
	Timeout    string `json:"timeout"`
	PageSize   int64  `json:"pageSize"`
	MaxObjects int    `json:"maxObjects"`
	LLM        string `json:"llm"`
}

func Default() Config {
	return Config{APIVersion: domain.Version, Namespace: "default", Timeout: "30s", PageSize: 100, MaxObjects: 10000, LLM: "off"}
}
func (c Config) Validate() error {
	d, err := time.ParseDuration(c.Timeout)
	if err != nil || d < time.Second || d > 10*time.Minute {
		return errors.New("timeout must be between 1s and 10m")
	}
	namespaces := domain.SplitNamespaces(c.Namespace)
	validNamespaces := len(namespaces) > 0 && len(namespaces) <= domain.MaxNamespaces
	for _, n := range namespaces {
		validNamespaces = validNamespaces && len(validation.IsDNS1123Label(n)) == 0
	}
	if c.APIVersion != domain.Version || !validNamespaces || c.PageSize < 1 || c.PageSize > 1000 || c.MaxObjects < 1 || c.MaxObjects > 100000 || (c.LLM != "off" && c.LLM != "choice") {
		return errors.New("invalid config: supported version, namespace (one name or a comma-separated list of up to 50), pageSize 1..1000, maxObjects 1..100000 and llm=off|choice required")
	}
	return nil
}
func Load(path string) (Config, error) {
	c := Default()
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return c, err
	}
	if len(raw) > 65536 {
		return c, errors.New("config exceeds 64 KiB")
	}
	if err = evidence.RejectDuplicates(raw); err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, errors.New("invalid config JSON or unknown field")
	}
	return c, c.Validate()
}
func Save(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	e := json.NewEncoder(f)
	e.SetIndent("", "  ")
	err = e.Encode(Default())
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}
