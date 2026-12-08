// Package remediation implements one explicitly approved, disposable-lab action.
// It is not a general Kubernetes executor or an admission controller.
package remediation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

const Namespace = "k8g-action-lab"
const Deployment = "scale-demo"
const Executor = "system:serviceaccount:" + Namespace + ":executor"
const Verifier = "system:serviceaccount:" + Namespace + ":verifier"
const PolicyVersion = "k8g-lab-scale-v1"

type Policy struct {
	Revision          string `json:"revision"`
	Version           string `json:"version"`
	Enabled           bool   `json:"enabled"`
	Cluster           string `json:"cluster"`
	Namespace         string `json:"namespace"`
	Deployment        string `json:"deployment"`
	TemplateDigest    string `json:"templateDigest"`
	ApproverPublicKey string `json:"approverPublicKey"`
	StateDirectory    string `json:"stateDirectory"`
	StateID           string `json:"stateID"`
}

func (p Policy) Digest() string { return domain.Hash(p) }
func (p Policy) Validate() error {
	if err := p.ValidateIdentity(); err != nil {
		return err
	}
	if !p.Enabled {
		return errors.New("laboratory policy is disabled")
	}
	return nil
}
func (p Policy) ValidateIdentity() error {
	key, err := base64.StdEncoding.DecodeString(p.ApproverPublicKey)
	if p.Version != PolicyVersion || !hexID(p.Revision, 32) || p.Namespace != Namespace || p.Deployment != Deployment || !hexID(p.Cluster, 64) || !hexID(p.TemplateDigest, 64) || !hexID(p.StateID, 32) || !filepath.IsAbs(p.StateDirectory) || err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("lab policy missing, disabled or invalid")
	}
	return nil
}
func (p Policy) CheckPlan(plan actionplan.Plan, now time.Time) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if err := actionplan.Validate(plan, now); err != nil {
		return err
	}
	if plan.Target.Cluster != p.Cluster || plan.Target.Namespace != Namespace || plan.Target.Name != Deployment || plan.BeforeReplicas != 1 || plan.AfterReplicas != 2 {
		return errors.New("plan is outside disposable-lab policy")
	}
	return nil
}
func hexID(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func ReadPrivate(path string, out any) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return errors.New("trusted input must be a private regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return errors.New("trusted input changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return err
	}
	if len(raw) > 65536 {
		return errors.New("trusted input exceeds 64 KiB")
	}
	if err := evidence.RejectDuplicates(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("trailing trusted input")
	}
	return nil
}
func WritePrivate(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(raw, '\n'))
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err != nil {
		return err
	}
	return closed
}
