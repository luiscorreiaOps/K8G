// Package runbook contains versioned, typed snapshot procedures. Procedures are
// data: only the compiled operation registry can interpret a step.
package runbook

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

const Events = "inspect-related-events"
const Status = "inspect-workload-status"

type Procedure struct {
	ID       string   `json:"id"`
	Version  string   `json:"version"`
	Triggers []string `json:"triggers"`
	Steps    []string `json:"steps"`
}

//go:embed procedures.json
var builtins []byte

// Decode validates data without loading paths, running commands or accepting
// arbitrary instructions. Imported procedures cannot extend the operation set.
func Decode(raw []byte) ([]Procedure, error) {
	if len(raw) > 64<<10 {
		return nil, errors.New("runbooks exceed 64 KiB")
	}
	if err := evidence.RejectDuplicates(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var list []Procedure
	if err := dec.Decode(&list); err != nil {
		return nil, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing runbook data")
	}
	if len(list) == 0 || len(list) > 32 {
		return nil, errors.New("invalid runbook count")
	}
	ids, triggers := map[string]bool{}, map[string]bool{}
	allowed := map[string]bool{"pod.crash-loop": true, "pod.oom-killed": true, "pod.image-pull": true, "pod.pending": true, "workload.unavailable": true, "storage.pvc-pending": true, "service.no-endpoints": true, "event.warning": true}
	for _, p := range list {
		if p.Version != "1" || p.ID == "" || len(p.ID) > 64 || ids[p.ID] || len(p.Triggers) == 0 || len(p.Steps) != 2 {
			return nil, errors.New("invalid runbook identity or shape")
		}
		for _, r := range p.ID {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return nil, errors.New("invalid runbook id")
			}
		}
		ids[p.ID] = true
		for _, trigger := range p.Triggers {
			if !allowed[trigger] || triggers[trigger] {
				return nil, errors.New("unknown or ambiguous trigger")
			}
			triggers[trigger] = true
		}
		if !((p.Steps[0] == Events && p.Steps[1] == Status) || (p.Steps[0] == Status && p.Steps[1] == Events)) {
			return nil, errors.New("unknown or repeated operation")
		}
	}
	return list, nil
}

func Lookup(rule string) (Procedure, bool) {
	list, err := Decode(builtins)
	if err != nil {
		return Procedure{}, false
	}
	for _, p := range list {
		for _, trigger := range p.Triggers {
			if trigger == rule {
				return p, true
			}
		}
	}
	return Procedure{}, false
}
