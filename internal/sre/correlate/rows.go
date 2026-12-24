package correlate

import "github.com/luiscorreiaOps/K8G/internal/domain"

// Row is one member as a table or list shows it.
type Row struct {
	Ref   domain.ResourceRef `json:"ref"`
	Node  string             `json:"node,omitempty"`
	Phase string             `json:"phase,omitempty"`
	// Statuses are the Status values that hold, in Statuses order.
	Statuses []string `json:"statuses"`
	Restarts int64    `json:"restarts"`
	// Version is what a Pod runs (see Version.Name).
	Version string `json:"version,omitempty"`
}

// Rows describes the members of s from offset, at most n of them (n <= 0:
// none), for paging through thousands of members. Text is sanitized;
// members no longer in the snapshot are skipped.
func Rows(b domain.Bundle, r domain.Report, s Selection, offset, n int) []Row {
	out := []Row{}
	if offset < 0 || offset >= len(s.Members) || n <= 0 {
		return out
	}
	end := min(len(s.Members), offset+n)
	x := newIndex(b, r)
	for _, m := range s.Members[offset:end] {
		i, ok := x.lookup(m)
		if !ok {
			continue
		}
		info := x.info(i)
		row := Row{Ref: safeRef(info.ref), Node: safeText(info.node), Phase: safeText(info.phase), Statuses: []string{}, Restarts: info.facts.restarts, Version: safeText(info.version)}
		for _, st := range Statuses {
			if info.facts.is(st) {
				row.Statuses = append(row.Statuses, st)
			}
		}
		out = append(out, row)
	}
	return out
}
