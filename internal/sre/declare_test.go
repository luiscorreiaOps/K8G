package sre

import (
	"fmt"
	"strings"
	"testing"
)

// Over a limit, the message says which, by how much and what to do.
func TestOverTheLimitSaysWhichAndByHowMuch(t *testing.T) {
	doc := func(slos, slas int) []byte {
		var b strings.Builder
		b.WriteString("apiVersion: k8g.sre/v1alpha1\nslos:\n")
		for i := range slos {
			fmt.Fprintf(&b, "  - name: s%d\n    objective: 99\n    window: 1d\n    sli:\n      incidents:\n        namespace: shop\n        watchedSince: \"2026-12-01T00:00:00Z\"\n", i)
		}
		b.WriteString("slas:\n")
		for i := range slas {
			fmt.Fprintf(&b, "  - name: a%d\n    party: p\n    service: x\n    owner: o\n    period: month\n    timezone: UTC\n    availability:\n      - slos: [s0]\n        target: 90\n", i)
		}
		return []byte(b.String())
	}
	if _, err := ParseDeclarations(doc(MaxSLOs, MaxSLAs), "f"); err != nil {
		t.Fatalf("at the limits: %v", err)
	}
	for _, tc := range []struct {
		slos, slas int
		want       string
	}{
		{MaxSLOs + 1, 1, "f: 501 SLOs, over the limit of 500 per file: remove 1, or split them over several files"},
		{1, MaxSLAs + 3, "f: 503 SLAs, over the limit of 500 per file: remove 3, or split them over several files"},
		{MaxSLOs + 2, MaxSLAs + 1, "f: 502 SLOs and 501 SLAs, over the limit of 500 SLOs and 500 SLAs per file: remove 2 SLOs and 1 SLAs"},
	} {
		_, err := ParseDeclarations(doc(tc.slos, tc.slas), "f")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%d/%d: %v", tc.slos, tc.slas, err)
		}
	}
}
