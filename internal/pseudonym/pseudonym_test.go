package pseudonym

import (
	"strings"
	"testing"
)

func TestPseudonymsAreStablePerMapperAndUnlinkableAcrossMappers(t *testing.T) {
	a, _ := New()
	b, _ := New()
	first, firstName := a.Namespace("payments"), a.Name("api")
	if first != a.Namespace("payments") || firstName != a.Name("api") {
		t.Fatal("pseudonyms are not stable within one mapper")
	}
	if a.Namespace("payments") == b.Namespace("payments") {
		t.Fatal("two mappers produced the same pseudonym")
	}
	if !strings.HasPrefix(a.Namespace("x1"), "ns-") || !strings.HasPrefix(a.Name("y1"), "id-") || a.Name("") != "" {
		t.Fatal("unexpected pseudonym shape")
	}
}

func TestScrubReplacesWholeTokensLongestFirst(t *testing.T) {
	m, _ := New()
	ns := m.Namespace("payments")
	api := m.Name("api")
	gw := m.Name("api-gateway")
	in := `{"namespace":"payments","name":"api-gateway"} api.payments.svc api rapid apis payments-v2 Payments`
	out, n := m.Scrub(in)
	want := `{"namespace":"` + ns + `","name":"` + gw + `"} ` + api + `.` + ns + `.svc ` + api + ` rapid apis payments-v2 Payments`
	if out != want || n != 5 {
		t.Fatalf("got %q (%d), want %q", out, n, want)
	}
	if !Contains("a kube-system b", "kube-system") || Contains("kube-system-2", "kube-system") {
		t.Fatal("Contains token boundaries")
	}
}

func TestRegistrationIsBounded(t *testing.T) {
	m, _ := New()
	for i := 0; i < MaxIdentifiers+10; i++ {
		m.Name(strings.Repeat("x", 1) + string(rune('a'+i%26)) + strings.Repeat("y", i%7) + "-" + itoa(i))
	}
	if len(m.names) > MaxIdentifiers {
		t.Fatalf("registered %d names", len(m.names))
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func TestRestoreMapsEchoedPseudonymsBack(t *testing.T) {
	m, _ := New()
	ns, name := m.Namespace("payments"), m.Name("checkout-api")
	got := m.Restore("Check " + name + " in " + ns + "; also id-0000000000 and x" + ns)
	if got != "Check checkout-api in payments; also id-0000000000 and x"+ns {
		t.Fatalf("got %q", got)
	}
}

func TestOverflowIsReportedOnceANameCannotBeRecorded(t *testing.T) {
	m, _ := New()
	for i := 0; i < MaxIdentifiers; i++ {
		m.Name("n-" + itoa(i))
	}
	m.Name("n-0")
	if m.Overflowed() {
		t.Fatal("a full table with every name recorded reported overflow")
	}
	late := m.Name("late-name")
	if !m.Overflowed() {
		t.Fatal("a name dropped from a full table was not reported")
	}
	if out, _ := m.Scrub("see late-name"); out != "see late-name" || late == "" {
		t.Fatalf("unexpected scrub of an unrecorded name: %q", out)
	}

	n, _ := New()
	for i := 0; i < MaxIdentifiers; i++ {
		n.namespaces["ns-"+itoa(i)] = true
	}
	n.Namespace("ns-0")
	if n.Overflowed() {
		t.Fatal("re-registering a recorded namespace reported overflow")
	}
	n.Namespace("late-ns")
	if !n.Overflowed() {
		t.Fatal("a namespace dropped from a full table was not reported")
	}
}
