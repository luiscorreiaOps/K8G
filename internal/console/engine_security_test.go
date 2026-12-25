// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package console

import (
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// The k8g ask command shown for typed words quotes them for a shell, so
// copying it never runs what they say.
func TestEngineAskCLINamesTheLanguage(t *testing.T) {
	lang := "pt-BR"
	e := &Engine{Language: func() string { return lang }}
	tgt := domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "checkout"}
	if got := e.AskCLI(QuestionWhyDown, &tgt, ""); got != "k8g ask workload/why-down shop/Deployment/checkout --language pt-BR" {
		t.Fatal(got)
	}
	lang = "en"
	if got := e.AskCLI("", nil, "it's down; rm -rf"); got != `k8g ask --text 'it'\''s down; rm -rf'` {
		t.Fatal(got)
	}
}
