package ask

import "fmt"

// Language is the language answers are asked in.
type Language string

// Languages. The empty Language adds no instruction (the model's own
// default, English in practice).
const (
	LanguageEnglish    Language = "en"
	LanguagePortuguese Language = "pt-BR"
)

// Languages lists the accepted values, for flags and errors.
var Languages = []Language{LanguageEnglish, LanguagePortuguese}

// ParseLanguage accepts exactly "en" or "pt-BR" (any case); anything else
// is an error, never a guess.
func ParseLanguage(s string) (Language, error) {
	switch s {
	case "en", "EN":
		return LanguageEnglish, nil
	case "pt-BR", "pt-br", "PT-BR":
		return LanguagePortuguese, nil
	}
	return "", fmt.Errorf("language must be en or pt-BR, not %q", truncate(s, 16))
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

// instruction is the fixed line the language adds to the system prompt.
func (l Language) instruction() string {
	switch l {
	case LanguageEnglish:
		return "Answer in English."
	case LanguagePortuguese:
		return "Answer in Brazilian Portuguese (pt-BR). Keep evidence labels, resource names and commands exactly as written in the data."
	}
	return ""
}

// Options change how a question is asked, never what data is sent.
type Options struct {
	// Language of the answer; empty adds no instruction.
	Language Language
}

// Validate refuses a Language outside Languages.
func (o Options) Validate() error {
	if o.Language == "" {
		return nil
	}
	_, err := ParseLanguage(string(o.Language))
	return err
}
