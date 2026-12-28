package consolecfg

// Group is one section of the settings as the console's Preferences screen
// and 'k8g console settings show' present them: grouped by what a setting
// decides, not by the file format's order.
type Group struct {
	Title, About string
	// Names are the settings of the group, in the order they are shown.
	Names []string
}

// Groups are every setting, each in exactly one group (a test keeps it so).
var Groups = []Group{
	{Title: "WHERE ANSWERS COME FROM", About: "one of: your terminal AI CLI, a hosted provider, or a model on this machine",
		Names: []string{"ai.cli", "ai.provider", "ai.endpoint", "ai.model", "ai.key-env", "ai.key-file"}},
	{Title: "PRIVACY", About: "what may leave this machine; keys are never stored in this file",
		Names: []string{"ai.allow-external"}},
	{Title: "HOW IT ANSWERS", About: "when the console asks, and how",
		Names: []string{"ai.answers", "ai.language", "ai.tools", "ai.structured-output", "ai.deep-review"}},
	{Title: "DISPLAY", About: "how the console draws",
		Names: []string{"display.color", "display.glyphs", "display.message-seconds", "display.timezone"}},
}

// ShortDefault is the default as a value column shows it; Default keeps the
// full sentence for the setting's own description.
func (f Field) ShortDefault() string {
	if s, ok := shortDefaults[f.Name]; ok {
		return s
	}
	return f.Default
}

var shortDefaults = map[string]string{
	"ai.provider":      "a model on this machine",
	"ai.endpoint":      "the provider's own",
	"ai.model":         "none",
	"ai.language":      "the model's own",
	"display.glyphs":   "detected",
	"display.timezone": "local",
}

// DefaultFor is the default in force for this field given the other
// effective values: AI answers are on-demand only once something can
// answer, and a terminal AI CLI picks its own model.
func (f Field) DefaultFor(values map[string]string) string {
	source := values["ai.cli"] != "" || values["ai.model"] != ""
	switch {
	case f.Name == "ai.answers" && source:
		return "on-demand"
	case f.Name == "ai.answers":
		return "off: no model set"
	case f.Name == "ai.model" && values["ai.cli"] != "":
		return "the CLI's own"
	}
	return f.ShortDefault()
}

// NotUsed says why a setting has no effect given the other effective
// values (name to value, "" for unset), or "" when it applies. It never
// changes what is saved: Validate refuses the combinations that conflict,
// and this only tells a reader which rows the current choice ignores.
func NotUsed(name string, values map[string]string) string {
	if cli := values["ai.cli"]; cli != "" {
		switch name {
		case "ai.provider", "ai.endpoint", "ai.key-env", "ai.key-file":
			return "not used: " + cli + " signs in on its own"
		case "ai.structured-output", "ai.deep-review":
			return "not used with a terminal AI CLI"
		}
	}
	return ""
}

// Answers is what the effective values add up to: whether anything
// answers, and what. The Preferences screen and 'console settings show'
// both state it, from this one decision.
type Answers struct {
	// Kind is off, cli, provider, local or none.
	Kind string
	// Subject is the CLI preset, provider or model named; Model the model
	// a provider serves; Endpoint a local server's address.
	Subject, Model, Endpoint string
	// Blocked is set when a hosted provider is chosen but not allowed.
	Blocked bool
}

// AnswersFrom decides Answers from the effective values (name to value,
// "" for unset). It mirrors how the console picks its model.
func AnswersFrom(values map[string]string) Answers {
	switch {
	case values["ai.answers"] == "off":
		return Answers{Kind: "off"}
	case values["ai.cli"] != "":
		return Answers{Kind: "cli", Subject: values["ai.cli"]}
	case values["ai.model"] == "":
		return Answers{Kind: "none"}
	case values["ai.provider"] != "":
		return Answers{Kind: "provider", Subject: values["ai.provider"], Model: values["ai.model"], Blocked: values["ai.allow-external"] != "on"}
	default:
		return Answers{Kind: "local", Subject: values["ai.model"], Endpoint: values["ai.endpoint"]}
	}
}

// Sentence is a in plain words, for a reader who did not set it up.
func (a Answers) Sentence() string {
	switch a.Kind {
	case "off":
		return "AI answers are off: nothing is sent to a model"
	case "cli":
		return "answers come from " + a.Subject + ", your terminal AI CLI"
	case "provider":
		s := "answers come from the hosted provider " + a.Subject + ", model " + a.Model
		if a.Blocked {
			s += "; blocked until ai.allow-external is on"
		}
		return s
	case "local":
		s := "answers come from " + a.Subject + ", a model on this machine"
		if a.Endpoint != "" {
			s += " at " + a.Endpoint
		}
		return s
	}
	return "no model is set: AI answers stay off until a terminal AI CLI (ai.cli) or an AI model (ai.model) is chosen"
}
