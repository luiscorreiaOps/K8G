// Package a2a exposes the same read-only diagnostics as MCP (scan, incidents,
// investigate, plan) over the Agent2Agent (A2A) protocol v1.0
// (https://a2a-protocol.org), using the exact same typed tool registry and
// dispatch as internal/mcp -- this is a second protocol adapter over one
// stable core, not a second implementation of the underlying operations.
//
// Scope is deliberately narrow: only the JSON-RPC 2.0 binding is
// implemented, and no multi-tenant routing. Within that binding,
// SendMessage now launches the underlying mcp.CallTool asynchronously --
// it returns as soon as a TASK_STATE_SUBMITTED task is recorded, rather
// than blocking until the call completes -- which is what makes the rest
// of this package's capabilities genuinely real rather than theatrical:
// CancelTask actually aborts the in-flight call (by canceling the
// context.Context the background goroutine runs under, the same
// mechanism that already bounded it by Options.Timeout), SendStreamingMessage
// / ResubscribeTask stream every real state transition
// (Submitted -> Working -> a terminal state) over Server-Sent Events, and
// Set/GetTaskPushNotificationConfig deliver one signed webhook (reusing
// internal/notify.Webhook's existing HMAC-SHA256 signing, retry and
// payload-size-cap behavior) once a task reaches a terminal state. No
// execution or approval capability is exposed, matching MCP's own scope
// limit exactly.
package a2a

import "encoding/json"

// JSON field names below follow the A2A v1.0 specification's protobuf ->
// JSON mapping (lowerCamelCase of the proto's snake_case field names),
// verified against https://github.com/a2aproject/A2A's specification.md and
// a2a.proto at implementation time -- not guessed from memory of an older
// (pre-v1.0) revision of the protocol, which used different method/field
// naming.

type AgentProvider struct {
	URL          string `json:"url"`
	Organization string `json:"organization"`
}

type AgentInterface struct {
	URL             string `json:"url"`
	ProtocolBinding string `json:"protocolBinding"`
	ProtocolVersion string `json:"protocolVersion"`
}

type AgentCapabilities struct {
	Streaming         bool `json:"streaming"`
	PushNotifications bool `json:"pushNotifications"`
	ExtendedAgentCard bool `json:"extendedAgentCard"`
}

type HTTPAuthSecurityScheme struct {
	Scheme       string `json:"scheme"`
	BearerFormat string `json:"bearerFormat,omitempty"`
}

// SecurityScheme models the proto's discriminated oneof as a single
// exported-field struct instead of Go interfaces, since only one scheme
// (bearer HTTP auth) is ever populated by this server.
type SecurityScheme struct {
	HTTPAuthSecurityScheme *HTTPAuthSecurityScheme `json:"httpAuthSecurityScheme,omitempty"`
}

type SecurityRequirement struct {
	Schemes map[string][]string `json:"schemes"`
}

type AgentSkill struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

type AgentCard struct {
	Name                 string                    `json:"name"`
	Description          string                    `json:"description"`
	SupportedInterfaces  []AgentInterface          `json:"supportedInterfaces"`
	Version              string                    `json:"version"`
	Capabilities         AgentCapabilities         `json:"capabilities"`
	SecuritySchemes      map[string]SecurityScheme `json:"securitySchemes,omitempty"`
	SecurityRequirements []SecurityRequirement     `json:"securityRequirements,omitempty"`
	DefaultInputModes    []string                  `json:"defaultInputModes"`
	DefaultOutputModes   []string                  `json:"defaultOutputModes"`
	Skills               []AgentSkill              `json:"skills"`
}

// Part mirrors the proto's `oneof content`: exactly one of Text/Data should
// be set by this server (Raw/URL parts are accepted from a client but never
// produced here).
type Part struct {
	Text      string          `json:"text,omitempty"`
	Raw       []byte          `json:"raw,omitempty"`
	URL       string          `json:"url,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	Filename  string          `json:"filename,omitempty"`
	MediaType string          `json:"mediaType,omitempty"`
}

// Role values match the proto enum's exact JSON string encoding
// ("ROLE_USER"/"ROLE_AGENT"), not a lowercased convenience form -- the A2A
// v1.0 JSON-RPC binding keeps proto enum identifiers verbatim.
const (
	RoleUser  = "ROLE_USER"
	RoleAgent = "ROLE_AGENT"
)

type Message struct {
	MessageID string `json:"messageId"`
	ContextID string `json:"contextId,omitempty"`
	TaskID    string `json:"taskId,omitempty"`
	Role      string `json:"role"`
	Parts     []Part `json:"parts"`
}

// TaskState values match the proto enum's exact JSON string encoding.
const (
	TaskStateSubmitted     = "TASK_STATE_SUBMITTED"
	TaskStateWorking       = "TASK_STATE_WORKING"
	TaskStateCompleted     = "TASK_STATE_COMPLETED"
	TaskStateFailed        = "TASK_STATE_FAILED"
	TaskStateCanceled      = "TASK_STATE_CANCELED"
	TaskStateInputRequired = "TASK_STATE_INPUT_REQUIRED"
	TaskStateRejected      = "TASK_STATE_REJECTED"
	TaskStateAuthRequired  = "TASK_STATE_AUTH_REQUIRED"
)

type TaskStatus struct {
	State     string   `json:"state"`
	Message   *Message `json:"message,omitempty"`
	Timestamp string   `json:"timestamp,omitempty"`
}

type Artifact struct {
	ArtifactID  string `json:"artifactId"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Parts       []Part `json:"parts"`
}

type Task struct {
	ID        string     `json:"id"`
	ContextID string     `json:"contextId,omitempty"`
	Status    TaskStatus `json:"status"`
	Artifacts []Artifact `json:"artifacts,omitempty"`
	History   []Message  `json:"history,omitempty"`
	// Owner is the authenticated identity (see Handler.authenticate) that
	// created this task via SendMessage -- "" for the shared static
	// Token credential, since that credential has exactly one trust
	// domain by definition, or whatever string a configured
	// TokenReviewer returned otherwise. Never serialized: it is this
	// server's own access-control bookkeeping, not part of the A2A wire
	// format. GetTask/CancelTask only ever return a task to the same
	// identity that created it (see server.go's ownerMatches) -- without
	// this, any authenticated caller could read or cancel any OTHER
	// caller's task just by knowing its ID, including one created by a
	// different ServiceAccount/OIDC subject sharing this same server.
	Owner string `json:"-"`
}

type SendMessageRequest struct {
	Message Message `json:"message"`
}

// SendMessageResult models SendMessageResponse's oneof: this server always
// populates Task, never Message, since every call here creates a task.
type SendMessageResult struct {
	Task *Task `json:"task,omitempty"`
}

type GetTaskRequest struct {
	ID string `json:"id"`
}

type CancelTaskRequest struct {
	ID string `json:"id"`
}

// SetTaskPushNotificationConfigRequest configures one HMAC-signed webhook
// delivered when TaskID reaches a terminal state. Deliberately narrower
// than the proto's general PushNotificationAuthenticationInfo (which
// allows arbitrary auth schemes/credentials): only an HMAC-SHA256 shared
// secret is supported, reusing exactly the signing primitive already
// implemented and tested in internal/notify.Webhook rather than
// inventing a second one.
type SetTaskPushNotificationConfigRequest struct {
	TaskID string `json:"taskId"`
	URL    string `json:"url"`
	Secret string `json:"secret,omitempty"`
}

type GetTaskPushNotificationConfigRequest struct {
	TaskID string `json:"taskId"`
}

// TaskPushNotificationConfig is returned by both Set and Get -- Secret is
// deliberately absent, matching the write-only-credential convention
// already used for Options.Token elsewhere in this codebase: a secret
// that was set can be used, never read back.
type TaskPushNotificationConfig struct {
	TaskID string `json:"taskId"`
	URL    string `json:"url"`
}
