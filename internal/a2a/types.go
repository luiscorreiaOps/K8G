// Package a2a exposes the read-only diagnostics of internal/mcp (scan,
// incidents, investigate, plan) over the Agent2Agent (A2A) protocol v1.0
// (https://a2a-protocol.org), reusing the MCP tool registry and dispatch.
//
// Only the JSON-RPC 2.0 binding is implemented. SendMessage runs the tool
// call asynchronously and returns a submitted task; CancelTask cancels its
// context, SendStreamingMessage and ResubscribeTask stream state changes over
// Server-Sent Events, and push notification configs deliver one signed
// webhook (internal/notify.Webhook) when the task finishes. No execution or
// approval capability is exposed.
package a2a

import "encoding/json"

// JSON field names follow the A2A v1.0 protobuf-to-JSON mapping
// (lowerCamelCase of the proto field names; see a2a.proto in
// github.com/a2aproject/A2A). Pre-v1.0 revisions used different names.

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

// SecurityScheme models the proto's oneof as a struct; this server only
// populates bearer HTTP auth.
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

// Part mirrors the proto's `oneof content`. This server sets exactly one of
// Text or Data; Raw and URL parts are only accepted from clients.
type Part struct {
	Text      string          `json:"text,omitempty"`
	Raw       []byte          `json:"raw,omitempty"`
	URL       string          `json:"url,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	Filename  string          `json:"filename,omitempty"`
	MediaType string          `json:"mediaType,omitempty"`
}

// Role values are the proto enum identifiers, which the A2A v1.0 JSON-RPC
// binding keeps verbatim.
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

// TaskState values are the proto enum identifiers.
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
	// Owner is the identity that created the task ("" for the static Token,
	// otherwise the TokenReviewer result). Task methods only serve the owner,
	// so one caller cannot read or cancel another's task by ID. It is not part
	// of the A2A wire format.
	Owner string `json:"-"`
}

type SendMessageRequest struct {
	Message Message `json:"message"`
}

// SendMessageResult models SendMessageResponse's oneof; this server always
// returns a Task.
type SendMessageResult struct {
	Task *Task `json:"task,omitempty"`
}

type GetTaskRequest struct {
	ID string `json:"id"`
}

type CancelTaskRequest struct {
	ID string `json:"id"`
}

// SetTaskPushNotificationConfigRequest configures one webhook delivered when
// TaskID reaches a terminal state. Unlike the proto's general
// PushNotificationAuthenticationInfo, only an HMAC-SHA256 shared secret is
// supported (internal/notify.Webhook signing).
type SetTaskPushNotificationConfigRequest struct {
	TaskID string `json:"taskId"`
	URL    string `json:"url"`
	Secret string `json:"secret,omitempty"`
}

type GetTaskPushNotificationConfigRequest struct {
	TaskID string `json:"taskId"`
}

// TaskPushNotificationConfig is returned by both Set and Get. It omits the
// secret, which is write-only.
type TaskPushNotificationConfig struct {
	TaskID string `json:"taskId"`
	URL    string `json:"url"`
}
