package kubernetes

import (
	"encoding/json"
	"strings"
	"testing"
)

// The kubelet's eviction message becomes one fixed category; the message
// itself, free text, is never kept.
func TestNormalizeReadsWhyAPodWasEvicted(t *testing.T) {
	for _, tc := range []struct{ reason, message, want string }{
		{"Evicted", "Pod ephemeral local storage usage exceeds the total limit of containers 20Mi. ", "ephemeral-storage-limit"},
		{"Evicted", "Container app exceeded its local ephemeral storage limit \"1Gi\". ", "ephemeral-storage-limit"},
		{"Evicted", "Usage of EmptyDir volume \"cache\" exceeds the limit \"64Mi\". ", "emptydir-limit"},
		{"Evicted", "The node was low on resource: memory. Threshold quantity: 100Mi, available: 80Mi. ", "node-memory"},
		{"Evicted", "The node was low on resource: ephemeral-storage. ", "node-disk"},
		{"Evicted", "The node was low on resource: inodes. ", "node-inodes"},
		{"Evicted", "The node was low on resource: pids. ", "node-pids"},
		{"Evicted", "something new s3cr3t", "unclassified"},
		{"Terminated", "Pod ephemeral local storage usage exceeds the total limit", ""},
		{"", "", ""},
	} {
		u := pod(map[string]any{})
		u.Object["status"] = map[string]any{"phase": "Failed", "reason": tc.reason, "message": tc.message}
		o := Normalize(u, "c1")
		if o.EvictedFor != tc.want {
			t.Errorf("%q: EvictedFor = %q, want %q", tc.message, o.EvictedFor, tc.want)
		}
		raw, _ := json.Marshal(o)
		if strings.Contains(string(raw), "s3cr3t") || strings.Contains(string(raw), "Threshold quantity") {
			t.Fatalf("the eviction message leaked into the observation: %s", raw)
		}
	}
}

// A container's termination message, current or last, becomes one fixed
// category, and terminationMessagePolicy says whether the kubelet fills
// it from the logs.
func TestNormalizeReadsWhyAContainerExited(t *testing.T) {
	for _, tc := range []struct {
		state, last map[string]any
		want        string
	}{
		{nil, map[string]any{"terminated": map[string]any{"reason": "Error", "exitCode": int64(1), "message": "touch: /data/x: No space left on device\nwrite failed s3cr3t"}}, "no-space"},
		{map[string]any{"terminated": map[string]any{"reason": "Error", "message": "write /data: disk quota exceeded"}}, nil, "no-space"},
		{map[string]any{"terminated": map[string]any{"reason": "Error", "message": "open /etc/app.lock: read-only file system"}}, nil, "read-only-filesystem"},
		{nil, map[string]any{"terminated": map[string]any{"reason": "Error", "message": "accept: too many open files"}}, "too-many-open-files"},
		{nil, map[string]any{"terminated": map[string]any{"reason": "Error", "message": "panic: s3cr3t"}}, ""},
		{map[string]any{"running": map[string]any{}}, nil, ""},
	} {
		u := pod(map[string]any{"containers": []any{map[string]any{"name": "app", "terminationMessagePolicy": "FallbackToLogsOnError"}}})
		status := map[string]any{"name": "app", "restartCount": int64(2)}
		if tc.state != nil {
			status["state"] = tc.state
		}
		if tc.last != nil {
			status["lastState"] = tc.last
		}
		u.Object["status"] = map[string]any{"phase": "Running", "containerStatuses": []any{status}}
		o := Normalize(u, "c1")
		if len(o.Containers) != 1 || o.Containers[0].ExitCategory != tc.want || !o.Containers[0].LogsOnError {
			t.Errorf("want ExitCategory %q and LogsOnError, got %+v", tc.want, o.Containers)
		}
		raw, _ := json.Marshal(o)
		if strings.Contains(string(raw), "s3cr3t") || strings.Contains(string(raw), "/data/x") {
			t.Fatalf("the termination message leaked into the observation: %s", raw)
		}
	}
	u := pod(map[string]any{"containers": []any{map[string]any{"name": "app"}}})
	u.Object["status"] = map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{"name": "app"}}}
	if o := Normalize(u, "c1"); o.Containers[0].LogsOnError {
		t.Error("the default terminationMessagePolicy (File) does not fall back to the logs")
	}
}
