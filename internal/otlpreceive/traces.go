package otlpreceive

import (
	"errors"
	"net/http"
	"strings"

	collectortrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// errorStatusReason is what the traces endpoint's filtered log line calls a
// resource that carried no failing span.
const errorStatusReason = "without a span whose status is ERROR"

// decodeTraces parses an OTLP/HTTP traces request, with the same encodings
// and the same budgets the logs path uses.
func decodeTraces(contentType string, body []byte) (*collectortrace.ExportTraceServiceRequest, error) {
	req := &collectortrace.ExportTraceServiceRequest{}
	media := contentType
	if i := strings.IndexByte(media, ';'); i >= 0 {
		media = media[:i]
	}
	switch strings.TrimSpace(strings.ToLower(media)) {
	case "application/json":
		if err := checkJSONBudget(body); err != nil {
			return nil, err
		}
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, req); err != nil {
			return nil, err
		}
	case "", "application/x-protobuf", "application/protobuf":
		if err := checkTraceProtobufBudget(body); err != nil {
			return nil, err
		}
		if err := proto.Unmarshal(body, req); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unsupported content type")
	}
	return req, nil
}

// serveTraces triggers a collection for a resource that exported a span
// whose status is ERROR. A span's name, attributes, events and links are
// never read: an error status is the only claim this endpoint acts on, and
// it only makes K8G look at the cluster now. The finding still comes from
// K8G's own collection.
func (h *Handler) serveTraces(w http.ResponseWriter, contentType string, body []byte) {
	req, err := decodeTraces(contentType, body)
	if errors.Is(err, errTooManyElements) {
		http.Error(w, errTooManyElements.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		http.Error(w, "invalid OTLP traces export", http.StatusBadRequest)
		return
	}
	var signals []signal
	for _, rs := range req.GetResourceSpans() {
		namespace, key := resourceKey(rs.GetResource().GetAttributes())
		failing := false
		for _, ss := range rs.GetScopeSpans() {
			for _, span := range ss.GetSpans() {
				if span.GetStatus().GetCode() == tracepb.Status_STATUS_CODE_ERROR {
					failing = true
				}
			}
		}
		signals = append(signals, signal{namespace: namespace, key: key, severe: failing})
	}
	h.triage(signals, errorStatusReason)
	// An empty ExportTraceServiceResponse is OTLP's full success, exactly
	// as on the logs path: a collector must not retry a batch K8G
	// deliberately filtered.
	raw, err := proto.Marshal(&collectortrace.ExportTraceServiceResponse{})
	if err != nil {
		http.Error(w, "cannot encode response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}
