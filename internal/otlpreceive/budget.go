package otlpreceive

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"google.golang.org/protobuf/encoding/protowire"
)

// maxElements bounds how many values one export may decode into. The body
// budget alone does not bound memory: an empty message costs two bytes on
// the wire and well over a hundred once decoded, so 4 MiB of them decode
// into hundreds of MiB. Counting first, on the wire, refuses such a body
// before anything is allocated for it. The bound allows an average of four
// bytes per field over a full body, which real attributes exceed: a batch
// that reaches the byte budget stays under it.
const maxElements = 1_000_000

// maxNesting bounds how deep AnyValue arrays and maps may nest.
const maxNesting = 32

var errTooManyElements = errors.New("export carries more values than K8G decodes in one request; lower the collector's batch size")

// message names the OTLP logs messages whose fields are counted; a field
// listed under a message is itself a message and is walked.
type message int

const (
	msgRequest message = iota
	msgResourceLogs
	msgResource
	msgEntityRef
	msgScopeLogs
	msgScope
	msgLogRecord
	msgKeyValue
	msgAnyValue
	msgArray
	msgKeyValueList
)

var submessages = map[message]map[protowire.Number]message{
	msgRequest:      {1: msgResourceLogs},
	msgResourceLogs: {1: msgResource, 2: msgScopeLogs},
	msgResource:     {1: msgKeyValue, 3: msgEntityRef},
	msgEntityRef:    {},
	msgScopeLogs:    {1: msgScope, 2: msgLogRecord},
	msgScope:        {3: msgKeyValue},
	msgLogRecord:    {5: msgAnyValue, 6: msgKeyValue},
	msgKeyValue:     {2: msgAnyValue},
	msgAnyValue:     {5: msgArray, 6: msgKeyValueList},
	msgArray:        {1: msgAnyValue},
	msgKeyValueList: {1: msgKeyValue},
}

// checkProtobufBudget walks an ExportLogsServiceRequest on the wire and
// counts every field it carries, refusing the body once the count passes
// maxElements or nesting passes maxNesting. It allocates nothing per field.
func checkProtobufBudget(body []byte) error {
	budget := maxElements
	return walk(body, msgRequest, 0, &budget)
}

func walk(b []byte, m message, depth int, budget *int) error {
	if depth > maxNesting {
		return errTooManyElements
	}
	for len(b) > 0 {
		number, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		*budget--
		if *budget < 0 {
			return errTooManyElements
		}
		if typ != protowire.BytesType {
			n = protowire.ConsumeFieldValue(number, typ, b)
			if n < 0 {
				return protowire.ParseError(n)
			}
			b = b[n:]
			continue
		}
		value, n := protowire.ConsumeBytes(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		if child, ok := childOf(m, number); ok {
			if err := walk(value, child, depth+1, budget); err != nil {
				return err
			}
		}
	}
	return nil
}

// childOf resolves a field number to the submessage it carries, in
// whichever signal's tree m belongs to. The two trees share the common
// messages (Resource, KeyValue, AnyValue), which keeps one walk for both.
func childOf(m message, number protowire.Number) (message, bool) {
	if child, ok := submessages[m][number]; ok {
		return child, true
	}
	child, ok := traceSubmessages[m][number]
	return child, ok
}

// checkJSONBudget counts the JSON tokens of a body the same way, streaming,
// so a JSON export cannot decode into more values than a protobuf one.
func checkJSONBudget(body []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	depth := 0
	for budget := maxElements; ; budget-- {
		if budget < 0 {
			return errTooManyElements
		}
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
			// OTLP JSON nests about five levels before AnyValue begins.
			if depth > maxNesting+8 {
				return errTooManyElements
			}
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
}

// The traces message tree, counted the same way (see checkProtobufBudget).
// A span carries attributes, events and links, each of which carries
// attributes of its own, so a traces body decodes into more values per byte
// than a logs body and needs the same bound walked over its own fields.
const (
	msgTraceRequest message = iota + 100
	msgResourceSpans
	msgScopeSpans
	msgSpan
	msgSpanEvent
	msgSpanLink
	msgSpanStatus
)

var traceSubmessages = map[message]map[protowire.Number]message{
	msgTraceRequest:  {1: msgResourceSpans},
	msgResourceSpans: {1: msgResource, 2: msgScopeSpans},
	msgScopeSpans:    {1: msgScope, 2: msgSpan},
	msgSpan:          {9: msgKeyValue, 11: msgSpanEvent, 13: msgSpanLink, 15: msgSpanStatus},
	msgSpanEvent:     {3: msgKeyValue},
	msgSpanLink:      {4: msgKeyValue},
	msgSpanStatus:    {},
}

// checkTraceProtobufBudget walks an ExportTraceServiceRequest on the wire,
// counting every field exactly as the logs walk does.
func checkTraceProtobufBudget(body []byte) error {
	budget := maxElements
	return walk(body, msgTraceRequest, 0, &budget)
}
