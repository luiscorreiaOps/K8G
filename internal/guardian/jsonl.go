package guardian

import (
	"bytes"
	"fmt"
	"io"
)

// parseJSONLines is the shared bounded, lenient-trailing-line newline-
// delimited JSON decoder behind ParseFalcoLog and ParseTetragonLog (see
// ParseAuditLog's own doc comment in audit.go for the exact rationale this
// mirrors: a malformed EARLIER line is a hard error, a malformed trailing
// line is tolerated as a live log still being appended to, and the read
// itself is bounded to maxBytes/maxEvents so a single call can never load
// an unbounded amount of sensor-controlled data). ParseAuditLog itself is
// deliberately left untouched by this helper -- it predates it and already
// has its own passing tests; duplicating its dozen lines once was safer
// than risking a behavior change to an audited, working parser.
func parseJSONLines[T any](r io.Reader, maxBytes int64, maxEvents int, decode func([]byte, *T) error) (events []T, truncated bool, err error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(raw)) > maxBytes {
		raw = raw[:maxBytes]
		truncated = true
	}
	lines := bytes.Split(bytes.TrimRight(raw, "\n"), []byte("\n"))
	for i, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e T
		if decodeErr := decode(line, &e); decodeErr != nil {
			if i == len(lines)-1 {
				truncated = true
				break
			}
			return nil, false, fmt.Errorf("malformed line %d: %w", i+1, decodeErr)
		}
		events = append(events, e)
		if len(events) >= maxEvents {
			return events, true, nil
		}
	}
	return events, truncated, nil
}
