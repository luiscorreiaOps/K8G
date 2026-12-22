package guardian

import (
	"bytes"
	"fmt"
	"io"
)

// parseJSONLines decodes newline-delimited JSON for ParseFalcoLog and
// ParseTetragonLog, bounded by maxBytes and maxEvents. A malformed last
// line is treated as cut off (truncated); a malformed earlier line is an
// error. ParseAuditLog has its own copy because it also handles cloud
// export formats.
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
