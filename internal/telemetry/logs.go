package telemetry

import (
	"bytes"
	"context"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
)

// LogWriter mirrors K8G's own log events to an OTLP/HTTP collector while
// still writing them where they were going.
//
// It exports the formatted line, not a reconstruction of it: whatever a
// terminal or a file receives is what the collector receives, already
// reduced to one line, escaped and redacted by logx and its callers, minus
// the terminal colors logx adds on a TTY. So enabling export cannot disclose
// more than the local log already shows, and no second redaction pass can
// fall behind the first.
//
// It carries no evidence, no collected object and no request body: only the
// log events K8G itself emits.
type LogWriter struct {
	local    io.Writer
	logger   otellog.Logger
	provider *sdklog.LoggerProvider
}

// severity maps a logx level to the OTel severity range.
func severity(level logx.Level) otellog.Severity {
	switch {
	case level <= logx.Debug:
		return otellog.SeverityDebug
	case level == logx.Warn:
		return otellog.SeverityWarn
	case level >= logx.Error:
		return otellog.SeverityError
	default:
		return otellog.SeverityInfo
	}
}

// NewLogWriter builds a writer that tees local log output to endpoint, the
// same full OTLP/HTTP URL Init takes. Pass the writer to Logger.SetOutput;
// call Shutdown before exit to flush, which is when buffered records are
// actually sent.
func NewLogWriter(ctx context.Context, endpoint, version string, local io.Writer) (*LogWriter, error) {
	u, err := validEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	res, err := resource.New(ctx, resource.WithAttributes(
		String("service.name", "k8g"),
		String("service.version", version),
	))
	if err != nil {
		return nil, err
	}
	opts := []otlploghttp.Option{otlploghttp.WithEndpoint(u.Host), otlploghttp.WithTimeout(10 * time.Second)}
	if u.Scheme == "http" {
		opts = append(opts, otlploghttp.WithInsecure())
	}
	if u.Path != "" && u.Path != "/" {
		opts = append(opts, otlploghttp.WithURLPath(u.Path))
	}
	exporter, err := otlploghttp.New(ctx, opts...)
	if err != nil {
		return nil, err
	}
	provider := sdklog.NewLoggerProvider(
		sdklog.WithProcessor(sdklog.NewBatchProcessor(exporter)),
		sdklog.WithResource(res),
	)
	return &LogWriter{local: local, logger: provider.Logger(instrumentationName), provider: provider}, nil
}

// SetLocal points the local half of the tee at w, for a caller that only
// learns the previous sink by installing this one (logx.Logger.SetOutput
// returns the writer it replaced).
func (w *LogWriter) SetLocal(local io.Writer) { w.local = local }

// Write mirrors p at info severity. logx hands severity over through
// WriteLevel; this path exists for anything else writing to the same sink.
func (w *LogWriter) Write(p []byte) (int, error) { return w.WriteLevel(logx.Info, p) }

// withoutColor removes the ANSI color sequences logx adds to the level
// column on a terminal; a collector stores text, and the codes would reach
// it as noise. Every ESC byte in a line is one of those: logx escapes
// control characters in messages (oneLine) before the line is built.
func withoutColor(p []byte) []byte {
	if bytes.IndexByte(p, 0x1b) < 0 {
		return p
	}
	out := make([]byte, 0, len(p))
	for i := 0; i < len(p); i++ {
		if p[i] == 0x1b && i+1 < len(p) && p[i+1] == '[' {
			j := i + 2
			for j < len(p) && (p[j] < 0x40 || p[j] > 0x7e) {
				j++
			}
			i = j
			continue
		}
		out = append(out, p[i])
	}
	return out
}

// WriteLevel mirrors p with its level, then writes it locally. The local
// write decides the result: a collector that is down or slow must never turn
// into a failed local log line. Export failures surface when Shutdown
// flushes, not here.
func (w *LogWriter) WriteLevel(level logx.Level, p []byte) (int, error) {
	if w.logger != nil {
		var record otellog.Record
		record.SetTimestamp(time.Now())
		record.SetSeverity(severity(level))
		record.SetSeverityText(level.String())
		record.SetBody(attribute.StringValue(string(withoutColor(p))))
		w.logger.Emit(context.Background(), record)
	}
	if w.local == nil {
		return len(p), nil
	}
	return w.local.Write(p)
}

// Shutdown flushes buffered records and stops the exporter.
func (w *LogWriter) Shutdown(ctx context.Context) error {
	if w.provider == nil {
		return nil
	}
	return w.provider.Shutdown(ctx)
}
