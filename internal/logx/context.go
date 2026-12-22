package logx

import "context"

type contextKey struct{}

// WithLogger returns ctx carrying l.
func WithLogger(ctx context.Context, l *Logger) context.Context {
	return context.WithValue(ctx, contextKey{}, l)
}

// From returns the Logger carried by ctx, or nil (discard) when there is none.
func From(ctx context.Context) *Logger {
	if ctx == nil {
		return nil
	}
	l, _ := ctx.Value(contextKey{}).(*Logger)
	return l
}
