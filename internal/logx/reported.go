package logx

import "errors"

// reportedError marks an error that the component returning it has already
// logged (usually with WarnEvery), so callers up the stack can record the
// consequence at a lower level instead of warning about the same cause again.
type reportedError struct{ err error }

func (e reportedError) Error() string { return e.err.Error() }
func (e reportedError) Unwrap() error { return e.err }

// Reported returns err marked as already logged; nil stays nil. errors.Is
// and errors.As still see err through the mark.
func Reported(err error) error {
	if err == nil || IsReported(err) {
		return err
	}
	return reportedError{err: err}
}

// IsReported reports whether err, or an error it wraps, was marked with
// Reported.
func IsReported(err error) bool {
	var r reportedError
	return errors.As(err, &r)
}
