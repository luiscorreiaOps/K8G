package console

import (
	"os"
	"testing"
	"time"
)

// TestMain runs the console tests in UTC: "local", the default time
// zone, is then the same on every machine and in CI.
func TestMain(m *testing.M) {
	time.Local = time.UTC
	os.Exit(m.Run())
}
