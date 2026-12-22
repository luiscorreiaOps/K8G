//go:build !unix

package remediation

// pidAlive cannot check liveness portably outside unix, so it reports every
// PID as alive and Lock never reclaims a stale lock.
func pidAlive(int) bool { return true }
