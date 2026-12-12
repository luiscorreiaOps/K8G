//go:build !unix

package remediation

// pidAlive has no portable implementation outside unix build targets
// (this project's own release targets, linux and darwin, both are);
// conservatively reports every PID as alive so Lock never auto-reclaims a
// lock on a platform where liveness genuinely cannot be checked.
func pidAlive(int) bool { return true }
