package remediation

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"
	"unicode"
)

type requesterKey struct{}

// maxRequesterLen bounds the requester recorded in an audit record.
const maxRequesterLen = 256

// WithRequester returns ctx carrying who asked for the work Execute and the
// admin records audit: "local:<user> uid=<uid>" for the CLI on a laptop,
// "gateway:<identity>" for the execution gateway, "operator:..." for the
// operator. It is attribution, not proof: the approver key IDs in the same
// record are the cryptographic actors.
func WithRequester(ctx context.Context, who string) context.Context {
	return context.WithValue(ctx, requesterKey{}, who)
}

func requesterFrom(ctx context.Context) string {
	who, _ := ctx.Value(requesterKey{}).(string)
	return cleanRequester(who)
}

// cleanRequester drops control and bidirectional-format characters and
// bounds the length, so a requester cannot forge lines or hide text when
// an audit record is displayed.
func cleanRequester(who string) string {
	who = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, who)
	if len(who) > maxRequesterLen {
		who = who[:maxRequesterLen]
	}
	return strings.ToValidUTF8(who, "")
}

// LocalRequester names the operating-system user running this process,
// for audit records written by the CLI.
func LocalRequester() string {
	name := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown-host"
	}
	return fmt.Sprintf("local:%s@%s uid=%d", name, host, os.Getuid())
}

// AdminAuditVersion marks audit records of policy and gateway
// administration (suspend, resume, revoke, adopt-audit-head), which share
// the hash chain
// with execution records.
const AdminAuditVersion = "k8g-lab-admin-v1"

// AuditAdmin appends an administration record (action "suspend",
// "resume", "resume-aborted", "revoke" or "adopt-audit-head") to the hash
// chain, with the requester from ctx.
func (s *State) AuditAdmin(ctx context.Context, action, subject, reason string, now time.Time) error {
	id, err := randomID()
	if err != nil {
		return err
	}
	return s.Audit(Result{Version: AdminAuditVersion, AttemptID: id, Status: action, Stage: "admin", StartedAt: now.UTC(), FinishedAt: now.UTC(), Detail: subject, Reason: reason, RequestedBy: requesterFrom(ctx)}, action)
}
