package cli

import (
	"errors"
	"io"
	"os"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/notify"
	"github.com/spf13/cobra"
)

// readPrivateSecret reads a short secret (an API or routing key) from a
// regular file that only its owner can read, so the value never appears in
// process arguments or shell history.
func readPrivateSecret(path string) (string, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("secret must be a regular file, not a symlink")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", errors.New("secret file must not be readable by group or others (chmod 600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	// The path may have been swapped (for a symlink, say) after Lstat.
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) {
		return "", errors.New("secret file changed while it was being opened")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return "", err
	}
	if len(raw) > 4096 {
		return "", errors.New("secret file is larger than 4 KiB")
	}
	secret := strings.TrimSpace(string(raw))
	if secret == "" {
		return "", errors.New("secret file is empty")
	}
	return secret, nil
}

func addJiraFlags(cmd *cobra.Command, url, project, issueType, credentialsFile *string) {
	cmd.Flags().StringVar(url, "notify-jira-url", "", "Optional Jira site URL (Cloud or Server/Data Center); opens one issue per new incident, deduplicated by a k8g-<id> label")
	cmd.Flags().StringVar(project, "notify-jira-project", "", "Jira project key for --notify-jira-url, for example OPS")
	cmd.Flags().StringVar(issueType, "notify-jira-issue-type", "Task", "Jira issue type for --notify-jira-url")
	cmd.Flags().StringVar(credentialsFile, "notify-jira-credentials-file", "", "Private file (0600) holding email:api-token (Jira Cloud) or a personal access token (Server/Data Center)")
}

// jiraFromFlags returns nil when Jira is not configured.
func jiraFromFlags(url, project, issueType, credentialsFile string) (*notify.Jira, error) {
	if url == "" && project == "" && credentialsFile == "" {
		return nil, nil
	}
	if url == "" || project == "" || credentialsFile == "" {
		return nil, fail(2, "--notify-jira-url, --notify-jira-project and --notify-jira-credentials-file are required together")
	}
	creds, err := readPrivateSecret(credentialsFile)
	if err != nil {
		return nil, fail(2, "cannot read Jira credentials file: "+err.Error())
	}
	return &notify.Jira{BaseURL: url, Project: project, IssueType: issueType, Credentials: creds}, nil
}

type serviceNowOptions struct {
	url, credentialsFile, assignmentGroup, caller, category, closeCode, closeNotes string
}

func addServiceNowFlags(cmd *cobra.Command, o *serviceNowOptions) {
	cmd.Flags().StringVar(&o.url, "notify-servicenow-url", "", "Optional ServiceNow instance URL (https://<instance>.service-now.com); opens one incident per new incident through the Table API, deduplicated by correlation_id k8g-incident-<id>")
	cmd.Flags().StringVar(&o.credentialsFile, "notify-servicenow-credentials-file", "", "Private file (0600) holding user:password (basic auth) or an OAuth access token (bearer auth) for --notify-servicenow-url")
	cmd.Flags().StringVar(&o.assignmentGroup, "notify-servicenow-assignment-group", "", "Optional assignment_group (sys_id) for incidents opened in ServiceNow")
	cmd.Flags().StringVar(&o.caller, "notify-servicenow-caller", "", "Optional caller_id (sys_id of the integration user) for incidents opened in ServiceNow")
	cmd.Flags().StringVar(&o.category, "notify-servicenow-category", "", "Optional category choice value for incidents opened in ServiceNow")
}

// serviceNowFromFlags returns nil when ServiceNow is not configured.
func serviceNowFromFlags(o serviceNowOptions) (*notify.ServiceNow, error) {
	if o.url == "" && o.credentialsFile == "" {
		if o.assignmentGroup != "" || o.caller != "" || o.category != "" || o.closeNotes != "" {
			return nil, fail(2, "--notify-servicenow-* options require --notify-servicenow-url")
		}
		return nil, nil
	}
	if o.url == "" || o.credentialsFile == "" {
		return nil, fail(2, "--notify-servicenow-url and --notify-servicenow-credentials-file are required together")
	}
	creds, err := readPrivateSecret(o.credentialsFile)
	if err != nil {
		return nil, fail(2, "cannot read ServiceNow credentials file: "+err.Error())
	}
	return &notify.ServiceNow{InstanceURL: o.url, Credentials: creds, AssignmentGroup: o.assignmentGroup, Caller: o.caller, Category: o.category, CloseCode: o.closeCode, CloseNotes: o.closeNotes}, nil
}
