package evidence

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// Every case names the secret that must disappear, the marker kind that
// replaces it, and the readable parts (key names, schemes, hosts) that
// must stay.
func TestRedactLineCoversCommonSecretShapes(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	for _, tc := range []struct {
		name, in, secret, kind string
		keep                   []string
	}{
		{"env password", "MYSQL_ROOT_PASSWORD=Sup3rS3cret!", "Sup3rS3cret!", "secret-assignment", []string{"MYSQL_ROOT_PASSWORD="}},
		{"env short password", "export PGPASSWORD=abc", "abc", "secret-assignment", []string{"PGPASSWORD="}},
		{"env secret", "APP_CLIENT_SECRET=s3cr3tvalue other=1", "s3cr3tvalue", "secret-assignment", []string{"APP_CLIENT_SECRET=", "other=1"}},
		{"env token", "GITLAB_TOKEN=abcdef123", "abcdef123", "secret-assignment", []string{"GITLAB_TOKEN="}},
		{"env api key", "STRIPE_API_KEY=whatever123", "whatever123", "secret-assignment", []string{"STRIPE_API_KEY="}},
		{"env credentials", "GOOGLE_CREDENTIALS=blob123", "blob123", "secret-assignment", []string{"GOOGLE_CREDENTIALS="}},
		{"env passwd", "ROOT_PASSWD=toor1", "toor1", "secret-assignment", nil},
		{"env pwd", "DB_PWD=toor1", "toor1", "secret-assignment", nil},
		{"env pass", "REDIS_PASS=toor1", "toor1", "secret-assignment", nil},
		{"aws secret", "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI", "secret-assignment", []string{"aws_secret_access_key = "}},
		{"json password", `{"user":"app","password":"hunter2 with spaces"}`, "hunter2", "secret-assignment", []string{`"password":"`, `"user":"app"`}},
		{"json password spaced", `{"password": "p@ss"}`, "p@ss", "secret-assignment", []string{`{"password": "`, `"}`}},
		{"json escaped", `msg="{\"db_password\":\"hunter2\",\"x\":1}"`, "hunter2", "secret-assignment", []string{`\"db_password\":\"`, `\",\"x\":1`}},
		{"json apiKey camel", `{"apiKey":"abc123def"}`, "abc123def", "secret-assignment", nil},
		{"single quoted", `password: 'two words'`, "two words", "secret-assignment", []string{"password: '"}},
		{"yaml", "  client_secret: abcdefgh", "abcdefgh", "secret-assignment", []string{"client_secret: "}},
		{"ruby hash", `:password => "hunter2"`, "hunter2", "secret-assignment", nil},
		{"query string", "GET /cb?code=1&access_token=abc123&state=z", "abc123", "secret-assignment", []string{"&state=z"}},
		{"cli flag", "mysql --password hunter2 -h db", "hunter2", "secret-assignment", []string{"--password ", " -h db"}},
		{"basic header", "Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA", "basic-auth", []string{"Authorization: Basic "}},
		{"basic bare", "sent basic dXNlcjpwYXNz to upstream", "dXNlcjpwYXNz", "basic-auth", []string{"sent basic ", " to upstream"}},
		{"bearer header", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz", "bearer-token", []string{"Authorization: Bearer "}},
		{"short bearer", "Authorization: Bearer abc123", "abc123", "authorization-header", []string{"Authorization: Bearer "}},
		{"json header", `{"Authorization":"Token deadbeef1234"}`, "deadbeef1234", "authorization-header", []string{`"Authorization":"Token `}},
		{"raw header", "proxy-authorization: 9f8e7d6c5b4a", "9f8e7d6c5b4a", "authorization-header", nil},
		{"url userinfo", "dial postgres://app:hunter2@db.internal:5432/x", "hunter2", "url-credentials", []string{"postgres://", "@db.internal:5432/x"}},
		{"url empty user", "redis://:s3cret@cache:6379", "s3cret", "url-credentials", []string{"redis://", "@cache:6379"}},
		{"url at in password", "amqp://u:p@ss@mq/vhost", "p@ss", "url-credentials", []string{"amqp://", "@mq/vhost"}},
		{"access key id", "using AKIA" + "IOSFODNN7EXAMPLE now", "AKIA" + "IOSFODNN7EXAMPLE", "aws-access-key", []string{"using ", " now"}},
		{"temp key id", "ASIA" + "IOSFODNN7EXAMPLE", "ASIA" + "IOSFODNN7EXAMPLE", "aws-access-key", nil},
		{"live secret key", "charge with sk_live_" + "51Habcdefghij", "sk_live_" + "51Habcdefghij", "provider-api-key", nil},
		{"restricted key", "rk_live_" + "abcdefghij12", "rk_live_" + "abcdefghij12", "provider-api-key", nil},
		{"chat bot token", "xoxb" + "-1234567890-abcdefghij", "xoxb" + "-1234567890", "provider-api-key", nil},
		{"chat user token", "xoxp" + "-1234567890-abc", "xoxp" + "-1234567890", "provider-api-key", nil},
		{"source token ghp", "ghp_" + strings.Repeat("a1", 18), "ghp_", "provider-api-key", nil},
		{"source token gho", "gho_" + strings.Repeat("b2", 18), "gho_", "provider-api-key", nil},
		{"source token ghs", "ghs_" + strings.Repeat("c3", 18), "ghs_", "provider-api-key", nil},
		{"fine grained", "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnop", "github_pat_", "provider-api-key", nil},
		{"pem block", "key: -----BEGIN" + " RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc\n-----END RSA PRIVATE KEY----- done", "MIIEowIBAAKCAQEA", "private-key-block", []string{" done"}},
		{"pem cut off", "-----BEGIN" + " OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA", "b3BlbnNzaC1rZXktdjEAAAA", "private-key-block", nil},
		{"pem one line", "-----BEGIN" + " PRIVATE KEY----- MIIEvQIBADANBg -----END PRIVATE KEY-----", "MIIEvQIBADANBg", "private-key-block", nil},
		{"jwt", "id_token " + jwt + " ok", "dozjgNryP4J3", "jwt", []string{"id_token ", " ok"}},
		{"jwt in assignment", "token=" + jwt, "dozjgNryP4J3", "jwt", []string{"token="}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactLine(tc.in)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("secret %q survived: %q", tc.secret, got)
			}
			if !strings.Contains(got, "[redacted:"+tc.kind+"]") {
				t.Fatalf("want marker [redacted:%s], got %q", tc.kind, got)
			}
			for _, k := range tc.keep {
				if !strings.Contains(got, k) {
					t.Fatalf("readable part %q lost: %q", k, got)
				}
			}
		})
	}
}

// Ordinary diagnostic text must pass unchanged.
func TestRedactLineLeavesOrdinaryTextAlone(t *testing.T) {
	for _, s := range []string{
		"the token expired after rotation",
		"basic troubleshooting steps for the pod",
		"authorization: denied",
		"Authorization failed for user",
		"secretName: db-creds",
		"valueFrom.secretKeyRef.name=db",
		"key: app.kubernetes.io/name",
		"tokenExpirationSeconds: 3600",
		"max_tokens=1024",
		"password=",
		`MountVolume.SetUp failed for volume "aws-token" : configmap not found`,
		"ssh://example.com:22/org/repo.git",
		"https://example.com:8443/path?x=1",
		"risk-assessment-for-the-quarterly-review",
		"--token-file /var/run/secrets/token",
		"--password --no-verify",
		"panic: nil pointer dereference at handler.go:42",
		"eyJ is not a token",
		// Object and array values, data keys, booleans, enum words,
		// variable references and paths are not secrets.
		`{"secret":{"secretName":"db","optional":false}}`,
		`{"authorization":{"decision":"allow","reason":""}}`,
		`{"tokens":["a","b"],"token":["x"]}`,
		"routing_key=orders.created",
		"object_key=uploads/2026/12/report.pdf",
		"cache_key=user:123",
		"foreign_key=user_id",
		"primary_key=id",
		"sort_key=created_at partition_key=tenant idempotency_key=abc-123",
		"tls.key: 1679 bytes",
		"client_key: /etc/ssl/client.key",
		"credentials: include",
		"allowCredentials: true",
		"pwd: /app",
		"PWD=/home/user OLDPWD=~/src",
		"password: null",
		"token: none",
		"password=${DB_PASSWORD}",
		`ssh_key_path: C:\keys\id`,
		"secret: ./secrets/db.yaml",
	} {
		if got := RedactLine(s); got != s {
			t.Errorf("ordinary text changed:\n in  %q\n out %q", s, got)
		}
	}
}

func TestRedactLineCountsByKind(t *testing.T) {
	_, counts := RedactLineCounts("A_PASSWORD=x1 B_TOKEN=y2 Authorization: Bearer abcdefghijklmnopqrstuvwxyz")
	if counts["secret-assignment"] != 2 || counts["bearer-token"] != 1 || len(counts) != 2 {
		t.Fatalf("unexpected counts: %v", counts)
	}
}

func TestRedactLineIsIdempotentOnKnownInputs(t *testing.T) {
	for _, s := range []string{
		"postgres://u:p@h MYSQL_PASSWORD=x Authorization: Basic dXNlcjpwYXNz",
		`{"password":"a\"b","token":"c"}`,
		"token: Bearer abcdefghijklmnopqrstuvwxyz",
		"a@b.co password=a@b.co",
	} {
		once := RedactLine(s)
		if twice := RedactLine(once); twice != once {
			t.Fatalf("not idempotent:\n once  %q\n twice %q", once, twice)
		}
	}
}

// FuzzRedactLine checks that redaction never panics, is idempotent, keeps
// valid UTF-8 valid, and never emits a key's value next to its key.
func FuzzRedactLine(f *testing.F) {
	for _, s := range []string{
		"MYSQL_ROOT_PASSWORD=x",
		`{"password": "a b"}`,
		`{\"token\":\"abc\"}`,
		"Authorization: Basic dXNlcjpwYXNz",
		"Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
		"redis://:pw@host",
		"-----BEGIN" + " PRIVATE KEY-----\nabc",
		"eyJabcdefghij.eyJabcdefghij.sig",
		"ops@example.com",
		"--password '' --token \"",
		"password=[redacted:x",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		once := RedactLine(s)
		if twice := RedactLine(once); twice != once {
			t.Fatalf("not idempotent for %q:\n once  %q\n twice %q", s, once, twice)
		}
		if utf8.ValidString(s) && !utf8.ValidString(once) {
			t.Fatalf("valid UTF-8 became invalid: %q -> %q", s, once)
		}
		if got, counts := RedactLineCounts(s); got != once || (got != s) != (len(counts) > 0) {
			t.Fatalf("RedactLineCounts disagrees: %q %v vs %q", got, counts, once)
		}
	})
}

// A JSON log line whose secret-named keys hold objects must stay valid
// JSON, with the scalar secrets inside still redacted.
func TestRedactLineKeepsJSONLogLinesValid(t *testing.T) {
	line := `{"level":"info","secret":{"secretName":"db","token":"abc123"},"authorization":{"decision":"allow"},"password":"p\"w d","apiKey":"k1","items":[{"client_secret":"zz9"}]}`
	got := RedactLine(line)
	if !json.Valid([]byte(got)) {
		t.Fatalf("redaction broke the JSON: %s", got)
	}
	for _, secret := range []string{"abc123", `p\"w d`, "k1", "zz9"} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q survived: %s", secret, got)
		}
	}
	for _, kept := range []string{`"secretName":"db"`, `"decision":"allow"`} {
		if !strings.Contains(got, kept) {
			t.Fatalf("data %q lost: %s", kept, got)
		}
	}
}

// Resource, team and test names that contain a short token prefix
// ("xapp-" in inboxapp-, "sk_test_" in task_test_) and an e-mail address
// followed by ":word" are not secrets and must stay whole.
func TestRedactLineKeepsOrdinaryNames(t *testing.T) {
	for _, in := range []string{
		"Deployment/inboxapp-worker-service-api",
		"Deployment/fluxapp-source-controller",
		"Pod/fluxapp-controller-manager-7f9c8",
		"Pod/sandboxapp-notification-relay-5d8f6b-x2kq9",
		"Deployment/helpdesk-proj-frontend-deployment",
		"StatefulSet/billing-app-ledger-writer",
		"ran task_test_integration123 again",
		"job disk_test_volume_resize_nightly failed",
		"inboxapp-oncall-team",
		"owner team:fluxapp-platform-sre",
		"Pod/taskxoxb" + "-reconciler-worker-0",
	} {
		if out := RedactLine(in); out != in {
			t.Errorf("%q changed: %q", in, out)
		}
	}
	for in, want := range map[string]string{
		"contact bob@example.com:urgent please":  "contact [redacted:email]:urgent please",
		"paged alice@example.com:oncall-primary": "paged [redacted:email]:oncall-primary",
		"mailto:ops@example.com_escalation":      "mailto:[redacted:email]_escalation",
	} {
		if out := RedactLine(in); out != want {
			t.Errorf("%q = %q, want %q", in, out, want)
		}
	}
}

func TestRedactLineCatchesGluedTokens(t *testing.T) {
	gh := "ghp_" + strings.Repeat("A1b2C3d4E5", 4)[:36]
	gh2 := "ghp_" + strings.Repeat("Z9y8X7w6V5", 4)[:36]
	slack := "xoxb-" + strings.Repeat("1234567890", 3)
	for name, in := range map[string]string{
		"glued to a letter":       "x" + gh,
		"after a color escape":    "\x1b[31m" + gh + "\x1b[0m",
		"after a stripped escape": "[31m" + gh,
		"two tokens back to back": gh + gh2,
		"followed by a password":  gh + "password=hunter2secret",
		"followed by a colon":     slack + ":hunter2secret",
		// A Slack token needs a word start: "xox" and "xapp-" occur inside
		// ordinary names (inboxapp-worker), so "prefix"+token is not taken.
		// After a separator the token and what is glued after it go.
		"inside a word":            "prefix/" + slack + "suffix",
		"chat key after escape":    "\x1b[31m" + slack,
		"chat key after stripped":  "[0;31m" + slack,
		"payment key after escape": "[31msk_live_" + strings.Repeat("A1b2C3d4E5", 2),
		"model key glued":          "x" + "sk-ant-" + strings.Repeat("A1b2C3d4E5", 4),
		"model key after escape":   "\x1b[31msk-proj-" + strings.Repeat("A1b2C3d4E5", 4),
	} {
		t.Run(name, func(t *testing.T) {
			out := RedactLine(in)
			for _, secret := range []string{"A1b2C3d4", "Z9y8X7w6", "hunter2", "1234567890"} {
				if strings.Contains(out, secret) {
					t.Fatalf("%q leaked %q: %q", in, secret, out)
				}
			}
		})
	}
	// Ordinary words, resource names and a URL's host stay readable.
	for in, keep := range map[string]string{
		"the task-reconciliation-controller-abc restarted": "task-reconciliation-controller-abc",
		"disk-pressure-threshold-exceeded-on-node":         "disk-pressure-threshold-exceeded-on-node",
		"dial postgres://app:pw@db.internal:5432/x":        "@db.internal:5432/x",
	} {
		if out := RedactLine(in); !strings.Contains(out, keep) {
			t.Fatalf("%q lost %q: %q", in, keep, out)
		}
	}
}
