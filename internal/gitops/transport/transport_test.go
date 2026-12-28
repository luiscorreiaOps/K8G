package transport

import "testing"

func TestTokensOnlyTravelEncryptedOrToLoopback(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://git.example.com/acme/deploy.git": true,
		"http://127.0.0.1:3000/acme/deploy.git":   true,
		"http://localhost/acme/deploy.git":        true,
		"http://[::1]:3000/acme/deploy.git":       true,
		"/srv/git/deploy.git":                     true,
		"file:///srv/git/deploy.git":              true,
		"http://git.example.com/acme/deploy.git":  false,
		"http://10.0.0.5/acme/deploy.git":         false,
		"https://user:pat@git.example.com/a.git":  false,
		"git://git.example.com/acme/deploy.git":   false,
		"ssh://git@git.example.com/acme/deploy":   false,
		"":                                        false,
	} {
		if err := CheckClone(raw); (err == nil) != ok {
			t.Errorf("CheckClone(%q) = %v, want accepted=%v", raw, err, ok)
		}
	}
	for raw, ok := range map[string]bool{
		"https://api.github.com":         true,
		"http://127.0.0.1:3000":          true,
		"http://gitea.example.com":       false,
		"https://u:p@gitea.example.com":  false,
		"https://gitea.example.com/?x=1": false,
		"/srv/git":                       false,
		"file:///srv/git":                false,
	} {
		if err := CheckAPI(raw); (err == nil) != ok {
			t.Errorf("CheckAPI(%q) = %v, want accepted=%v", raw, err, ok)
		}
	}
}
