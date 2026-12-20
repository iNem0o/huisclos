package access

import (
	"net/http"
	"testing"
)

func TestClientIdentityClaimsAreRemovedInAnyCasing(t *testing.T) {
	blocked := []string{
		"X-Access-User", "x-access-roles", "X-ACCESS-Credential",
		"X-Auth-Request-User", "x-auth-request-email", "Remote-User",
		"Remote-Groups", "remote-email", "Remote-Name", "X-Remote-User",
		"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Groups",
		"X-Forwarded-Client-Cert", "X-SSL-Client-Verify", "SSL-Client-DN",
		"X-Client-Cert",
		"X_Access_User", "X.Access.User", "Remote_User",
		"X-Original-URL", "X-Original-URI", "X-Rewrite-URL",
		"X-Forwarded-URI", "X-Forwarded-Path", "X-Forwarded-Prefix",
		"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method",
	}
	r := &http.Request{Header: make(http.Header), Trailer: make(http.Header)}
	for _, h := range blocked {
		r.Header[h] = []string{"attacker-admin"}
		r.Trailer[h] = []string{"attacker-admin"}
	}
	r.Header.Set("Authorization", "Bearer upstream-owned")
	r.Header.Set("Cookie", "upstream=opaque")
	r.Header.Set("X-Request-Id", "upstream-correlation")
	r.Header.Set("X-Forwarded-For", "192.0.2.1")
	StripUntrustedProxyHeaders(r)
	for _, h := range blocked {
		if _, exists := r.Header[h]; exists {
			t.Errorf("untrusted header survived: %s", h)
		}
		if _, exists := r.Trailer[h]; exists {
			t.Errorf("untrusted trailer survived: %s", h)
		}
	}
	for h, want := range map[string]string{
		"Authorization": "Bearer upstream-owned", "Cookie": "upstream=opaque",
		"X-Request-Id": "upstream-correlation", "X-Forwarded-For": "192.0.2.1",
	} {
		if got := r.Header.Get(h); got != want {
			t.Errorf("unrelated %s modified: got %q", h, got)
		}
	}
	// Idempotence matters when several guards protect nested route groups.
	StripUntrustedProxyHeaders(r)
	if r.Header.Get("Authorization") != "Bearer upstream-owned" {
		t.Fatal("second scrub modified upstream authorization")
	}
}
