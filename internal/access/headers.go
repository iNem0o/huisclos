package access

import (
	"net/http"
	"strings"
)

// StripUntrustedProxyHeaders removes the proxy's reserved identity namespace,
// common forwarded identity/certificate claims and routing override headers.
// An upstream must only trust
// identity headers populated by a later, implemented authentication component.
// Authorization and Cookie are intentionally left for the upstream application.
//
// Iterating actual keys (rather than Header.Del alone) also handles maps created
// by other middleware with non-canonical casing. Trailer claims are scrubbed as
// well; trailers must never become a second identity channel.
func StripUntrustedProxyHeaders(r *http.Request) {
	stripIdentityMap(r.Header)
	stripIdentityMap(r.Trailer)
}

func stripIdentityMap(headers http.Header) {
	for name := range headers {
		if reservedProxyHeader(name) {
			delete(headers, name)
		}
	}
}

func reservedProxyHeader(name string) bool {
	// CGI-style environments can collapse separators into underscores. Do not
	// let a spelling alias recreate a stripped identity at an upstream boundary.
	name = strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(name), "_", "-"), ".", "-")
	if strings.HasPrefix(name, "x-access-") ||
		strings.HasPrefix(name, "x-huisclos-") ||
		strings.HasPrefix(name, "x-auth-request-") ||
		strings.HasPrefix(name, "x-ssl-client-") ||
		strings.HasPrefix(name, "ssl-client-") {
		return true
	}
	switch name {
	case "remote-user", "remote-groups", "remote-email", "remote-name",
		"x-remote-user", "x-forwarded-user", "x-forwarded-email",
		"x-forwarded-groups", "x-forwarded-client-cert", "x-client-cert",
		"x-original-url", "x-original-uri", "x-rewrite-url",
		"x-forwarded-uri", "x-forwarded-path", "x-forwarded-prefix",
		"x-http-method-override", "x-method-override", "x-http-method":
		return true
	default:
		return false
	}
}
