// Package access contains the transport-independent authorization boundary.
//
// Stage 0 deliberately has no identity provider. A public route is not an
// authenticated route: only explicitly configured, exact GET/HEAD paths pass.
// Everything else remains closed until the identity/session milestones exist.
package access

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Decision describes the only decisions currently implemented. Its zero value
// denies access, so an omitted decision cannot grant a request.
type Decision uint8

const (
	AuthenticationRequired Decision = iota
	PublicAllowed
	MalformedRequest
	Unavailable
)

// StatusCode returns an HTTP status for a decision. Unknown values fail closed.
func (d Decision) StatusCode() int {
	switch d {
	case PublicAllowed:
		return http.StatusOK
	case AuthenticationRequired:
		return http.StatusUnauthorized
	case MalformedRequest:
		return http.StatusBadRequest
	default:
		return http.StatusServiceUnavailable
	}
}

// Policy is immutable once created and safe for concurrent request evaluation.
type Policy struct {
	publicPaths map[string]struct{}
}

// NewPolicy validates and copies publicPaths. No patterns, normalization, query
// strings, placeholders or prefix matching are accepted. An empty list denies
// every request. Trailing slashes are distinct and may be declared explicitly.
func NewPolicy(publicPaths []string) (*Policy, error) {
	paths := make(map[string]struct{}, len(publicPaths))
	for _, p := range publicPaths {
		if !canonicalPath(p) {
			return nil, fmt.Errorf("public path %q must be an absolute canonical ASCII path without escapes, query, fragment or dot segments", p)
		}
		if _, exists := paths[p]; exists {
			return nil, fmt.Errorf("public path %q is declared more than once", p)
		}
		paths[p] = struct{}{}
	}
	return &Policy{publicPaths: paths}, nil
}

// Evaluate never reads identity from client headers. URL.Path is already
// decoded by net/http: we neither decode it again nor clean it into an allowed
// route. Ambiguous encodings and absolute-form requests fail closed.
func (p *Policy) Evaluate(method string, u *url.URL) Decision {
	if p == nil {
		return Unavailable
	}
	if u == nil || u.RawPath != "" || u.Opaque != "" || u.Scheme != "" || u.Host != "" || u.Fragment != "" || u.RawFragment != "" || !canonicalPath(u.Path) {
		return MalformedRequest
	}
	if method != http.MethodGet && method != http.MethodHead {
		return AuthenticationRequired
	}
	if _, exists := p.publicPaths[u.Path]; exists {
		return PublicAllowed
	}
	return AuthenticationRequired
}

// canonicalPath restricts stage-0 routes to URI unreserved characters and '/'.
// This is intentionally conservative until route canonicalization is qualified
// against the actual upstream frameworks. Query strings are not part of paths.
func canonicalPath(p string) bool {
	if p == "" || p[0] != '/' || strings.Contains(p, "//") {
		return false
	}
	for _, c := range p {
		if c != '/' && c != '-' && c != '_' && c != '.' && c != '~' &&
			!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
			!(c >= '0' && c <= '9') {
			return false
		}
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}
