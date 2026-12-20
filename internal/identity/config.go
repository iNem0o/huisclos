// Package identity holds the transport-independent WebAuthn relying party
// configuration and portal rules. Nothing here is derived from a
// request Host header: every origin is declared and validated up front.
package identity

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// PortalPrefix is the reserved path served by access_guard itself.
	PortalPrefix = "/_huisclos/"
	// EnrollPath receives the invitation secret in the URL fragment only, so it
	// never reaches Caddy, Coraza or HTTP logs (SPECIFICATION, enrôlement).
	EnrollPath = PortalPrefix + "enroll"
	// LoginPath is where unauthenticated page navigations are redirected.
	LoginPath = PortalPrefix + "login"
	// DevicePath receives a device-link token (QR code) in its URL fragment to
	// add a passkey stored on that device to an existing account.
	DevicePath = PortalPrefix + "device"
	// ConnectPath approves a native client (desktop application): its CSR,
	// loopback port and PKCE challenge arrive in the URL fragment.
	ConnectPath = PortalPrefix + "connect"
	// AccountPath lists and manages the signed-in user's passkeys.
	AccountPath = PortalPrefix + "account"

	DefaultInvitationTTL = 24 * time.Hour
	MinInvitationTTL     = 5 * time.Minute
	MaxInvitationTTL     = 7 * 24 * time.Hour
	maxOrigins           = 16
)

var ErrConfig = errors.New("invalid relying party configuration")

var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// RelyingParty is immutable once validated. Origins are compared exactly.
type RelyingParty struct {
	ID            string
	DisplayName   string
	Origins       []string
	InvitationTTL time.Duration
}

// Configured reports whether a relying party was declared at all. An empty
// configuration keeps every authentication endpoint closed (503), never open.
func (rp RelyingParty) Configured() bool {
	return rp.ID != "" || rp.DisplayName != "" || len(rp.Origins) != 0 || rp.InvitationTTL != 0
}

// Normalized returns a validated copy with defaults applied.
func (rp RelyingParty) Normalized() (RelyingParty, error) {
	if !validHostname(rp.ID) {
		return RelyingParty{}, ErrConfig
	}
	if rp.DisplayName == "" || utf8.RuneCountInString(rp.DisplayName) > 64 || !utf8.ValidString(rp.DisplayName) {
		return RelyingParty{}, ErrConfig
	}
	for _, c := range rp.DisplayName {
		if unicode.IsControl(c) {
			return RelyingParty{}, ErrConfig
		}
	}
	if len(rp.Origins) == 0 || len(rp.Origins) > maxOrigins {
		return RelyingParty{}, ErrConfig
	}
	seen := make(map[string]bool, len(rp.Origins))
	origins := make([]string, 0, len(rp.Origins))
	for _, origin := range rp.Origins {
		if seen[origin] || !validOrigin(origin, rp.ID) {
			return RelyingParty{}, ErrConfig
		}
		seen[origin] = true
		origins = append(origins, origin)
	}
	ttl := rp.InvitationTTL
	if ttl == 0 {
		ttl = DefaultInvitationTTL
	}
	if ttl < MinInvitationTTL || ttl > MaxInvitationTTL {
		return RelyingParty{}, ErrConfig
	}
	return RelyingParty{ID: rp.ID, DisplayName: rp.DisplayName, Origins: origins, InvitationTTL: ttl}, nil
}

// AllowsOrigin is an exact comparison against the declared origins.
func (rp RelyingParty) AllowsOrigin(origin string) bool {
	for _, allowed := range rp.Origins {
		if origin == allowed {
			return true
		}
	}
	return false
}

// EnrollmentLink places the secret in the fragment of the first origin.
func (rp RelyingParty) EnrollmentLink(secret string) string {
	return rp.Origins[0] + EnrollPath + "#" + secret
}

// Key is a comparable fingerprint used to refuse a hot reload that would
// change the relying party of a live shared runtime.
func (rp RelyingParty) Key() string {
	return strings.Join(append([]string{rp.ID, rp.DisplayName, rp.InvitationTTL.String()}, rp.Origins...), "\n")
}

func validHostname(host string) bool {
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

// validOrigin accepts exactly scheme://host[:port]. HTTPS is mandatory except
// for http://localhost, reserved to local tests. The host must be the RP ID or
// one of its subdomains, as WebAuthn requires.
func validOrigin(origin, rpID string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" ||
		u.Opaque != "" || u.ForceQuery || origin != u.Scheme+"://"+u.Host {
		return false
	}
	host := u.Hostname()
	if port := u.Port(); port != "" && (strings.HasPrefix(port, "0") || len(port) > 5) {
		return false
	}
	switch u.Scheme {
	case "https":
	case "http":
		if host != "localhost" {
			return false
		}
	default:
		return false
	}
	if !validHostname(host) {
		return false
	}
	return host == rpID || strings.HasSuffix(host, "."+rpID)
}
