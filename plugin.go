// Package accessguard provides the Caddy access_guard HTTP handler.
//
// The HTTP handler remains fail-closed until WebAuthn and sessions exist.
// The separate access_control app owns SQLite, RBAC and local administration;
// those resources do not manufacture a browser identity. Explicitly public
// GET/HEAD endpoints may pass; every protected request is rejected.
package accessguard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/iNem0o/huisclos/internal/access"
	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/portal"
	"github.com/iNem0o/huisclos/internal/state"
)

// Identity headers produced by the proxy after authentication. Incoming
// copies are always stripped (access.StripUntrustedProxyHeaders).
const (
	UserIDHeader       = "X-Huisclos-User-Id"
	UsernameHeader     = "X-Huisclos-Username"
	AuthMethodHeader   = "X-Huisclos-Auth-Method"
	CredentialIDHeader = "X-Huisclos-Credential-Id"
	// TokenHeader carries a machine token. It is deliberately outside the
	// stripped X-Huisclos-* identity namespace and removed before proxying,
	// so the application keeps its own Authorization header.
	TokenHeader = "Huisclos-Token"

	gitlabTokenHeader     = "X-Gitlab-Token"
	githubSignatureHeader = "X-Hub-Signature-256"
	// MaxWebhookBody bounds the exact body read to verify a signature; larger
	// deliveries are rejected rather than partially verified.
	MaxWebhookBody = 1 << 20
)

// stripTokenHeader removes every spelling of the token header.
func stripTokenHeader(r *http.Request) {
	for name := range r.Header {
		if strings.EqualFold(name, TokenHeader) {
			delete(r.Header, name)
		}
	}
}

func tokenValues(r *http.Request) []string {
	var values []string
	for name, list := range r.Header {
		if strings.EqualFold(name, TokenHeader) {
			values = append(values, list...)
		}
	}
	return values
}

func init() {
	caddy.RegisterModule(Middleware{})
	httpcaddyfile.RegisterHandlerDirective("access_guard", parseCaddyfile)
	// Require an explicit route block (or an operator's explicit order setting).
	// A guessed global order can silently leave an earlier responder unguarded.
}

// Middleware is a fail-closed request boundary. PublicPaths is a list of exact
// paths accessible without an identity, only with GET or HEAD. Empty means deny
// all. It must be placed before every protected responder, including proxies.
type Middleware struct {
	PublicPaths []string `json:"public_paths,omitempty"`
	// Permission is the exact triple a session must hold for every protected
	// request of this route. Without it, protected requests stay denied.
	Permission *state.Permission `json:"permission,omitempty"`
	// AcceptTokens allows machine tokens (Huisclos-Token) on this route. A
	// token presented to a route that does not accept them is refused.
	AcceptTokens bool `json:"accept_tokens,omitempty"`
	// AcceptClientCerts allows registered client certificates whose chain the
	// TLS layer verified (client_auth verify_if_given/require_and_verify).
	AcceptClientCerts bool `json:"accept_client_certs,omitempty"`
	// AcceptWebhooks allows registered webhook identities (X-Gitlab-Token or
	// X-Hub-Signature-256 over the exact body) on this route.
	AcceptWebhooks bool `json:"accept_webhooks,omitempty"`

	policy  *access.Policy
	control *App // nil when no access_control app is configured
}

// CaddyModule returns the module's registry metadata.
func (Middleware) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.access_guard",
		New: func() caddy.Module { return new(Middleware) },
	}
}

// Provision creates only immutable, instance-local policy. It does not perform
// database migrations, open resources, launch workers, or mutate global state.
// Caddy may provision a new instance while the old configuration is still live.
func (m *Middleware) Provision(ctx caddy.Context) error {
	m.policy, m.control = nil, nil
	policy, err := access.NewPolicy(m.PublicPaths)
	if err != nil {
		return err
	}
	app, err := ctx.AppIfConfigured("access_control")
	switch {
	case errors.Is(err, caddy.ErrNotConfigured):
	case err != nil:
		return err
	default:
		control, ok := app.(*App)
		if !ok {
			return errors.New("access_control app has an unexpected type")
		}
		m.control = control
	}
	m.policy = policy
	return nil
}

// Validate is read-only and validates JSON as well as Caddyfile configurations.
func (m *Middleware) Validate() error {
	if _, err := access.NewPolicy(m.PublicPaths); err != nil {
		return err
	}
	if (m.AcceptTokens || m.AcceptClientCerts || m.AcceptWebhooks) && m.Permission == nil {
		return errors.New("access_guard accept_tokens, accept_client_certs and accept_webhooks require a permission")
	}
	if m.Permission != nil && !state.ValidPermission(*m.Permission) {
		return errors.New("access_guard permission must be an exact service/action/resource triple without wildcards")
	}
	return nil
}

// ServeHTTP does not wrap ResponseWriter, consume request bodies, or manufacture
// an identity. The original writer and request reach next only on an allow.
func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// Stage 0 exposes only body-free public reads. In particular, do not forward
	// trailers that could be populated after the initial identity-header scrub.
	hasPayload := r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.Header.Get("Trailer") != ""
	access.StripUntrustedProxyHeaders(r)
	decision := m.policy.Evaluate(r.Method, r.URL)
	// The reserved portal prefix belongs to the proxy: it is answered here and
	// never reaches an upstream, even when authentication is unavailable.
	if decision != access.MalformedRequest && strings.HasPrefix(r.URL.Path, identity.PortalPrefix) {
		if service := m.control.portalService(); service != nil {
			service.ServeHTTP(w, r)
		} else {
			portal.Unavailable(w)
		}
		return nil
	}
	switch decision {
	case access.PublicAllowed:
		if hasPayload {
			deny(w, http.StatusBadRequest, "public requests must not contain a body or trailers")
			return nil
		}
		portal.StripPortalCookies(r)
		stripTokenHeader(r)
		return next.ServeHTTP(w, r)
	case access.MalformedRequest:
		deny(w, http.StatusBadRequest, "invalid request path")
	case access.AuthenticationRequired:
		return m.authenticated(w, r, next)
	default:
		deny(w, http.StatusServiceUnavailable, "access service unavailable")
	}
	return nil
}

// authenticated forwards a protected request only for a valid session holding
// the route permission; the identity headers are produced here, never copied.
func (m *Middleware) authenticated(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if m.Permission == nil {
		deny(w, http.StatusUnauthorized, "authentication required")
		return nil
	}
	tokens := tokenValues(r)
	presentedCert := m.AcceptClientCerts && r.TLS != nil && len(r.TLS.PeerCertificates) > 0
	webhook := m.AcceptWebhooks && (len(r.Header.Values(gitlabTokenHeader)) > 0 || len(r.Header.Values(githubSignatureHeader)) > 0)
	if (presentedCert && len(tokens) > 0) || (webhook && (presentedCert || len(tokens) > 0)) {
		deny(w, http.StatusBadRequest, "ambiguous machine credential")
		return nil
	}
	if webhook {
		return m.webhookAuthenticated(w, r, next)
	}
	if presentedCert {
		return m.certificateAuthenticated(w, r, next)
	}
	if len(tokens) > 0 {
		// A presented machine credential is evaluated alone: never a fallback
		// to the browser session, even when the token is invalid.
		return m.tokenAuthenticated(w, r, next, tokens)
	}
	service := m.control.portalService()
	if service == nil {
		deny(w, http.StatusServiceUnavailable, "access service unavailable")
		return nil
	}
	principal, err := service.Authorize(r.Context(), r, m.Permission)
	switch {
	case errors.Is(err, state.ErrNotFound):
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.Contains(r.Header.Get("Accept"), "text/html") {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, identity.LoginPath, http.StatusSeeOther)
			return nil
		}
		deny(w, http.StatusUnauthorized, "authentication required")
		return nil
	case errors.Is(err, state.ErrForbidden):
		deny(w, http.StatusForbidden, "access denied")
		return nil
	case err != nil:
		deny(w, http.StatusServiceUnavailable, "access service unavailable")
		return nil
	}
	// Token renewal happens before the cookies are stripped; open
	// flows are re-authorized against the session lineage, not a token value.
	service.RenewIfDue(r.Context(), w, r)
	permission, lineage := *m.Permission, principal.Lineage
	portal.StripPortalCookies(r)
	r.Header.Set(UserIDHeader, principal.User.ID)
	r.Header.Set(UsernameHeader, principal.User.Username)
	r.Header.Set(AuthMethodHeader, "session")
	return m.forward(w, r, next, func(ctx context.Context) error {
		_, err := service.AuthorizeLineage(ctx, lineage, &permission)
		return err
	})
}

// forward passes an authenticated request downstream under a context that is
// cancelled as soon as a re-authorization with the same credential fails.
// Open WebSocket tunnels and streamed responses close with it.
func (m *Middleware) forward(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler, check flowCheck) error {
	registry := m.control.flowRegistry()
	if registry == nil {
		deny(w, http.StatusServiceUnavailable, "access service unavailable")
		return nil
	}
	ctx, release := registry.track(r.Context(), check)
	defer release()
	return next.ServeHTTP(w, r.WithContext(ctx))
}

// certificateAuthenticated trusts only a chain verified by the TLS layer and a
// leaf explicitly registered to an active credential; CN, email or forwarded
// certificate headers are never evidence.
func (m *Middleware) certificateAuthenticated(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if len(r.TLS.VerifiedChains) == 0 {
		deny(w, http.StatusUnauthorized, "unverified client certificate")
		return nil
	}
	store := m.control.stateStore()
	if store == nil {
		deny(w, http.StatusServiceUnavailable, "access service unavailable")
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	principal, err := store.AuthorizeCertificate(ctx, r.TLS.PeerCertificates[0].Raw, *m.Permission)
	switch {
	case errors.Is(err, state.ErrNotFound):
		deny(w, http.StatusUnauthorized, "unregistered client certificate")
		return nil
	case errors.Is(err, state.ErrForbidden):
		deny(w, http.StatusForbidden, "access denied")
		return nil
	case err != nil:
		deny(w, http.StatusServiceUnavailable, "access service unavailable")
		return nil
	}
	portal.StripPortalCookies(r)
	r.Header.Set(UserIDHeader, principal.User.ID)
	r.Header.Set(UsernameHeader, principal.User.Username)
	r.Header.Set(AuthMethodHeader, "mtls")
	r.Header.Set(CredentialIDHeader, principal.CertificateID)
	leaf, permission := r.TLS.PeerCertificates[0].Raw, *m.Permission
	return m.forward(w, r, next, func(ctx context.Context) error {
		_, err := store.AuthorizeCertificate(ctx, leaf, permission)
		return err
	})
}

// webhookAuthenticated verifies a provider's own proof on the exact received
// bytes, then restores those bytes for the upstream (no re-serialization).
func (m *Middleware) webhookAuthenticated(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	tokens, signatures := r.Header.Values(gitlabTokenHeader), r.Header.Values(githubSignatureHeader)
	if len(tokens)+len(signatures) != 1 {
		deny(w, http.StatusBadRequest, "ambiguous webhook credential")
		return nil
	}
	if r.ContentLength > MaxWebhookBody {
		deny(w, http.StatusRequestEntityTooLarge, "webhook body too large")
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxWebhookBody+1))
	if err != nil {
		deny(w, http.StatusBadRequest, "webhook body unavailable")
		return nil
	}
	if len(body) > MaxWebhookBody {
		deny(w, http.StatusRequestEntityTooLarge, "webhook body too large")
		return nil
	}
	store := m.control.stateStore()
	if store == nil {
		deny(w, http.StatusServiceUnavailable, "access service unavailable")
		return nil
	}
	delivery := state.WebhookDelivery{Method: r.Method, Path: r.URL.Path, Body: body}
	if len(tokens) == 1 {
		delivery.Token = tokens[0]
	} else {
		delivery.Signature = signatures[0]
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	principal, err := store.AuthorizeWebhook(ctx, m.control.webhookSealer(), delivery, *m.Permission)
	switch {
	case errors.Is(err, state.ErrNotFound):
		deny(w, http.StatusUnauthorized, "invalid webhook credential")
		return nil
	case errors.Is(err, state.ErrForbidden):
		deny(w, http.StatusForbidden, "access denied")
		return nil
	case err != nil:
		deny(w, http.StatusServiceUnavailable, "access service unavailable")
		return nil
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Del(gitlabTokenHeader) // a bearer secret; the HMAC signature is kept for the application
	portal.StripPortalCookies(r)
	r.Header.Set(UserIDHeader, principal.User.ID)
	r.Header.Set(UsernameHeader, principal.User.Username)
	r.Header.Set(AuthMethodHeader, "webhook")
	r.Header.Set(CredentialIDHeader, principal.WebhookID)
	return next.ServeHTTP(w, r)
}

func (m *Middleware) tokenAuthenticated(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler, tokens []string) error {
	if !m.AcceptTokens {
		deny(w, http.StatusUnauthorized, "machine tokens are not accepted on this route")
		return nil
	}
	if len(tokens) != 1 {
		deny(w, http.StatusBadRequest, "ambiguous machine credential")
		return nil
	}
	store := m.control.stateStore()
	if store == nil {
		deny(w, http.StatusServiceUnavailable, "access service unavailable")
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	principal, err := store.AuthorizeToken(ctx, tokens[0], *m.Permission)
	switch {
	case errors.Is(err, state.ErrNotFound):
		deny(w, http.StatusUnauthorized, "invalid machine credential")
		return nil
	case errors.Is(err, state.ErrForbidden):
		deny(w, http.StatusForbidden, "access denied")
		return nil
	case err != nil:
		deny(w, http.StatusServiceUnavailable, "access service unavailable")
		return nil
	}
	stripTokenHeader(r)
	portal.StripPortalCookies(r)
	r.Header.Set(UserIDHeader, principal.User.ID)
	r.Header.Set(UsernameHeader, principal.User.Username)
	r.Header.Set(AuthMethodHeader, "token")
	r.Header.Set(CredentialIDHeader, principal.TokenID)
	token, permission := tokens[0], *m.Permission
	return m.forward(w, r, next, func(ctx context.Context) error {
		_, err := store.AuthorizeToken(ctx, token, permission)
		return err
	})
}

func deny(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, message, status)
}

var (
	_ caddy.Module                = (*Middleware)(nil)
	_ caddy.Provisioner           = (*Middleware)(nil)
	_ caddy.Validator             = (*Middleware)(nil)
	_ caddyhttp.MiddlewareHandler = (*Middleware)(nil)
)
