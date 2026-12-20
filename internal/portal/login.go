package portal

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/iNem0o/huisclos/internal/state"
)

// policy defines the session lifetime; it is not configurable yet.
var policy = state.DefaultSessionPolicy

func toWebAuthn(stored []state.StoredCredential) []webauthn.Credential {
	list := make([]webauthn.Credential, 0, len(stored))
	for _, c := range stored {
		transports := make([]protocol.AuthenticatorTransport, 0, len(c.Transports))
		for _, transport := range c.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(transport))
		}
		list = append(list, webauthn.Credential{
			ID: c.ID, PublicKey: c.PublicKey, AttestationType: c.AttestationType, Transport: transports,
			// Every stored credential was registered with UV required.
			Flags:         webauthn.CredentialFlags{UserPresent: true, UserVerified: true, BackupEligible: c.BackupEligible, BackupState: c.BackupState},
			Authenticator: webauthn.Authenticator{AAGUID: c.AAGUID, SignCount: c.SignCount},
		})
	}
	return list
}

func sessionCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: token, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (s *Service) loginBegin(w http.ResponseWriter, r *http.Request) {
	body, ok := s.mutation(w, r)
	if !ok || s.limited(w, r, s.ceremonyLimiter) {
		return
	}
	if strictDecode(body, &struct{}{}) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	assertion, session, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		fail(w, http.StatusInternalServerError, "ceremony_failed", "The sign-in could not be started.")
		return
	}
	data, err := json.Marshal(session)
	if err != nil {
		fail(w, http.StatusInternalServerError, "ceremony_failed", "The sign-in could not be started.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	token, err := s.store.CreateCeremony(ctx, state.CeremonyInput{Kind: state.CeremonyLogin, Data: data, TTL: CeremonyTTL})
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	ceremonyCookie(w, token, int(CeremonyTTL.Seconds()))
	writeJSON(w, http.StatusOK, assertion)
}

func (s *Service) loginFinish(w http.ResponseWriter, r *http.Request) {
	body, ok := s.mutation(w, r)
	if !ok {
		return
	}
	var input struct {
		Credential json.RawMessage `json:"credential"`
	}
	if strictDecode(body, &input) != nil || len(input.Credential) == 0 {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	token := cookieValue(r, CeremonyCookie)
	ceremonyCookie(w, "", -1)
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	ceremony, err := s.store.LoadCeremony(ctx, token, state.CeremonyLogin)
	if err != nil {
		fail(w, http.StatusBadRequest, "ceremony_invalid", "The sign-in expired or was started in another browser.")
		return
	}
	// One generic failure for every reason: no account, state or key oracle.
	reject := func() {
		_ = s.store.DiscardCeremony(ctx, token)
		fail(w, http.StatusUnauthorized, "authentication_failed", "The sign-in could not be verified.")
	}
	var session webauthn.SessionData
	if json.Unmarshal(ceremony.Data, &session) != nil {
		reject()
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(input.Credential)
	if err != nil {
		reject()
		return
	}
	var account state.User
	handler := func(_, userHandle []byte) (webauthn.User, error) {
		user, credentials, err := s.store.LoginCandidate(ctx, string(userHandle))
		if err != nil {
			return nil, err
		}
		account = user
		return waUser{user: user, credentials: toWebAuthn(credentials)}, nil
	}
	_, credential, err := s.wa.ValidatePasskeyLogin(handler, session, parsed)
	// Re-check the flags SIGNED in this assertion: the returned credential's
	// UserVerified is the stored record's latch (§7.2), not this ceremony's.
	signed := parsed.Response.AuthenticatorData.Flags
	if err != nil || credential == nil || !signed.HasUserPresent() || !signed.HasUserVerified() {
		reject()
		return
	}
	sessionToken, _, err := s.store.CompleteLogin(ctx, token, state.LoginProof{
		UserID: account.ID, CredentialID: credential.ID,
		SignCount:   parsed.Response.AuthenticatorData.Counter,
		BackupState: credential.Flags.BackupState,
	}, policy)
	if err != nil {
		// The failed transaction rolled back its consumption: destroy the
		// ceremony explicitly so its challenge can never be presented again.
		_ = s.store.DiscardCeremony(ctx, token)
		if errors.Is(err, state.ErrNotFound) {
			fail(w, http.StatusUnauthorized, "authentication_failed", "The sign-in could not be verified.")
			return
		}
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	sessionCookie(w, sessionToken, int(policy.Absolute.Seconds()))
	writeJSON(w, http.StatusOK, struct {
		Authenticated bool `json:"authenticated"`
	}{Authenticated: true})
}

func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	body, ok := s.mutation(w, r)
	if !ok {
		return
	}
	if strictDecode(body, &struct{}{}) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	if err := s.store.RevokeSession(ctx, cookieValue(r, SessionCookie)); err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	sessionCookie(w, "", -1)
	writeJSON(w, http.StatusOK, struct {
		Authenticated bool `json:"authenticated"`
	}{})
}

// Authorize resolves the session cookie of a proxied request. It returns
// state.ErrNotFound when unauthenticated, state.ErrForbidden when the session
// lacks the permission, and other errors when the state is unavailable.
func (s *Service) Authorize(ctx context.Context, r *http.Request, permission *state.Permission) (state.Principal, error) {
	token := cookieValue(r, SessionCookie)
	if token == "" {
		return state.Principal{}, state.ErrNotFound
	}
	ctx, cancel := operationContext(ctx)
	defer cancel()
	return s.store.AuthorizeSession(ctx, token, permission, policy)
}

// RenewIfDue rotates an authorized session token older than
// state.SessionRenewal and sets the new cookie on the response. The
// request is already authorized: a failed renewal never denies it, the
// current token simply stays in use.
func (s *Service) RenewIfDue(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	token := cookieValue(r, SessionCookie)
	if token == "" {
		return
	}
	ctx, cancel := operationContext(ctx)
	defer cancel()
	renewed, expires, err := s.store.RenewSession(ctx, token)
	if err != nil || renewed == "" {
		return
	}
	if remaining := int(time.Until(expires) / time.Second); remaining > 0 {
		sessionCookie(w, renewed, remaining)
	}
}

// AuthorizeLineage re-authorizes an open flow against its session lineage.
func (s *Service) AuthorizeLineage(ctx context.Context, lineage string, permission *state.Permission) (state.Principal, error) {
	ctx, cancel := operationContext(ctx)
	defer cancel()
	return s.store.AuthorizeLineage(ctx, lineage, permission, policy)
}

// StripPortalCookies removes every huisclos cookie before a request is
// forwarded: session and ceremony secrets never reach an application.
func StripPortalCookies(r *http.Request) {
	values := r.Header.Values("Cookie")
	if len(values) == 0 {
		return
	}
	var kept []string
	for _, value := range values {
		for _, part := range strings.Split(value, ";") {
			name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			if name == "" || strings.HasPrefix(strings.ToLower(name), "__host-huisclos-") {
				continue
			}
			kept = append(kept, strings.TrimSpace(part))
		}
	}
	r.Header.Del("Cookie")
	if len(kept) > 0 {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}
