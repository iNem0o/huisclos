package portal

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/iNem0o/huisclos/internal/state"
)

// principal resolves the session of a portal request or answers 401.
func (s *Service) principal(w http.ResponseWriter, r *http.Request) (state.Principal, bool) {
	principal, err := s.Authorize(r.Context(), r, nil)
	switch {
	case err == nil:
		return principal, true
	case errors.Is(err, state.ErrNotFound):
		fail(w, http.StatusUnauthorized, "authentication_required", "Please sign in again.")
	default:
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
	}
	return state.Principal{}, false
}

func (s *Service) fresh(p state.Principal) bool {
	return time.Since(p.AuthTime) < s.freshness
}

func (s *Service) account(w http.ResponseWriter, r *http.Request) {
	if !readOnly(w, r) {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	credentials, err := s.store.ListCredentials(ctx, p.User.ID)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	others, err := s.store.CountOtherSessions(ctx, p.User.ID, p.Lineage)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		ID          string                 `json:"id"`
		Username    string                 `json:"username"`
		DisplayName string                 `json:"display_name"`
		AuthTime    time.Time              `json:"auth_time"`
		Fresh       bool                   `json:"fresh"`
		Credentials []state.CredentialInfo `json:"credentials"`
		// SecondMeansRequired tells an administrator holding a single
		// passkey to enroll an independent second one.
		SecondMeansRequired bool `json:"second_means_required"`
		// OtherSessions counts the user's sessions on other browsers or
		// devices, which revoke-others ends.
		OtherSessions int `json:"other_sessions"`
	}{p.User.ID, p.User.Username, p.User.DisplayName, p.AuthTime, s.fresh(p), credentials,
		slices.Contains(p.User.RoleIDs, state.AdminRoleID) && activeCount(credentials) < state.AdminMinimumPasskeys, others})
}

func activeCount(credentials []state.CredentialInfo) int {
	count := 0
	for _, c := range credentials {
		if c.State == "ACTIVE" {
			count++
		}
	}
	return count
}

// sessionMutation combines the CSRF contract with a valid session and, when
// required, a recent WebAuthn proof.
func (s *Service) sessionMutation(w http.ResponseWriter, r *http.Request, needFresh bool) ([]byte, state.Principal, bool) {
	body, ok := s.mutation(w, r)
	if !ok {
		return nil, state.Principal{}, false
	}
	p, ok := s.principal(w, r)
	if !ok {
		return nil, state.Principal{}, false
	}
	if needFresh && !s.fresh(p) {
		fail(w, http.StatusForbidden, "reauthentication_required", "Confirm with your passkey to continue.")
		return nil, state.Principal{}, false
	}
	return body, p, true
}

func (s *Service) reauthBegin(w http.ResponseWriter, r *http.Request) {
	body, p, ok := s.sessionMutation(w, r, false)
	if !ok {
		return
	}
	if strictDecode(body, &struct{}{}) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	user, stored, err := s.store.LoginCandidate(ctx, p.User.ID)
	if err != nil || len(stored) == 0 {
		fail(w, http.StatusUnauthorized, "authentication_required", "Please sign in again.")
		return
	}
	assertion, session, err := s.wa.BeginLogin(waUser{user: user, credentials: toWebAuthn(stored)},
		webauthn.WithUserVerification(protocol.VerificationRequired))
	s.startSessionCeremony(w, r, state.CeremonyReauth, p, assertion, session, err)
}

func (s *Service) startSessionCeremony(w http.ResponseWriter, r *http.Request, kind state.CeremonyKind, p state.Principal, options any, session *webauthn.SessionData, err error) {
	if err != nil {
		fail(w, http.StatusInternalServerError, "ceremony_failed", "The ceremony could not be started.")
		return
	}
	data, err := json.Marshal(session)
	if err != nil {
		fail(w, http.StatusInternalServerError, "ceremony_failed", "The ceremony could not be started.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	token, err := s.store.CreateCeremony(ctx, state.CeremonyInput{Kind: kind, UserID: p.User.ID, SessionHash: p.SessionHash, Data: data, TTL: CeremonyTTL})
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	ceremonyCookie(w, token, int(CeremonyTTL.Seconds()))
	writeJSON(w, http.StatusOK, options)
}

// loadSessionCeremony reads the ceremony cookie and checks it belongs to this
// session; it returns the WebAuthn session data.
func (s *Service) loadSessionCeremony(w http.ResponseWriter, r *http.Request, kind state.CeremonyKind, p state.Principal) (string, webauthn.SessionData, bool) {
	token := cookieValue(r, CeremonyCookie)
	ceremonyCookie(w, "", -1)
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	ceremony, err := s.store.LoadCeremony(ctx, token, kind)
	var session webauthn.SessionData
	if err != nil || ceremony.SessionHash != p.SessionHash || json.Unmarshal(ceremony.Data, &session) != nil {
		_ = s.store.DiscardCeremony(ctx, token)
		fail(w, http.StatusBadRequest, "ceremony_invalid", "The ceremony expired or was started in another browser.")
		return "", webauthn.SessionData{}, false
	}
	return token, session, true
}

func (s *Service) reauthFinish(w http.ResponseWriter, r *http.Request) {
	body, p, ok := s.sessionMutation(w, r, false)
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
	token, session, ok := s.loadSessionCeremony(w, r, state.CeremonyReauth, p)
	if !ok {
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	reject := func() {
		_ = s.store.DiscardCeremony(ctx, token)
		fail(w, http.StatusUnauthorized, "authentication_failed", "The confirmation could not be verified.")
	}
	user, stored, err := s.store.LoginCandidate(ctx, p.User.ID)
	if err != nil {
		reject()
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(input.Credential)
	if err != nil {
		reject()
		return
	}
	credential, err := s.wa.ValidateLogin(waUser{user: user, credentials: toWebAuthn(stored)}, session, parsed)
	signed := parsed.Response.AuthenticatorData.Flags
	if err != nil || credential == nil || !signed.HasUserPresent() || !signed.HasUserVerified() {
		reject()
		return
	}
	if err := s.store.CompleteReauth(ctx, token, p.SessionHash, state.LoginProof{UserID: user.ID, CredentialID: credential.ID,
		SignCount: parsed.Response.AuthenticatorData.Counter}); err != nil {
		reject()
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Fresh bool `json:"fresh"`
	}{Fresh: true})
}

func (s *Service) keyBegin(w http.ResponseWriter, r *http.Request) {
	body, p, ok := s.sessionMutation(w, r, true)
	if !ok {
		return
	}
	if strictDecode(body, &struct{}{}) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	existing, err := s.store.ActiveCredentialIDs(ctx, p.User.ID)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	creation, session, err := s.wa.BeginRegistration(waUser{user: p.User}, webauthn.WithExclusions(descriptors(existing)))
	s.startSessionCeremony(w, r, state.CeremonyAddKey, p, creation, session, err)
}

func (s *Service) keyFinish(w http.ResponseWriter, r *http.Request) {
	body, p, ok := s.sessionMutation(w, r, true)
	if !ok {
		return
	}
	var input struct {
		Credential json.RawMessage `json:"credential"`
		Name       string          `json:"name"`
	}
	name, nameOK := "", false
	if strictDecode(body, &input) == nil {
		name, nameOK = credentialName(input.Name)
	}
	if !nameOK || len(input.Credential) == 0 {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	token, session, ok := s.loadSessionCeremony(w, r, state.CeremonyAddKey, p)
	if !ok {
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	reject := func(status int, code, message string) {
		_ = s.store.DiscardCeremony(ctx, token)
		fail(w, status, code, message)
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(input.Credential)
	if err != nil {
		reject(http.StatusBadRequest, "verification_failed", "The passkey could not be verified.")
		return
	}
	verified, err := s.wa.CreateCredential(waUser{user: p.User}, session, parsed)
	if err != nil {
		reject(http.StatusBadRequest, "verification_failed", "The passkey could not be verified.")
		return
	}
	credential, err := verifiedCredential(verified, name)
	if err != nil {
		reject(http.StatusBadRequest, "verification_failed", "The passkey could not be verified.")
		return
	}
	switch err := s.store.AddCredential(ctx, token, p.SessionHash, credential); {
	case err == nil:
		writeJSON(w, http.StatusOK, struct {
			Added bool `json:"added"`
		}{Added: true})
	case errors.Is(err, state.ErrConflict):
		reject(http.StatusConflict, "credential_exists", "This passkey is already registered.")
	default:
		reject(http.StatusBadRequest, "ceremony_invalid", "The ceremony expired or was already completed.")
	}
}

func (s *Service) keyRevoke(w http.ResponseWriter, r *http.Request) {
	body, p, ok := s.sessionMutation(w, r, true)
	if !ok {
		return
	}
	var input struct {
		CredentialID string `json:"credential_id"`
	}
	if strictDecode(body, &input) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	id, err := state.DecodeCredentialID(input.CredentialID)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid_request", "The passkey identifier is invalid.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	switch err := s.store.RevokeCredential(ctx, webActor, p.User.ID, id, true); {
	case err == nil:
		writeJSON(w, http.StatusOK, struct {
			Revoked bool `json:"revoked"`
		}{Revoked: true})
	case errors.Is(err, state.ErrLastCredential):
		fail(w, http.StatusConflict, "last_credential", "Add another passkey before removing your last one.")
	case errors.Is(err, state.ErrAdminSecondMeans):
		fail(w, http.StatusConflict, "admin_second_means", "Administrators keep two independent passkeys: add the replacement first.")
	case errors.Is(err, state.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found", "This passkey does not exist.")
	default:
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
	}
}

// revokeOtherSessions signs the user out everywhere but here (lost or shared
// device). A fresh WebAuthn proof is required: a stolen session cookie alone
// cannot evict the legitimate owner.
func (s *Service) revokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	body, p, ok := s.sessionMutation(w, r, true)
	if !ok {
		return
	}
	if strictDecode(body, &struct{}{}) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	closed, err := s.store.RevokeOtherSessions(ctx, p.User.ID, p.Lineage)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Closed int `json:"closed"`
	}{Closed: closed})
}
