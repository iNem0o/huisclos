package portal

import (
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/iNem0o/huisclos/internal/clientca"
	"github.com/iNem0o/huisclos/internal/state"
)

var webActor = state.Actor{UID: state.WebActorUID}

func (s *Service) tokens(w http.ResponseWriter, r *http.Request) {
	if !readOnly(w, r) {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	items, err := s.store.ListTokens(ctx, p.User.ID)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Items []state.TokenInfo `json:"items"`
	}{Items: items})
}

func tokenFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, state.ErrInvalid):
		fail(w, http.StatusBadRequest, "invalid_request", "The token request is invalid.")
	case errors.Is(err, state.ErrForbidden):
		fail(w, http.StatusForbidden, "scope_exceeds_rights", "You can only delegate permissions you currently hold.")
	case errors.Is(err, state.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found", "This token does not exist.")
	default:
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
	}
}

func (s *Service) tokenCreate(w http.ResponseWriter, r *http.Request) {
	body, p, ok := s.sessionMutation(w, r, true)
	if !ok {
		return
	}
	var input struct {
		Name     string             `json:"name"`
		Audience string             `json:"audience"`
		Scope    []state.Permission `json:"scope"`
		TTLDays  int                `json:"ttl_days"`
	}
	if strictDecode(body, &input) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	ttl := state.DefaultTokenTTL
	if input.TTLDays != 0 {
		ttl = time.Duration(input.TTLDays) * 24 * time.Hour
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	info, secret, err := s.store.CreateToken(ctx, webActor, p.User.ID, state.TokenInput{Name: input.Name, Audience: input.Audience, Scope: input.Scope, TTL: ttl})
	if err != nil {
		tokenFailure(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Token  state.TokenInfo `json:"token"`
		Secret string          `json:"secret"`
	}{info, secret})
}

func (s *Service) tokenChange(w http.ResponseWriter, r *http.Request, rotate bool) {
	body, p, ok := s.sessionMutation(w, r, true)
	if !ok {
		return
	}
	var input struct {
		ID           string `json:"id"`
		GraceSeconds int64  `json:"grace_seconds"`
	}
	if strictDecode(body, &input) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	if !rotate {
		if input.GraceSeconds != 0 {
			fail(w, http.StatusBadRequest, "invalid_request", "Revocation takes no grace period.")
			return
		}
		if err := s.store.RevokeToken(ctx, webActor, p.User.ID, input.ID); err != nil {
			tokenFailure(w, err)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Revoked bool `json:"revoked"`
		}{true})
		return
	}
	info, secret, err := s.store.RotateToken(ctx, webActor, p.User.ID, input.ID, time.Duration(input.GraceSeconds)*time.Second)
	if err != nil {
		tokenFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Token  state.TokenInfo `json:"token"`
		Secret string          `json:"secret"`
	}{info, secret})
}

// machines lists the signed-in user's client certificates and webhooks.
func (s *Service) machines(w http.ResponseWriter, r *http.Request) {
	if !readOnly(w, r) {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	certificates, err := s.store.ListCertificates(ctx, p.User.ID)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	webhooks, err := s.store.ListWebhooks(ctx, p.User.ID)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Certificates []state.CertificateInfo `json:"certificates"`
		Webhooks     []state.WebhookInfo     `json:"webhooks"`
	}{certificates, webhooks})
}

// machineRevoke revokes one of the user's certificates or webhooks.
func (s *Service) machineRevoke(w http.ResponseWriter, r *http.Request) {
	body, p, ok := s.sessionMutation(w, r, true)
	if !ok {
		return
	}
	var input struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	}
	if strictDecode(body, &input) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	var err error
	switch input.Kind {
	case "certificate":
		err = s.store.RevokeCertificate(ctx, webActor, p.User.ID, input.ID)
	case "webhook":
		err = s.store.RevokeWebhook(ctx, webActor, p.User.ID, input.ID)
	default:
		err = state.ErrInvalid
	}
	if err != nil {
		tokenFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Revoked bool `json:"revoked"`
	}{true})
}

// certificateIssue signs a client certificate for the user's own CSR and
// registers it within their current rights. The private key never
// leaves the client; only the public certificate and its chain come back.
func (s *Service) certificateIssue(w http.ResponseWriter, r *http.Request) {
	body, p, ok := s.sessionMutation(w, r, true)
	if !ok {
		return
	}
	var input struct {
		Name     string             `json:"name"`
		Audience string             `json:"audience"`
		Scope    []state.Permission `json:"scope"`
		CSR      string             `json:"csr"`     // base64url DER, as the connect flow
		CSRPEM   string             `json:"csr_pem"` // exactly one of the two
		TTLDays  int                `json:"ttl_days"`
	}
	if strictDecode(body, &input) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	if s.issuer == nil {
		fail(w, http.StatusConflict, "client_ca_unconfigured", "Client certificates cannot be issued on this instance.")
		return
	}
	var request *x509.CertificateRequest
	err := clientca.ErrInvalidRequest
	if input.CSR == "" {
		request, err = clientca.ParseRequest(input.CSRPEM)
	} else if der, ok := decodeCSR(input.CSR); ok && input.CSRPEM == "" {
		request, err = clientca.ParseRequestDER(der)
	}
	if err != nil || input.TTLDays < 0 || input.TTLDays > 397 {
		fail(w, http.StatusBadRequest, "invalid_request", "A valid certificate request (P-256, P-384, Ed25519 or RSA ≥ 2048) is required.")
		return
	}
	issued, err := s.issuer.Issue(request, input.Name, time.Duration(input.TTLDays)*24*time.Hour)
	switch {
	case errors.Is(err, clientca.ErrInvalidRequest):
		fail(w, http.StatusBadRequest, "invalid_request", "The certificate request is invalid.")
		return
	case err != nil:
		fail(w, http.StatusServiceUnavailable, "client_ca_unavailable", "The certificate authority cannot sign right now.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	info, err := s.store.RegisterCertificate(ctx, webActor, p.User.ID, state.CertificateInput{
		Name: input.Name, Audience: input.Audience, Scope: input.Scope, PEM: issued.LeafPEM})
	if err != nil {
		tokenFailure(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Certificate state.CertificateInfo `json:"certificate"`
		LeafPEM     string                `json:"certificate_pem"`
		ChainPEM    string                `json:"chain_pem"`
	}{info, issued.LeafPEM, issued.ChainPEM})
}

// webhookCreate declares one of the user's webhooks; its secret is shown
// once and never readable again.
func (s *Service) webhookCreate(w http.ResponseWriter, r *http.Request) {
	body, p, ok := s.sessionMutation(w, r, true)
	if !ok {
		return
	}
	var input state.WebhookInput
	if strictDecode(body, &input) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	info, secret, err := s.store.CreateWebhook(ctx, webActor, s.sealer, p.User.ID, input)
	if errors.Is(err, state.ErrNoSealer) {
		fail(w, http.StatusConflict, "webhook_key_unconfigured", "HMAC webhooks are not available on this instance.")
		return
	}
	if err != nil {
		tokenFailure(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Webhook state.WebhookInfo `json:"webhook"`
		Secret  string            `json:"secret"`
	}{info, secret})
}
