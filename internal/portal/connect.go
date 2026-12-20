package portal

import (
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iNem0o/huisclos/internal/clientca"
	"github.com/iNem0o/huisclos/internal/state"
)

// Native-client enrollment ("connect"). The /_huisclos/connect page
// reads the request of a desktop application from its URL fragment, shows a
// verification code derived from the CSR's public key, and, once the
// signed-in user approves, sends the browser to the application's loopback
// redirect with a single-use code. The application redeems that code with
// its PKCE verifier on /api/connect/token.

const (
	maxConnectTokenBody = 1024
	minRedirectPort     = 1024
	maxRedirectPort     = 65535
)

// triple is the wire form of a scope entry: [service, action, resource].
type triple []string

func decodeScope(input []triple) ([]state.Permission, bool) {
	if len(input) == 0 {
		return nil, false
	}
	scope := make([]state.Permission, 0, len(input))
	for _, t := range input {
		if len(t) != 3 {
			return nil, false
		}
		scope = append(scope, state.Permission{Service: t[0], Action: t[1], Resource: t[2]})
	}
	return scope, true
}

func encodeScope(scope []state.Permission) []triple {
	out := make([]triple, 0, len(scope))
	for _, p := range scope {
		out = append(out, triple{p.Service, p.Action, p.Resource})
	}
	return out
}

// connectName is shown to the user verbatim: no control characters, at most
// 64 characters and 128 bytes (the certificate CN limit).
func connectName(raw string) (string, bool) {
	name := strings.TrimSpace(raw)
	if name == "" || len(name) > 128 || utf8.RuneCountInString(name) > 64 {
		return "", false
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return "", false
		}
	}
	return name, true
}

// decodeCSR accepts the unpadded base64url DER encoding of the fragment.
func decodeCSR(encoded string) ([]byte, bool) {
	if encoded == "" || len(encoded) > 22000 {
		return nil, false
	}
	der, err := base64.RawURLEncoding.DecodeString(encoded)
	return der, err == nil
}

func (s *Service) connectPreview(w http.ResponseWriter, r *http.Request) {
	body, ok := s.mutation(w, r)
	if !ok || s.limited(w, r, s.previewLimiter) {
		return
	}
	var input struct {
		CSR string `json:"csr"`
	}
	if strictDecode(body, &input) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	if s.issuer == nil {
		fail(w, http.StatusConflict, "client_ca_unconfigured", "Client certificates cannot be issued on this instance.")
		return
	}
	der, ok := decodeCSR(input.CSR)
	request, err := clientca.ParseRequestDER(der)
	if !ok || err != nil {
		fail(w, http.StatusBadRequest, "invalid_request", "The certificate request is invalid.")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		VerificationCode string `json:"verification_code"`
	}{clientca.VerificationCode(request)})
}

func (s *Service) connectApprove(w http.ResponseWriter, r *http.Request) {
	body, p, ok := s.sessionMutation(w, r, true)
	if !ok {
		return
	}
	var input struct {
		CSR           string   `json:"csr"`
		Name          string   `json:"name"`
		Audience      string   `json:"audience"`
		Scope         []triple `json:"scope"`
		RedirectPort  int      `json:"redirect_port"`
		CodeChallenge string   `json:"code_challenge"`
	}
	if strictDecode(body, &input) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	if s.issuer == nil {
		fail(w, http.StatusConflict, "client_ca_unconfigured", "Client certificates cannot be issued on this instance.")
		return
	}
	name, nameOK := connectName(input.Name)
	scope, scopeOK := decodeScope(input.Scope)
	der, csrOK := decodeCSR(input.CSR)
	if !nameOK || !scopeOK || !csrOK || input.RedirectPort < minRedirectPort || input.RedirectPort > maxRedirectPort ||
		!state.ValidCodeChallenge(input.CodeChallenge) {
		fail(w, http.StatusBadRequest, "invalid_request", "The connection request is invalid.")
		return
	}
	request, err := clientca.ParseRequestDER(der)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid_request", "The certificate request is invalid.")
		return
	}
	// Default validity (clientca.DefaultTTL, 90 days), imposed profile.
	issued, err := s.issuer.Issue(request, name, 0)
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
	_, code, err := s.store.ApproveConnect(ctx, webActor, p.User.ID, state.ConnectApproval{
		Certificate:   state.CertificateInput{Name: name, Audience: input.Audience, Scope: scope, PEM: issued.LeafPEM},
		ChainPEM:      issued.ChainPEM,
		CodeChallenge: input.CodeChallenge,
	})
	if err != nil {
		tokenFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Code string `json:"code"`
	}{code})
}

// grantInvalid is the single answer to every refused redemption.
func grantInvalid(w http.ResponseWriter) {
	fail(w, http.StatusBadRequest, "grant_invalid", "The authorization code is invalid or has expired.")
}

// connectToken is called by the native client itself: no session, no Origin
// required. A browser Origin, when present, must still be a declared one, so
// a foreign page cannot burn codes cross-site.
func (s *Service) connectToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(w, http.StatusMethodNotAllowed, "method_not_allowed", "The method is not permitted.")
		return
	}
	if s.limited(w, r, s.tokenLimiter) {
		return
	}
	origins := r.Header.Values("Origin")
	site := r.Header.Get("Sec-Fetch-Site")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if len(origins) > 1 || len(origins) == 1 && !s.rp.AllowsOrigin(origins[0]) || site != "" && site != "same-origin" && site != "none" ||
		r.URL.RawQuery != "" || err != nil || media != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		grantInvalid(w)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxConnectTokenBody))
	var input struct {
		Code     string `json:"code"`
		Verifier string `json:"code_verifier"`
	}
	if err != nil || !utf8.Valid(body) || strictDecode(body, &input) != nil {
		grantInvalid(w)
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	redeemed, err := s.store.RedeemConnect(ctx, webActor, input.Code, input.Verifier)
	switch {
	case errors.Is(err, state.ErrGrantInvalid):
		grantInvalid(w)
		return
	case err != nil:
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	c := redeemed.Certificate
	writeJSON(w, http.StatusOK, struct {
		Certificate connectCertificate `json:"certificate"`
		LeafPEM     string             `json:"certificate_pem"`
		ChainPEM    string             `json:"chain_pem"`
	}{connectCertificate{c.ID, c.Name, c.Audience, encodeScope(c.Scope), c.ExpiresAt}, redeemed.LeafPEM, redeemed.ChainPEM})
}

type connectCertificate struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Audience string    `json:"audience"`
	Scope    []triple  `json:"scope"`
	NotAfter time.Time `json:"not_after"`
}

// connectWhoami identifies the client certificate of THIS TLS connection. It
// trusts only a chain Caddy verified (client_auth verify_if_given or
// require_and_verify) and a leaf registered to an ACTIVE credential and owner.
func (s *Service) connectWhoami(w http.ResponseWriter, r *http.Request) {
	if !readOnly(w, r) {
		return
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		fail(w, http.StatusUnauthorized, "certificate_required", "A registered client certificate is required.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	identity, err := s.store.IdentifyCertificate(ctx, r.TLS.PeerCertificates[0].Raw)
	switch {
	case errors.Is(err, state.ErrNotFound):
		fail(w, http.StatusUnauthorized, "certificate_required", "A registered client certificate is required.")
		return
	case err != nil:
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		UserID       string    `json:"user_id"`
		Username     string    `json:"username"`
		AuthMethod   string    `json:"auth_method"`
		CredentialID string    `json:"credential_id"`
		Name         string    `json:"name"`
		NotAfter     time.Time `json:"not_after"`
	}{identity.UserID, identity.Username, "mtls", identity.CertificateID, identity.Name, identity.NotAfter})
}
