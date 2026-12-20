package portal

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/state"
)

//go:embed assets
var assets embed.FS

// font-src 'self' serves the brand's WOFF2 files; everything else
// is unchanged: same origin only, no inline script or style.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; " +
	"img-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"

// brandPrefix serves the files of the active brand under its content version.
const brandPrefix = identity.PortalPrefix + "assets/brand/"

// svgPolicy applies to brand SVG documents: no script, no fetch, sandboxed.
const svgPolicy = "default-src 'none'; sandbox"

// pageTemplates holds every page and the brand partials; html/template
// escapes the brand name and URLs in their context.
var pageTemplates = template.Must(template.ParseFS(assets, "assets/*.html", "assets/brand.tmpl"))

var pages = map[string]string{
	identity.EnrollPath:  "assets/enroll.html",
	identity.LoginPath:   "assets/login.html",
	identity.AccountPath: "assets/account.html",
	identity.DevicePath:  "assets/device.html",
	identity.ConnectPath: "assets/connect.html",
}

var assetTypes = map[string]string{".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}

type apiError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func securityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", contentSecurityPolicy)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, code, message string) {
	var body apiError
	body.Error.Code, body.Error.Message = code, message
	writeJSON(w, status, body)
}

// Unavailable answers a reserved path when the portal is not running. It never
// falls through to an upstream: /_huisclos/ belongs to the proxy.
func Unavailable(w http.ResponseWriter) {
	securityHeaders(w)
	fail(w, http.StatusServiceUnavailable, "portal_unavailable", "Authentication is not available.")
}

// ServeHTTP handles every path under identity.PortalPrefix. The caller has
// already rejected non-canonical paths and stripped identity headers.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	path := r.URL.Path
	switch {
	case pages[path] != "":
		s.page(w, r, pages[path])
	case strings.HasPrefix(path, brandPrefix):
		s.brandAsset(w, r, strings.TrimPrefix(path, brandPrefix))
	case strings.HasPrefix(path, identity.PortalPrefix+"assets/"):
		s.asset(w, r, strings.TrimPrefix(path, identity.PortalPrefix))
	case path == identity.PortalPrefix+"api/enroll/begin":
		s.enrollBegin(w, r)
	case path == identity.PortalPrefix+"api/enroll/finish":
		s.enrollFinish(w, r)
	case path == identity.PortalPrefix+"api/login/begin":
		s.loginBegin(w, r)
	case path == identity.PortalPrefix+"api/login/finish":
		s.loginFinish(w, r)
	case path == identity.PortalPrefix+"api/logout":
		s.logout(w, r)
	case path == identity.PortalPrefix+"api/account":
		s.account(w, r)
	case path == identity.PortalPrefix+"api/reauth/begin":
		s.reauthBegin(w, r)
	case path == identity.PortalPrefix+"api/reauth/finish":
		s.reauthFinish(w, r)
	case path == identity.PortalPrefix+"api/keys/begin":
		s.keyBegin(w, r)
	case path == identity.PortalPrefix+"api/keys/finish":
		s.keyFinish(w, r)
	case path == identity.PortalPrefix+"api/keys/revoke":
		s.keyRevoke(w, r)
	case path == identity.PortalPrefix+"api/sessions/revoke-others":
		s.revokeOtherSessions(w, r)
	case path == identity.PortalPrefix+"api/tokens":
		s.tokens(w, r)
	case path == identity.PortalPrefix+"api/tokens/create":
		s.tokenCreate(w, r)
	case path == identity.PortalPrefix+"api/tokens/rotate":
		s.tokenChange(w, r, true)
	case path == identity.PortalPrefix+"api/tokens/revoke":
		s.tokenChange(w, r, false)
	case path == identity.PortalPrefix+"api/machines":
		s.machines(w, r)
	case path == identity.PortalPrefix+"api/device/begin":
		s.deviceBegin(w, r)
	case path == identity.PortalPrefix+"api/device/options":
		s.deviceOptions(w, r)
	case path == identity.PortalPrefix+"api/device/finish":
		s.deviceFinish(w, r)
	case path == identity.PortalPrefix+"api/machines/certificate":
		s.certificateIssue(w, r)
	case path == identity.PortalPrefix+"api/connect/preview":
		s.connectPreview(w, r)
	case path == identity.PortalPrefix+"api/connect/approve":
		s.connectApprove(w, r)
	case path == identity.PortalPrefix+"api/connect/token":
		s.connectToken(w, r)
	case path == identity.PortalPrefix+"api/connect/whoami":
		s.connectWhoami(w, r)
	case path == identity.PortalPrefix+"api/machines/webhook":
		s.webhookCreate(w, r)
	case path == identity.PortalPrefix+"api/machines/revoke":
		s.machineRevoke(w, r)
	default:
		fail(w, http.StatusNotFound, "not_found", "The requested page does not exist.")
	}
}

func readOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, http.StatusMethodNotAllowed, "method_not_allowed", "The method is not permitted.")
		return false
	}
	if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		fail(w, http.StatusBadRequest, "invalid_request", "The request is invalid.")
		return false
	}
	return true
}

func (s *Service) page(w http.ResponseWriter, r *http.Request, name string) {
	if !readOnly(w, r) {
		return
	}
	var page bytes.Buffer
	if err := pageTemplates.ExecuteTemplate(&page, path.Base(name), s.Brand().Page(brandPrefix)); err != nil {
		fail(w, http.StatusInternalServerError, "page_unavailable", "The page could not be rendered.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page.Bytes())
}

// brandAsset serves a file of the active brand. The URL carries the content
// version, so a hit is immutable; any other version is unknown.
func (s *Service) brandAsset(w http.ResponseWriter, r *http.Request, rest string) {
	if !readOnly(w, r) {
		return
	}
	active := s.Brand()
	version, name, _ := strings.Cut(rest, "/")
	file, found := active.File(name)
	if version != active.Version() || !found {
		fail(w, http.StatusNotFound, "not_found", "The requested asset does not exist.")
		return
	}
	h := w.Header()
	h.Set("Content-Type", file.ContentType)
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	h.Set("ETag", file.ETag)
	if file.ContentType == "image/svg+xml" {
		h.Set("Content-Security-Policy", svgPolicy)
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(file.Data))
}

func (s *Service) asset(w http.ResponseWriter, r *http.Request, name string) {
	if !readOnly(w, r) {
		return
	}
	extension := name[strings.LastIndexByte(name, '.')+1:]
	contentType := assetTypes["."+extension]
	data, err := fs.ReadFile(assets, name)
	if contentType == "" || err != nil || strings.Contains(name, "..") {
		fail(w, http.StatusNotFound, "not_found", "The requested asset does not exist.")
		return
	}
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(data)
}

// mutation enforces the CSRF contract and returns the bounded body.
func (s *Service) mutation(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(w, http.StatusMethodNotAllowed, "method_not_allowed", "The method is not permitted.")
		return nil, false
	}
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || !s.rp.AllowsOrigin(origins[0]) {
		fail(w, http.StatusForbidden, "origin_forbidden", "The request origin is not allowed.")
		return nil, false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		fail(w, http.StatusForbidden, "origin_forbidden", "Cross-site requests are not allowed.")
		return nil, false
	}
	if r.Header.Get("Huisclos-Request") != "1" || r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "invalid_request", "The request is invalid.")
		return nil, false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		fail(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "An application/json body is required.")
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil || !utf8.Valid(body) || !json.Valid(body) {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return nil, false
	}
	return body, true
}

func strictDecode(body []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("trailing data")
	}
	return nil
}

func ceremonyCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: CeremonyCookie, Value: token, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func cookieValue(r *http.Request, name string) string {
	var found string
	for _, cookie := range r.Cookies() {
		if cookie.Name == name {
			if found != "" {
				return "" // duplicated cookies are ambiguous: reject
			}
			found = cookie.Value
		}
	}
	return found
}

func credentialName(raw string) (string, bool) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "Passkey", true
	}
	if utf8.RuneCountInString(name) > 64 {
		return "", false
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return "", false
		}
	}
	return name, true
}

func (s *Service) enrollBegin(w http.ResponseWriter, r *http.Request) {
	body, ok := s.mutation(w, r)
	if !ok || s.limited(w, r, s.ceremonyLimiter) {
		return
	}
	var input struct {
		Secret string `json:"secret"`
	}
	if strictDecode(body, &input) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	target, err := s.store.EnrollmentTarget(ctx, input.Secret)
	if err != nil {
		// No oracle: unknown, used, expired or revoked links look identical.
		fail(w, http.StatusNotFound, "invitation_invalid", "This enrollment link is invalid or has expired.")
		return
	}
	existing, err := s.store.ActiveCredentialIDs(ctx, target.User.ID)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	creation, session, err := s.wa.BeginRegistration(waUser{user: target.User}, webauthn.WithExclusions(descriptors(existing)))
	if err != nil {
		fail(w, http.StatusInternalServerError, "ceremony_failed", "The enrollment could not be started.")
		return
	}
	data, err := json.Marshal(session)
	if err != nil {
		fail(w, http.StatusInternalServerError, "ceremony_failed", "The enrollment could not be started.")
		return
	}
	token, err := s.store.CreateCeremony(ctx, state.CeremonyInput{Kind: state.CeremonyEnroll, UserID: target.User.ID,
		InvitationID: target.InvitationID, Data: data, TTL: CeremonyTTL})
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	ceremonyCookie(w, token, int(CeremonyTTL.Seconds()))
	writeJSON(w, http.StatusOK, creation)
}

func (s *Service) enrollFinish(w http.ResponseWriter, r *http.Request) {
	body, ok := s.mutation(w, r)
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
	token := cookieValue(r, CeremonyCookie)
	ceremonyCookie(w, "", -1)
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	ceremony, err := s.store.LoadCeremony(ctx, token, state.CeremonyEnroll)
	if err != nil {
		fail(w, http.StatusBadRequest, "ceremony_invalid", "The enrollment expired or was started in another browser.")
		return
	}
	reject := func() {
		_ = s.store.DiscardCeremony(ctx, token)
		fail(w, http.StatusBadRequest, "verification_failed", "The passkey could not be verified.")
	}
	var session webauthn.SessionData
	if json.Unmarshal(ceremony.Data, &session) != nil {
		reject()
		return
	}
	user, err := s.store.GetUser(ctx, ceremony.UserID)
	if err != nil || user.State != state.PreAuth {
		reject()
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(input.Credential)
	if err != nil {
		reject()
		return
	}
	verified, err := s.wa.CreateCredential(waUser{user: user}, session, parsed)
	if err != nil {
		reject()
		return
	}
	credential, err := verifiedCredential(verified, name)
	if err != nil {
		reject()
		return
	}
	enrolled, err := s.store.CompleteEnrollment(ctx, token, credential)
	if err != nil {
		_ = s.store.DiscardCeremony(ctx, token)
	}
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, struct {
			State state.UserState `json:"state"`
		}{State: enrolled.State})
	case errors.Is(err, state.ErrConflict):
		fail(w, http.StatusConflict, "credential_exists", "This passkey is already registered.")
	case errors.Is(err, state.ErrNotFound), errors.Is(err, state.ErrUserState):
		fail(w, http.StatusBadRequest, "ceremony_invalid", "The enrollment expired or was already completed.")
	default:
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
	}
}
