package portal

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/state"
	"rsc.io/qr"
)

// A device link lets a signed-in user add a passkey stored on another device
// (typically a phone) by scanning a QR code shown on the first one. The link
// carries an add_key ceremony token in its URL fragment: single use, valid
// DeviceLinkTTL, bound to the issuing session (the passkey cannot be added
// once that session ends), issued only after a fresh authentication.
type deviceCeremony struct {
	Session webauthn.SessionData `json:"session"`
	Options json.RawMessage      `json:"options"`
}

// qrMatrix is the QR module grid, row by row ("1" = dark), drawn as SVG by
// the page itself (the CSP forbids external scripts and data: images).
type qrMatrix struct {
	Size int      `json:"size"`
	Rows []string `json:"rows"`
}

func encodeQR(text string) (qrMatrix, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return qrMatrix{}, err
	}
	rows := make([]string, code.Size)
	for y := range code.Size {
		var row strings.Builder
		for x := range code.Size {
			if code.Black(x, y) {
				row.WriteByte('1')
			} else {
				row.WriteByte('0')
			}
		}
		rows[y] = row.String()
	}
	return qrMatrix{Size: code.Size, Rows: rows}, nil
}

func (s *Service) deviceBegin(w http.ResponseWriter, r *http.Request) {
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
	creation, session, err := s.device.BeginRegistration(waUser{user: p.User}, webauthn.WithExclusions(descriptors(existing)))
	if err != nil {
		fail(w, http.StatusInternalServerError, "ceremony_failed", "The ceremony could not be started.")
		return
	}
	options, err := json.Marshal(creation)
	data, err2 := json.Marshal(deviceCeremony{Session: *session, Options: options})
	if err != nil || err2 != nil {
		fail(w, http.StatusInternalServerError, "ceremony_failed", "The ceremony could not be started.")
		return
	}
	token, err := s.store.CreateCeremony(ctx, state.CeremonyInput{Kind: state.CeremonyAddKey, UserID: p.User.ID,
		SessionHash: p.SessionHash, Data: data, TTL: DeviceLinkTTL})
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "state_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	link := s.rp.Origins[0] + identity.PortalPrefix + "device#" + token
	matrix, err := encodeQR(link)
	if err != nil {
		_ = s.store.DiscardCeremony(ctx, token)
		fail(w, http.StatusInternalServerError, "ceremony_failed", "The ceremony could not be started.")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Link      string    `json:"link"`
		QR        qrMatrix  `json:"qr"`
		ExpiresAt time.Time `json:"expires_at"`
	}{link, matrix, time.Now().UTC().Add(DeviceLinkTTL)})
}

// loadDeviceCeremony resolves the token of a device link without consuming it.
func (s *Service) loadDeviceCeremony(r *http.Request, token string) (state.Ceremony, deviceCeremony, bool) {
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	ceremony, err := s.store.LoadCeremony(ctx, token, state.CeremonyAddKey)
	var stored deviceCeremony
	if err != nil || ceremony.SessionHash == "" || json.Unmarshal(ceremony.Data, &stored) != nil || len(stored.Options) == 0 {
		return state.Ceremony{}, deviceCeremony{}, false
	}
	return ceremony, stored, true
}

func (s *Service) deviceOptions(w http.ResponseWriter, r *http.Request) {
	body, ok := s.mutation(w, r)
	if !ok {
		return
	}
	var input struct {
		Token string `json:"token"`
	}
	if strictDecode(body, &input) != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "A bounded JSON object is required.")
		return
	}
	_, stored, ok := s.loadDeviceCeremony(r, input.Token)
	if !ok {
		fail(w, http.StatusNotFound, "link_invalid", "This link expired or was already used.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(stored.Options)
}

func (s *Service) deviceFinish(w http.ResponseWriter, r *http.Request) {
	body, ok := s.mutation(w, r)
	if !ok {
		return
	}
	var input struct {
		Token      string          `json:"token"`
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
	ceremony, stored, ok := s.loadDeviceCeremony(r, input.Token)
	if !ok {
		fail(w, http.StatusNotFound, "link_invalid", "This link expired or was already used.")
		return
	}
	ctx, cancel := operationContext(r.Context())
	defer cancel()
	reject := func(status int, code, message string) {
		_ = s.store.DiscardCeremony(ctx, input.Token)
		fail(w, status, code, message)
	}
	user, err := s.store.GetUser(ctx, ceremony.UserID)
	if err != nil || user.State != state.Active {
		reject(http.StatusNotFound, "link_invalid", "This link expired or was already used.")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(input.Credential)
	if err != nil {
		reject(http.StatusBadRequest, "verification_failed", "The passkey could not be verified.")
		return
	}
	verified, err := s.device.CreateCredential(waUser{user: user}, stored.Session, parsed)
	if err != nil {
		reject(http.StatusBadRequest, "verification_failed", "The passkey could not be verified.")
		return
	}
	credential, err := verifiedCredential(verified, name)
	if err != nil {
		reject(http.StatusBadRequest, "verification_failed", "The passkey could not be verified.")
		return
	}
	switch err := s.store.AddCredential(ctx, input.Token, ceremony.SessionHash, credential); {
	case err == nil:
		writeJSON(w, http.StatusOK, struct {
			Added bool `json:"added"`
		}{true})
	case errors.Is(err, state.ErrConflict):
		reject(http.StatusConflict, "credential_exists", "This passkey is already registered.")
	default:
		reject(http.StatusNotFound, "link_invalid", "This link expired or was already used.")
	}
}
