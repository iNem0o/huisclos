package portal

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/state"
	"github.com/iNem0o/huisclos/internal/testauthn"
)

func (e *env) session(device *testauthn.Authenticator) string {
	e.t.Helper()
	options, ceremony := e.loginBegin()
	assertion, err := device.Login(options, testauthn.NoFault)
	if err != nil {
		e.t.Fatal(err)
	}
	return sessionToken(e.t, e.loginFinish(assertion, ceremony))
}

type accountView struct {
	AuthTime    time.Time              `json:"auth_time"`
	Fresh       bool                   `json:"fresh"`
	Credentials []state.CredentialInfo `json:"credentials"`
}

func (e *env) accountView(token string) (int, accountView) {
	e.t.Helper()
	r := e.do(http.MethodGet, identity.PortalPrefix+"api/account", nil, withCookie(SessionCookie, token))
	var view accountView
	if r.status == http.StatusOK {
		if err := json.Unmarshal(r.body, &view); err != nil {
			e.t.Fatal(err)
		}
	}
	return r.status, view
}

func active(view accountView) []state.CredentialInfo {
	var list []state.CredentialInfo
	for _, c := range view.Credentials {
		if c.State == "ACTIVE" {
			list = append(list, c)
		}
	}
	return list
}

// sessionCall posts with both the session and an optional ceremony cookie.
func (e *env) sessionCall(path, token, ceremony string, body []byte) reply {
	e.t.Helper()
	return e.do(http.MethodPost, identity.PortalPrefix+"api/"+path, body, func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: token})
		if ceremony != "" {
			r.AddCookie(&http.Cookie{Name: CeremonyCookie, Value: ceremony})
		}
	})
}

func (e *env) addKey(token string, device *testauthn.Authenticator) reply {
	e.t.Helper()
	begin := e.sessionCall("keys/begin", token, "", []byte("{}"))
	if begin.status != http.StatusOK {
		return begin
	}
	response, err := device.Register(begin.body, testauthn.NoFault)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.sessionCall("keys/finish", token, ceremonyToken(e.t, begin), finishBody(e.t, response))
}

func TestAccountManagesPasskeysWithFreshProof(t *testing.T) {
	e := newEnv(t)
	_, laptop := e.enrolled("alice")
	token := e.session(laptop)
	status, view := e.accountView(token)
	if status != http.StatusOK || !view.Fresh || len(active(view)) != 1 {
		t.Fatalf("account view: %d %+v", status, view)
	}
	phone := testauthn.New(origin)
	if r := e.addKey(token, phone); r.status != http.StatusOK {
		t.Fatalf("add key: %d %s", r.status, r.body)
	}
	_, view = e.accountView(token)
	keys := active(view)
	if len(keys) != 2 {
		t.Fatalf("expected two passkeys, got %+v", view.Credentials)
	}
	// Revoke the phone (not the key of this session): the session survives.
	var phoneID string
	for _, key := range keys {
		raw, _ := state.DecodeCredentialID(key.ID)
		if string(raw) == string(phone.CredentialIDs()[0]) {
			phoneID = key.ID
		}
	}
	if r := e.sessionCall("keys/revoke", token, "", []byte(`{"credential_id":"`+phoneID+`"}`)); r.status != http.StatusOK {
		t.Fatalf("revoke: %d %s", r.status, r.body)
	}
	if status, _ := e.accountView(token); status != http.StatusOK {
		t.Fatal("revoking another passkey ended the current session")
	}
	// The last passkey of an active account is protected on this path.
	lastID := active(func() accountView { _, v := e.accountView(token); return v }())[0].ID
	if r := e.sessionCall("keys/revoke", token, "", []byte(`{"credential_id":"`+lastID+`"}`)); r.status != http.StatusConflict || errorCode(t, r) != "last_credential" {
		t.Fatalf("last passkey removable: %d %s", r.status, r.body)
	}
	if r := e.addKey(token, testauthn.New(origin)); r.status != http.StatusOK {
		t.Fatal(r.status)
	}
	if r := e.sessionCall("keys/revoke", token, "", []byte(`{"credential_id":"`+lastID+`"}`)); r.status != http.StatusOK {
		t.Fatalf("revoke session key: %d %s", r.status, r.body)
	}
	if status, _ := e.accountView(token); status != http.StatusUnauthorized {
		t.Fatalf("session survived the revocation of its own passkey: %d", status)
	}
}

func TestStaleSessionsMustReauthenticateBeforeSensitiveChanges(t *testing.T) {
	e := newEnv(t)
	e.svc.freshness = 200 * time.Millisecond
	_, laptop := e.enrolled("bob")
	token := e.session(laptop)
	_, before := e.accountView(token)
	time.Sleep(600 * time.Millisecond)
	if r := e.sessionCall("keys/begin", token, "", []byte("{}")); r.status != http.StatusForbidden || errorCode(t, r) != "reauthentication_required" {
		t.Fatalf("stale session changed keys: %d %s", r.status, r.body)
	}
	begin := e.sessionCall("reauth/begin", token, "", []byte("{}"))
	if begin.status != http.StatusOK {
		t.Fatalf("reauth begin: %d %s", begin.status, begin.body)
	}
	ceremony := ceremonyToken(t, begin)
	bad, _ := laptop.Login(begin.body, testauthn.NoUserVerification)
	body, _ := json.Marshal(map[string]any{"credential": json.RawMessage(bad)})
	if r := e.sessionCall("reauth/finish", token, ceremony, body); r.status != http.StatusUnauthorized {
		t.Fatalf("reauth without UV accepted: %d", r.status)
	}
	begin = e.sessionCall("reauth/begin", token, "", []byte("{}"))
	good, _ := laptop.Login(begin.body, testauthn.NoFault)
	body, _ = json.Marshal(map[string]any{"credential": json.RawMessage(good)})
	other := e.session(laptop)
	if r := e.sessionCall("reauth/finish", other, ceremonyToken(t, begin), body); r.status == http.StatusOK {
		t.Fatal("a reauth ceremony was completed by another session")
	}
	begin = e.sessionCall("reauth/begin", token, "", []byte("{}"))
	good, _ = laptop.Login(begin.body, testauthn.NoFault)
	body, _ = json.Marshal(map[string]any{"credential": json.RawMessage(good)})
	if r := e.sessionCall("reauth/finish", token, ceremonyToken(t, begin), body); r.status != http.StatusOK {
		t.Fatalf("reauth: %d %s", r.status, r.body)
	}
	_, after := e.accountView(token)
	if !after.AuthTime.After(before.AuthTime.Add(500 * time.Millisecond)) {
		t.Fatalf("reauthentication did not move auth_time forward: %s -> %s", before.AuthTime, after.AuthTime)
	}
	// Place the window between the two proofs' ages (hundreds of ms of margin):
	// only the new proof can be fresh.
	e.svc.freshness = (time.Since(before.AuthTime) + time.Since(after.AuthTime)) / 2
	if r := e.sessionCall("keys/begin", token, "", []byte("{}")); r.status != http.StatusOK {
		t.Fatalf("freshly reauthenticated session refused: %d %s", r.status, r.body)
	}
}

func TestAccountEndpointsRequireASession(t *testing.T) {
	e := newEnv(t)
	if status, _ := e.accountView(""); status != http.StatusUnauthorized {
		t.Fatalf("account without session: %d", status)
	}
	for _, path := range []string{"reauth/begin", "keys/begin", "keys/revoke"} {
		if r := e.sessionCall(path, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", []byte("{}")); r.status != http.StatusUnauthorized {
			t.Errorf("%s with a forged session: %d", path, r.status)
		}
	}
	if r := e.do(http.MethodGet, identity.AccountPath, nil, nil); r.status != http.StatusOK {
		t.Fatalf("account page: %d", r.status)
	}
}

// A lost device: from here, with a fresh proof, the user ends every other
// session; a stale session (or a stolen cookie alone) cannot do it.
func TestSignOutOtherDevicesNeedsAFreshProof(t *testing.T) {
	e := newEnv(t)
	_, laptop := e.enrolled("carol")
	here := e.session(laptop)
	phone := e.session(laptop)
	tablet := e.session(laptop)
	_, bystanderDevice := e.enrolled("dave")
	bystander := e.session(bystanderDevice)
	others := func(token string) int {
		t.Helper()
		r := e.do(http.MethodGet, identity.PortalPrefix+"api/account", nil, withCookie(SessionCookie, token))
		var view struct {
			OtherSessions *int `json:"other_sessions"`
		}
		if r.status != http.StatusOK || json.Unmarshal(r.body, &view) != nil || view.OtherSessions == nil {
			t.Fatalf("account view: %d %s", r.status, r.body)
		}
		return *view.OtherSessions
	}
	if n := others(here); n != 2 {
		t.Fatalf("other sessions: %d", n)
	}
	e.svc.freshness = time.Nanosecond
	if r := e.sessionCall("sessions/revoke-others", phone, "", []byte("{}")); r.status != http.StatusForbidden || errorCode(t, r) != "reauthentication_required" {
		t.Fatalf("stale session evicted the others: %d %s", r.status, r.body)
	}
	if n := others(here); n != 2 {
		t.Fatal("a refused request closed sessions")
	}
	e.svc.freshness = state.FreshAuthentication
	if r := e.sessionCall("sessions/revoke-others", here, "", []byte(`{"extra":1}`)); r.status != http.StatusBadRequest {
		t.Fatalf("unexpected body accepted: %d", r.status)
	}
	r := e.sessionCall("sessions/revoke-others", here, "", []byte("{}"))
	var result struct {
		Closed int `json:"closed"`
	}
	if r.status != http.StatusOK || json.Unmarshal(r.body, &result) != nil || result.Closed != 2 {
		t.Fatalf("revoke others: %d %s", r.status, r.body)
	}
	for name, token := range map[string]string{"phone": phone, "tablet": tablet} {
		if status, _ := e.accountView(token); status != http.StatusUnauthorized {
			t.Fatalf("%s session survived: %d", name, status)
		}
	}
	if status, _ := e.accountView(bystander); status != http.StatusOK {
		t.Fatal("another user's session ended")
	}
	if n := others(here); n != 0 {
		t.Fatalf("other sessions after revocation: %d", n)
	}
	if r := e.do(http.MethodPost, identity.PortalPrefix+"api/sessions/revoke-others", []byte("{}"), nil); r.status != http.StatusUnauthorized {
		t.Fatalf("anonymous request: %d", r.status)
	}
}
