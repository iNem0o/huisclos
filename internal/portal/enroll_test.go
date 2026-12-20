package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/state"
	"github.com/iNem0o/huisclos/internal/testauthn"
)

const origin = "https://auth.example.test"

var operator = state.Actor{UID: uint32(os.Geteuid())}

type env struct {
	t     *testing.T
	store *state.Store
	svc   *Service
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state", "access.sqlite")
	if err := state.Initialize(context.Background(), path); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	rp, err := identity.RelyingParty{ID: "example.test", DisplayName: "Example", Origins: []string{origin}}.Normalized()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(rp, store)
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, store: store, svc: svc}
}

func (e *env) invite(name string, ttl time.Duration) (state.User, string) {
	e.t.Helper()
	u, err := e.store.CreateUser(context.Background(), operator, state.UserInput{Username: name})
	if err != nil {
		e.t.Fatal(err)
	}
	_, secret, err := e.store.CreateInvitation(context.Background(), operator, u.ID, ttl)
	if err != nil {
		e.t.Fatal(err)
	}
	return u, secret
}

type reply struct {
	status  int
	body    []byte
	cookies []*http.Cookie
	header  http.Header
}

func (e *env) do(method, path string, body []byte, mutate func(*http.Request)) reply {
	e.t.Helper()
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	if method == http.MethodPost {
		r.Header.Set("Origin", origin)
		r.Header.Set("Huisclos-Request", "1")
		r.Header.Set("Content-Type", "application/json")
	}
	if mutate != nil {
		mutate(r)
	}
	w := httptest.NewRecorder()
	e.svc.ServeHTTP(w, r)
	return reply{status: w.Code, body: w.Body.Bytes(), cookies: w.Result().Cookies(), header: w.Header()}
}

func withCookie(name, value string) func(*http.Request) {
	return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: name, Value: value}) }
}

func ceremonyToken(t *testing.T, r reply) string {
	t.Helper()
	for _, c := range r.cookies {
		if c.Name == CeremonyCookie && c.MaxAge > 0 {
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
				t.Fatalf("ceremony cookie is not host-only, secure, HttpOnly and SameSite=Strict: %+v", c)
			}
			return c.Value
		}
	}
	t.Fatalf("no ceremony cookie in %d %s", r.status, r.body)
	return ""
}

func errorCode(t *testing.T, r reply) string {
	t.Helper()
	var body apiError
	if err := json.Unmarshal(r.body, &body); err != nil {
		t.Fatalf("non-JSON error body %q", r.body)
	}
	return body.Error.Code
}

func finishBody(t *testing.T, credential []byte) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"credential": json.RawMessage(credential), "name": "test key"})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// begin starts an enrollment and returns the options and the ceremony token.
func (e *env) begin(secret string) ([]byte, string) {
	e.t.Helper()
	body, _ := json.Marshal(map[string]string{"secret": secret})
	r := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/begin", body, nil)
	if r.status != http.StatusOK {
		e.t.Fatalf("begin: %d %s", r.status, r.body)
	}
	return r.body, ceremonyToken(e.t, r)
}

func (e *env) userState(id string) state.UserState {
	e.t.Helper()
	u, err := e.store.GetUser(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return u.State
}

func (e *env) pendingInvitations(id string) int {
	e.t.Helper()
	list, err := e.store.ListInvitations(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	count := 0
	for _, invitation := range list {
		if invitation.State == state.InvitationPending {
			count++
		}
	}
	return count
}

func TestEnrollmentActivatesUserAndConsumesEverythingOnce(t *testing.T) {
	e := newEnv(t)
	u, secret := e.invite("alice", time.Hour)
	options, token := e.begin(secret)
	if e.pendingInvitations(u.ID) != 1 {
		t.Fatal("begin consumed the invitation")
	}
	if !bytes.Contains(options, []byte(`"userVerification":"required"`)) || !bytes.Contains(options, []byte(`"residentKey":"required"`)) {
		t.Fatalf("creation options do not require UV and a discoverable credential: %s", options)
	}
	authenticator := testauthn.New(origin)
	response, err := authenticator.Register(options, testauthn.NoFault)
	if err != nil {
		t.Fatal(err)
	}
	r := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/finish", finishBody(t, response), withCookie(CeremonyCookie, token))
	if r.status != http.StatusOK || !bytes.Contains(r.body, []byte(`"ACTIVE"`)) {
		t.Fatalf("finish: %d %s", r.status, r.body)
	}
	if e.userState(u.ID) != state.Active || e.pendingInvitations(u.ID) != 0 {
		t.Fatal("enrollment did not activate the user and consume the invitation")
	}
	ids, err := e.store.ActiveCredentialIDs(context.Background(), u.ID)
	if err != nil || len(ids) != 1 || !bytes.Equal(ids[0], authenticator.CredentialIDs()[0]) {
		t.Fatalf("credential not stored: %v %v", ids, err)
	}
	replay := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/finish", finishBody(t, response), withCookie(CeremonyCookie, token))
	if replay.status != http.StatusBadRequest || errorCode(t, replay) != "ceremony_invalid" {
		t.Fatalf("replayed finish accepted: %d %s", replay.status, replay.body)
	}
	if again := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/begin", []byte(`{"secret":"`+secret+`"}`), nil); again.status != http.StatusNotFound {
		t.Fatalf("consumed invitation can start again: %d", again.status)
	}
	events, err := e.store.Audit(context.Background(), 200, 0)
	if err != nil || events[len(events)-1].Action != "user.enrolled" || events[len(events)-1].ActorUID != state.WebActorUID {
		t.Fatalf("enrollment not audited as a web action: %v", err)
	}
}

func TestSensitiveRoleEnrollmentWaitsForIndependentActivation(t *testing.T) {
	e := newEnv(t)
	admin, err := e.store.Bootstrap(context.Background(), operator, state.UserInput{Username: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	_, secret, err := e.store.CreateInvitation(context.Background(), operator, admin.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	options, token := e.begin(secret)
	response, err := testauthn.New(origin).Register(options, testauthn.NoFault)
	if err != nil {
		t.Fatal(err)
	}
	r := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/finish", finishBody(t, response), withCookie(CeremonyCookie, token))
	if r.status != http.StatusOK || e.userState(admin.ID) != state.PendingActivation {
		t.Fatalf("a stolen link could activate an administrator: %d %s %s", r.status, r.body, e.userState(admin.ID))
	}
}

func TestEveryProtocolFaultIsRejectedWithoutSideEffects(t *testing.T) {
	for name, fault := range map[string]testauthn.Fault{
		"wrong origin": testauthn.WrongOrigin, "wrong rp id": testauthn.WrongRPID,
		"wrong challenge": testauthn.WrongChallenge, "wrong type": testauthn.WrongType,
		"no user verification": testauthn.NoUserVerification, "no user presence": testauthn.NoUserPresence,
		"cross origin": testauthn.CrossOrigin,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			u, secret := e.invite("bob", time.Hour)
			options, token := e.begin(secret)
			response, err := testauthn.New(origin).Register(options, fault)
			if err != nil {
				t.Fatal(err)
			}
			r := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/finish", finishBody(t, response), withCookie(CeremonyCookie, token))
			if r.status != http.StatusBadRequest || errorCode(t, r) != "verification_failed" {
				t.Fatalf("fault accepted: %d %s", r.status, r.body)
			}
			if e.userState(u.ID) != state.PreAuth || e.pendingInvitations(u.ID) != 1 {
				t.Fatal("rejected response changed state")
			}
			good, err := testauthn.New(origin).Register(options, testauthn.NoFault)
			if err != nil {
				t.Fatal(err)
			}
			retry := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/finish", finishBody(t, good), withCookie(CeremonyCookie, token))
			if retry.status != http.StatusBadRequest || errorCode(t, retry) != "ceremony_invalid" {
				t.Fatalf("a failed ceremony can be retried: %d %s", retry.status, retry.body)
			}
		})
	}
}

func TestCeremonyIsBoundToTheBrowserThatStartedIt(t *testing.T) {
	e := newEnv(t)
	u, secret := e.invite("carol", time.Hour)
	options, _ := e.begin(secret)
	response, err := testauthn.New(origin).Register(options, testauthn.NoFault)
	if err != nil {
		t.Fatal(err)
	}
	_, otherToken := e.begin(secret)
	for name, mutate := range map[string]func(*http.Request){
		"no cookie":      nil,
		"forged cookie":  withCookie(CeremonyCookie, strings.Repeat("A", 43)),
		"other ceremony": withCookie(CeremonyCookie, otherToken),
		"duplicate cookie": func(r *http.Request) {
			withCookie(CeremonyCookie, otherToken)(r)
			withCookie(CeremonyCookie, otherToken)(r)
		},
	} {
		r := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/finish", finishBody(t, response), mutate)
		if r.status == http.StatusOK {
			t.Fatalf("%s: finish accepted from another browser context", name)
		}
	}
	if e.userState(u.ID) != state.PreAuth {
		t.Fatal("cross-browser finish changed state")
	}
}

func TestInvalidExpiredOrRevokedLinksAreIndistinguishable(t *testing.T) {
	e := newEnv(t)
	_, expired := e.invite("expired", time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	revokedUser, revoked := e.invite("revoked", time.Hour)
	if _, err := e.store.RevokeInvitation(context.Background(), operator, revokedUser.ID); err != nil {
		t.Fatal(err)
	}
	var bodies []string
	for _, secret := range []string{expired, revoked, strings.Repeat("B", 43), "short", ""} {
		body, _ := json.Marshal(map[string]string{"secret": secret})
		r := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/begin", body, nil)
		if r.status != http.StatusNotFound || len(r.cookies) != 0 {
			t.Fatalf("invalid link %q: %d %s", secret, r.status, r.body)
		}
		bodies = append(bodies, string(r.body))
	}
	for _, body := range bodies[1:] {
		if body != bodies[0] {
			t.Fatalf("link validity oracle: %q vs %q", body, bodies[0])
		}
	}
}

func TestMutationsRequireDeclaredOriginAndCustomHeader(t *testing.T) {
	e := newEnv(t)
	_, secret := e.invite("dave", time.Hour)
	body := []byte(`{"secret":"` + secret + `"}`)
	cases := map[string]struct {
		method string
		mutate func(*http.Request)
		status int
	}{
		"no origin":         {http.MethodPost, func(r *http.Request) { r.Header.Del("Origin") }, http.StatusForbidden},
		"foreign origin":    {http.MethodPost, func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") }, http.StatusForbidden},
		"null origin":       {http.MethodPost, func(r *http.Request) { r.Header.Set("Origin", "null") }, http.StatusForbidden},
		"two origins":       {http.MethodPost, func(r *http.Request) { r.Header.Add("Origin", origin) }, http.StatusForbidden},
		"cross site fetch":  {http.MethodPost, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, http.StatusForbidden},
		"no custom header":  {http.MethodPost, func(r *http.Request) { r.Header.Del("Huisclos-Request") }, http.StatusBadRequest},
		"form content type": {http.MethodPost, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType},
		"query string":      {http.MethodPost, func(r *http.Request) { r.URL.RawQuery = "x=1" }, http.StatusBadRequest},
		"get":               {http.MethodGet, nil, http.StatusMethodNotAllowed},
	}
	for name, c := range cases {
		r := e.do(c.method, identity.PortalPrefix+"api/enroll/begin", body, c.mutate)
		if r.status != c.status || len(r.cookies) != 0 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if r := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/begin", []byte(`{"secret":"x","extra":1}`), nil); r.status != http.StatusBadRequest {
		t.Errorf("unknown field accepted: %d", r.status)
	}
}

func TestConcurrentFinishesCannotBothSucceed(t *testing.T) {
	e := newEnv(t)
	u, secret := e.invite("erin", time.Hour)
	options, token := e.begin(secret)
	var responses [][]byte
	for range 6 {
		response, err := testauthn.New(origin).Register(options, testauthn.NoFault)
		if err != nil {
			t.Fatal(err)
		}
		responses = append(responses, response)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	succeeded := 0
	for _, response := range responses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/finish", finishBody(t, response), withCookie(CeremonyCookie, token))
			if r.status == http.StatusOK {
				mu.Lock()
				succeeded++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	ids, err := e.store.ActiveCredentialIDs(context.Background(), u.ID)
	if succeeded != 1 || err != nil || len(ids) != 1 {
		t.Fatalf("concurrent finishes: %d successes, %d credentials, %v", succeeded, len(ids), err)
	}
}

func TestPagesAreStaticAndLockedDown(t *testing.T) {
	e := newEnv(t)
	page := e.do(http.MethodGet, identity.EnrollPath, nil, nil)
	if page.status != http.StatusOK || !strings.HasPrefix(page.header.Get("Content-Type"), "text/html") {
		t.Fatalf("enroll page: %d", page.status)
	}
	for header, want := range map[string]string{
		"Content-Security-Policy": contentSecurityPolicy, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
		"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
	} {
		if page.header.Get(header) != want {
			t.Errorf("%s = %q", header, page.header.Get(header))
		}
	}
	if bytes.Contains(page.body, []byte("<script>")) || bytes.Contains(page.body, []byte("http://")) || bytes.Contains(page.body, []byte("https://")) {
		t.Error("page has inline script or external resources")
	}
	for _, asset := range []string{"assets/webauthn.js", "assets/enroll.js", "assets/portal.css"} {
		if r := e.do(http.MethodGet, identity.PortalPrefix+asset, nil, nil); r.status != http.StatusOK {
			t.Errorf("%s: %d", asset, r.status)
		}
	}
	for _, path := range []string{"assets/enroll.html", "assets/missing.js", "nope", "api/unknown"} {
		if r := e.do(http.MethodGet, identity.PortalPrefix+path, nil, nil); r.status != http.StatusNotFound {
			t.Errorf("%s: %d", path, r.status)
		}
	}
	if r := e.do(http.MethodPost, identity.EnrollPath, []byte("{}"), nil); r.status != http.StatusMethodNotAllowed {
		t.Errorf("POST to page: %d", r.status)
	}
	if r := e.do(http.MethodGet, identity.EnrollPath+"?secret=x", nil, nil); r.status != http.StatusBadRequest {
		t.Errorf("query secret accepted on page: %d", r.status)
	}
}
