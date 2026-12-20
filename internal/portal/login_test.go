package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/state"
	"github.com/iNem0o/huisclos/internal/testauthn"
)

// enrolled runs a complete enrollment and returns the account and its device.
func (e *env) enrolled(name string) (state.User, *testauthn.Authenticator) {
	e.t.Helper()
	u, secret := e.invite(name, time.Hour)
	options, token := e.begin(secret)
	device := testauthn.New(origin)
	response, err := device.Register(options, testauthn.NoFault)
	if err != nil {
		e.t.Fatal(err)
	}
	r := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/finish", finishBody(e.t, response), withCookie(CeremonyCookie, token))
	if r.status != http.StatusOK {
		e.t.Fatalf("enrollment: %d %s", r.status, r.body)
	}
	return u, device
}

func (e *env) loginBegin() ([]byte, string) {
	e.t.Helper()
	r := e.do(http.MethodPost, identity.PortalPrefix+"api/login/begin", []byte("{}"), nil)
	if r.status != http.StatusOK {
		e.t.Fatalf("login begin: %d %s", r.status, r.body)
	}
	return r.body, ceremonyToken(e.t, r)
}

func (e *env) loginFinish(response []byte, ceremony string) reply {
	e.t.Helper()
	body, _ := json.Marshal(map[string]any{"credential": json.RawMessage(response)})
	return e.do(http.MethodPost, identity.PortalPrefix+"api/login/finish", body, withCookie(CeremonyCookie, ceremony))
}

func sessionToken(t *testing.T, r reply) string {
	t.Helper()
	for _, c := range r.cookies {
		if c.Name == SessionCookie && c.MaxAge > 0 {
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
				t.Fatalf("session cookie is not host-only, secure, HttpOnly and SameSite=Strict: %+v", c)
			}
			return c.Value
		}
	}
	t.Fatalf("no session cookie: %d %s", r.status, r.body)
	return ""
}

func (e *env) authorize(token string, permission *state.Permission) error {
	r := httptest.NewRequest(http.MethodGet, "/documents", nil)
	if token != "" {
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: token})
	}
	_, err := e.svc.Authorize(context.Background(), r, permission)
	return err
}

func TestPasskeyLoginOpensASessionThatAuthorizes(t *testing.T) {
	e := newEnv(t)
	u, device := e.enrolled("alice")
	options, ceremony := e.loginBegin()
	if !bytes.Contains(options, []byte(`"userVerification":"required"`)) || bytes.Contains(options, []byte("allowCredentials")) {
		t.Fatalf("login options are not a discoverable UV-required request: %s", options)
	}
	assertion, err := device.Login(options, testauthn.NoFault)
	if err != nil {
		t.Fatal(err)
	}
	r := e.loginFinish(assertion, ceremony)
	if r.status != http.StatusOK {
		t.Fatalf("login finish: %d %s", r.status, r.body)
	}
	token := sessionToken(t, r)
	if err := e.authorize(token, nil); err != nil {
		t.Fatalf("fresh session refused: %v", err)
	}
	permission := state.Permission{Service: "demo", Action: "read", Resource: "/documents"}
	if err := e.authorize(token, &permission); !errors.Is(err, state.ErrForbidden) {
		t.Fatalf("permission granted without a role: %v", err)
	}
	if replay := e.loginFinish(assertion, ceremony); replay.status == http.StatusOK {
		t.Fatal("login assertion replayed")
	}
	out := e.do(http.MethodPost, identity.PortalPrefix+"api/logout", []byte("{}"), withCookie(SessionCookie, token))
	if out.status != http.StatusOK || e.authorize(token, nil) == nil {
		t.Fatalf("logout did not revoke the session: %d", out.status)
	}
	_ = u
}

func TestLoginFaultsAndInactiveAccountsFailIdentically(t *testing.T) {
	e := newEnv(t)
	_, device := e.enrolled("bob")
	var bodies []string
	for name, fault := range map[string]testauthn.Fault{
		"bad signature": testauthn.BadSignature, "wrong origin": testauthn.WrongOrigin,
		"wrong rp id": testauthn.WrongRPID, "wrong challenge": testauthn.WrongChallenge,
		"no user verification": testauthn.NoUserVerification, "wrong type": testauthn.WrongType,
	} {
		options, ceremony := e.loginBegin()
		assertion, err := device.Login(options, fault)
		if err != nil {
			t.Fatal(err)
		}
		r := e.loginFinish(assertion, ceremony)
		if r.status != http.StatusUnauthorized || len(r.cookies) == 0 || errorCode(t, r) != "authentication_failed" {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
		for _, c := range r.cookies {
			if c.Name == SessionCookie && c.MaxAge > 0 {
				t.Fatalf("%s: session issued", name)
			}
		}
		bodies = append(bodies, string(r.body))
	}
	admin, err := e.store.Bootstrap(context.Background(), operator, state.UserInput{Username: "pending"})
	if err != nil {
		t.Fatal(err)
	}
	_, secret, _ := e.store.CreateInvitation(context.Background(), operator, admin.ID, time.Hour)
	enrollOptions, enrollToken := e.begin(secret)
	pendingDevice := testauthn.New(origin)
	response, _ := pendingDevice.Register(enrollOptions, testauthn.NoFault)
	e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/finish", finishBody(t, response), withCookie(CeremonyCookie, enrollToken))
	options, ceremony := e.loginBegin()
	assertion, _ := pendingDevice.Login(options, testauthn.NoFault)
	pending := e.loginFinish(assertion, ceremony)
	if pending.status != http.StatusUnauthorized {
		t.Fatalf("PENDING_ACTIVATION account logged in: %d", pending.status)
	}
	bodies = append(bodies, string(pending.body))
	for _, body := range bodies[1:] {
		if body != bodies[0] {
			t.Fatalf("login failure oracle: %q vs %q", body, bodies[0])
		}
	}
}

func TestDisablingAUserEndsItsSessionAtTheNextRequest(t *testing.T) {
	e := newEnv(t)
	u, device := e.enrolled("carol")
	options, ceremony := e.loginBegin()
	assertion, _ := device.Login(options, testauthn.NoFault)
	token := sessionToken(t, e.loginFinish(assertion, ceremony))
	if _, err := e.store.DisableUser(context.Background(), operator, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.authorize(token, nil); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("disabled user kept its session: %v", err)
	}
	options, ceremony = e.loginBegin()
	assertion, _ = device.Login(options, testauthn.NoFault)
	if r := e.loginFinish(assertion, ceremony); r.status != http.StatusUnauthorized {
		t.Fatalf("disabled user logged in again: %d", r.status)
	}
}

func TestPortalCookiesAreStrippedBeforeForwarding(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Add("Cookie", "app=1; __Host-huisclos-session=secret; theme=dark")
	r.Header.Add("Cookie", "__HOST-HUISCLOS-ceremony=x")
	StripPortalCookies(r)
	if got := r.Header.Values("Cookie"); len(got) != 1 || got[0] != "app=1; theme=dark" {
		t.Fatalf("unexpected forwarded cookies %q", got)
	}
	only := httptest.NewRequest(http.MethodGet, "/", nil)
	only.Header.Set("Cookie", "__Host-huisclos-session=secret")
	StripPortalCookies(only)
	if _, present := only.Header["Cookie"]; present {
		t.Fatal("empty Cookie header forwarded")
	}
	if e := newEnv(t); e.authorize("", nil) == nil {
		t.Fatal("request without session authorized")
	}
}

// Anonymous ceremony starts write state: each client address has a budget,
// and a refused start creates no ceremony (no cookie, no row to consume).
func TestCeremonyStartsAreRateLimitedPerClient(t *testing.T) {
	e := newEnv(t)
	e.svc.ceremonyLimiter = newOverflowRateLimiter(3, ceremonyRateWindow, ceremonyRateEntries, ceremonyRateOverflow)
	from := func(address string) func(*http.Request) {
		return func(r *http.Request) { r.RemoteAddr = address }
	}
	login := identity.PortalPrefix + "api/login/begin"
	for i := range 3 {
		if r := e.do(http.MethodPost, login, []byte("{}"), from("192.0.2.1:1000")); r.status != http.StatusOK {
			t.Fatalf("login begin %d: %d %s", i, r.status, r.body)
		}
	}
	r := e.do(http.MethodPost, login, []byte("{}"), from("192.0.2.1:2000"))
	if r.status != http.StatusTooManyRequests || errorCode(t, r) != "rate_limited" || r.header.Get("Retry-After") == "" {
		t.Fatalf("login begin over budget: %d %s", r.status, r.body)
	}
	for _, cookie := range r.cookies {
		if cookie.Name == CeremonyCookie {
			t.Fatal("a refused start created a ceremony")
		}
	}
	// Enrollment starts share the budget, before the link is even looked up.
	_, secret := e.invite("limited", time.Hour)
	if r := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/begin", []byte(`{"secret":"`+secret+`"}`), from("192.0.2.1:3000")); r.status != http.StatusTooManyRequests {
		t.Fatalf("enroll begin over budget: %d %s", r.status, r.body)
	}
	if r := e.do(http.MethodPost, identity.PortalPrefix+"api/enroll/begin", []byte(`{"secret":"`+secret+`"}`), from("192.0.2.2:1000")); r.status != http.StatusOK {
		t.Fatalf("another client was limited: %d %s", r.status, r.body)
	}
}

// A full table does not lock new clients out: they share one overflow budget.
func TestRateLimiterOverflowSharesOneBudget(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newOverflowRateLimiter(5, time.Minute, 1, 2)
	l.now = func() time.Time { return now }
	if !l.allow("a") {
		t.Fatal("first key refused")
	}
	if !l.allow("b") || !l.allow("c") || l.allow("d") {
		t.Fatal("overflow budget not shared or not enforced")
	}
	if len(l.entries) != 1 {
		t.Fatalf("overflow keys entered the table: %d", len(l.entries))
	}
	if !l.allow("a") {
		t.Fatal("a tracked key was charged to the overflow budget")
	}
	now = now.Add(time.Minute)
	if !l.allow("d") || !l.allow("e") {
		t.Fatal("expired windows were not reclaimed")
	}
	if strict := newRateLimiter(5, time.Minute, 1); !strict.allow("a") || strict.allow("b") {
		t.Fatal("a limiter without overflow admitted a new key into a full table")
	}
}
