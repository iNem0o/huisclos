package accessguard

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/iNem0o/huisclos/internal/access"
	"github.com/iNem0o/huisclos/internal/state"
	_ "modernc.org/sqlite"
)

// TestAgedSessionCookieIsRenewedThroughTheGuard drives a protected request
// with a session older than state.SessionRenewal: the guard forwards it,
// sets a rotated __Host- cookie on the response, strips every huisclos
// cookie from the upstream request, and both tokens work during the grace.
func TestAgedSessionCookieIsRenewedThroughTheGuard(t *testing.T) {
	app := initializedApp(t)
	app.RPID, app.RPDisplayName, app.RPOrigins = "example.test", "Example", []string{"https://example.test"}
	read := state.Permission{Service: "demo", Action: "read", Resource: "/documents"}
	owner := activeOwner(t, app.Database, read)
	token := openSession(t, app.Database, owner.ID)
	hash := sha256.Sum256([]byte(token))
	db, err := sql.Open("sqlite", app.Database)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE sessions SET created_at=? WHERE id_hash=?",
		time.Now().UTC().Add(-state.SessionRenewal-time.Minute).Format("2006-01-02T15:04:05.000000000Z"), hex.EncodeToString(hash[:])); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	policy, _ := access.NewPolicy(nil)
	guard := &Middleware{Permission: &read, policy: policy, control: app}
	serve := func(cookie string) (int, http.Header, http.Header) {
		r := httptest.NewRequest(http.MethodGet, "/documents", nil)
		r.Header.Set("Cookie", "__Host-huisclos-session="+cookie+"; app=kept")
		w := httptest.NewRecorder()
		var forwarded http.Header
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			forwarded = r.Header.Clone()
			return nil
		})
		if err := guard.ServeHTTP(w, r, next); err != nil {
			t.Fatal(err)
		}
		return w.Code, w.Header(), forwarded
	}
	status, response, forwarded := serve(token)
	if status != http.StatusOK || forwarded == nil {
		t.Fatalf("aged session refused: %d", status)
	}
	if strings.Contains(forwarded.Get("Cookie"), "huisclos") || !strings.Contains(forwarded.Get("Cookie"), "app=kept") {
		t.Fatalf("upstream cookies: %q", forwarded.Get("Cookie"))
	}
	var renewed *http.Cookie
	for _, cookie := range (&http.Response{Header: response}).Cookies() {
		if cookie.Name == "__Host-huisclos-session" {
			renewed = cookie
		}
	}
	if renewed == nil || renewed.Value == token || !renewed.Secure || !renewed.HttpOnly ||
		renewed.SameSite != http.SameSiteStrictMode || renewed.Path != "/" || renewed.MaxAge <= 0 ||
		renewed.MaxAge > int(state.DefaultSessionPolicy.Absolute/time.Second) {
		t.Fatalf("no correctly scoped renewed cookie: %+v", renewed)
	}
	if status, response, _ := serve(renewed.Value); status != http.StatusOK || response.Get("Set-Cookie") != "" {
		t.Fatalf("renewed token: %d, renewed again: %q", status, response.Get("Set-Cookie"))
	}
	if status, response, _ := serve(token); status != http.StatusOK || response.Get("Set-Cookie") != "" {
		t.Fatalf("old token within its grace: %d, renewed twice: %q", status, response.Get("Set-Cookie"))
	}
}
