package portal

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/state"
)

func TestSelfServiceTokensAreFreshlyAuthorizedAndBounded(t *testing.T) {
	e := newEnv(t)
	u, device := e.enrolled("alice")
	read := state.Permission{Service: "demo", Action: "read", Resource: "/documents"}
	role, err := e.store.CreateRole(context.Background(), operator, state.RoleInput{Name: "readers", Permissions: []state.Permission{read}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.SetUserRoles(context.Background(), operator, u.ID, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	token := e.session(device)
	create := func(scope string) reply {
		return e.sessionCall("tokens/create", token, "", []byte(`{"name":"ci","audience":"demo","scope":`+scope+`,"ttl_days":7}`))
	}
	if r := create(`[{"service":"demo","action":"admin","resource":"/"}]`); r.status != http.StatusForbidden || errorCode(t, r) != "scope_exceeds_rights" {
		t.Fatalf("delegated a permission the user does not hold: %d %s", r.status, r.body)
	}
	r := create(`[{"service":"demo","action":"read","resource":"/documents"}]`)
	if r.status != http.StatusCreated {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	var created struct {
		Token  state.TokenInfo `json:"token"`
		Secret string          `json:"secret"`
	}
	if err := json.Unmarshal(r.body, &created); err != nil || !strings.HasPrefix(created.Secret, "hct_") {
		t.Fatalf("created: %s", r.body)
	}
	if _, err := e.store.AuthorizeToken(context.Background(), created.Secret, read); err != nil {
		t.Fatalf("issued token refused: %v", err)
	}
	list := e.do(http.MethodGet, identity.PortalPrefix+"api/tokens", nil, withCookie(SessionCookie, token))
	if list.status != http.StatusOK || strings.Contains(string(list.body), created.Secret) {
		t.Fatalf("listing: %d or secret exposed", list.status)
	}
	rotate := e.sessionCall("tokens/rotate", token, "", []byte(`{"id":"`+created.Token.ID+`","grace_seconds":0}`))
	if rotate.status != http.StatusOK {
		t.Fatalf("rotate: %d %s", rotate.status, rotate.body)
	}
	if _, err := e.store.AuthorizeToken(context.Background(), created.Secret, read); err == nil {
		t.Fatal("rotated-out secret still valid")
	}
	if r := e.sessionCall("tokens/revoke", token, "", []byte(`{"id":"`+created.Token.ID+`"}`)); r.status != http.StatusOK {
		t.Fatalf("revoke: %d %s", r.status, r.body)
	}
	e.svc.freshness = time.Nanosecond
	if r := create(`[{"service":"demo","action":"read","resource":"/documents"}]`); r.status != http.StatusForbidden || errorCode(t, r) != "reauthentication_required" {
		t.Fatalf("stale session created a token: %d %s", r.status, r.body)
	}
	if r := e.do(http.MethodGet, identity.PortalPrefix+"api/tokens", nil, nil); r.status != http.StatusUnauthorized {
		t.Fatalf("token listing without session: %d", r.status)
	}
	// A machine token is never a portal credential (no access to self-service).
	if r := e.do(http.MethodGet, identity.PortalPrefix+"api/account", nil, func(r *http.Request) { r.Header.Set("Huisclos-Token", created.Secret) }); r.status != http.StatusUnauthorized {
		t.Fatalf("machine token opened the account API: %d", r.status)
	}
}

func TestAccountListsAndRevokesOwnMachineCredentials(t *testing.T) {
	e := newEnv(t)
	u, device := e.enrolled("carol")
	other, _ := e.enrolled("mallory")
	hook, _, err := e.store.CreateWebhook(context.Background(), operator, nil, u.ID, state.WebhookInput{Name: "gl", Audience: "demo", Provider: state.ProviderGitLabToken, Method: "POST", Path: "/hooks"})
	if err != nil {
		t.Fatal(err)
	}
	foreign, _, err := e.store.CreateWebhook(context.Background(), operator, nil, other.ID, state.WebhookInput{Name: "gl", Audience: "demo", Provider: state.ProviderGitLabToken, Method: "POST", Path: "/hooks2"})
	if err != nil {
		t.Fatal(err)
	}
	token := e.session(device)
	list := e.do(http.MethodGet, identity.PortalPrefix+"api/machines", nil, withCookie(SessionCookie, token))
	if list.status != http.StatusOK || !strings.Contains(string(list.body), hook.ID) || strings.Contains(string(list.body), foreign.ID) {
		t.Fatalf("machine inventory: %d %s", list.status, list.body)
	}
	if r := e.sessionCall("machines/revoke", token, "", []byte(`{"kind":"webhook","id":"`+foreign.ID+`"}`)); r.status != http.StatusNotFound {
		t.Fatalf("revoked another user's webhook: %d", r.status)
	}
	if r := e.sessionCall("machines/revoke", token, "", []byte(`{"kind":"webhook","id":"`+hook.ID+`"}`)); r.status != http.StatusOK {
		t.Fatalf("revoke own webhook: %d %s", r.status, r.body)
	}
	if r := e.sessionCall("machines/revoke", token, "", []byte(`{"kind":"other","id":"`+hook.ID+`"}`)); r.status != http.StatusBadRequest {
		t.Fatalf("unknown kind: %d", r.status)
	}
}
