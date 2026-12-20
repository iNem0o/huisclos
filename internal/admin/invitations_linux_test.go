package admin

import (
	"net/http"
	"strings"
	"testing"

	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/state"
)

func createPreAuthUser(t *testing.T, f *fixture, name string) state.User {
	t.Helper()
	status, body := request(t, f, http.MethodPost, "/v1/admin/users", `{"username":"`+name+`"}`, nil)
	requireStatus(t, status, http.StatusCreated, body)
	return object[state.User](t, body)
}

func TestUnixAPIRefusesInvitationsWithoutRelyingParty(t *testing.T) {
	f := startFixture(t)
	u := createPreAuthUser(t, f, "alice")
	status, body := request(t, f, http.MethodPost, "/v1/admin/users/"+u.ID+"/invitations", "{}", nil)
	requireStatus(t, status, http.StatusConflict, body)
	if code := object[ErrorResponse](t, body).Error.Code; code != "portal_unconfigured" {
		t.Fatalf("unexpected code %q", code)
	}
}

func TestUnixAPIIssuesSingleUseInvitationLinkOnce(t *testing.T) {
	f := stateFixture(t)
	rp, err := identity.RelyingParty{ID: "example.test", DisplayName: "Example", Origins: []string{"https://auth.example.test"}}.Normalized()
	if err != nil {
		t.Fatal(err)
	}
	f.portal = &rp
	startServer(t, f)
	u := createPreAuthUser(t, f, "bob")

	status, body := request(t, f, http.MethodPost, "/v1/admin/users/"+u.ID+"/invitations", "{}", nil)
	requireStatus(t, status, http.StatusCreated, body)
	issued := object[struct {
		Invitation state.Invitation `json:"invitation"`
		Link       string           `json:"link"`
	}](t, body)
	prefix := "https://auth.example.test" + identity.EnrollPath + "#"
	if !strings.HasPrefix(issued.Link, prefix) || !state.ValidSecret(strings.TrimPrefix(issued.Link, prefix)) {
		t.Fatalf("unexpected enrollment link %q", issued.Link)
	}
	if issued.Invitation.State != state.InvitationPending || issued.Invitation.UserID != u.ID {
		t.Fatalf("unexpected invitation %+v", issued.Invitation)
	}
	secret := strings.TrimPrefix(issued.Link, prefix)

	status, body = request(t, f, http.MethodGet, "/v1/admin/users/"+u.ID+"/invitations", "", nil)
	requireStatus(t, status, http.StatusOK, body)
	if strings.Contains(string(body), secret) || strings.Contains(string(body), state.HashSecret(secret)) {
		t.Fatal("invitation listing exposes the secret or its hash")
	}
	listed := object[struct {
		Items []state.Invitation `json:"items"`
	}](t, body)
	if len(listed.Items) != 1 || listed.Items[0].ID != issued.Invitation.ID {
		t.Fatalf("unexpected listing %+v", listed)
	}

	status, body = request(t, f, http.MethodPost, "/v1/admin/users/"+u.ID+"/invitations/revoke", "{}", nil)
	requireStatus(t, status, http.StatusOK, body)
	if object[state.Invitation](t, body).State != state.InvitationRevoked {
		t.Fatal("invitation not revoked")
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/users/"+u.ID+"/invitations/revoke", "{}", nil)
	requireStatus(t, status, http.StatusNotFound, body)

	for _, path := range []string{"/v1/admin/users/" + u.ID + "/invitations"} {
		status, body = request(t, f, http.MethodPost, path, `{"ttl":"999h"}`, nil)
		requireStatus(t, status, http.StatusBadRequest, body)
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/users/00000000-0000-4000-8000-000000000000/invitations", "{}", nil)
	requireStatus(t, status, http.StatusNotFound, body)
}

func TestUnixAPIActivationResetAndRolePolicy(t *testing.T) {
	f := startFixture(t)
	u := createPreAuthUser(t, f, "carol")
	status, body := request(t, f, http.MethodPost, "/v1/admin/users/"+u.ID+"/activate", "{}", nil)
	requireStatus(t, status, http.StatusConflict, body)
	if code := object[ErrorResponse](t, body).Error.Code; code != "invalid_user_state" {
		t.Fatalf("unexpected code %q", code)
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/users/"+u.ID+"/reset", "{}", nil)
	requireStatus(t, status, http.StatusOK, body)
	if reset := object[state.User](t, body); reset.State != state.PreAuth || reset.AuthEpoch != u.AuthEpoch+1 {
		t.Fatalf("unexpected reset %+v", reset)
	}
	status, body = request(t, f, http.MethodGet, "/v1/admin/users/"+u.ID+"/credentials", "", nil)
	requireStatus(t, status, http.StatusOK, body)
	status, body = request(t, f, http.MethodPost, "/v1/admin/users/"+u.ID+"/credentials/revoke", `{"credential_id":"AQ"}`, nil)
	requireStatus(t, status, http.StatusNotFound, body)
	status, body = request(t, f, http.MethodPost, "/v1/admin/roles", `{"name":"readers"}`, nil)
	requireStatus(t, status, http.StatusCreated, body)
	role := object[state.Role](t, body)
	status, body = request(t, f, http.MethodPut, "/v1/admin/roles/"+role.ID+"/activation", `{"automatic":true}`, nil)
	requireStatus(t, status, http.StatusOK, body)
	if !object[state.Role](t, body).AutomaticActivation {
		t.Fatal("role activation policy not applied")
	}
	for _, input := range []string{"{}", `{"automatic":null}`, `{"automatic":"yes"}`} {
		status, body = request(t, f, http.MethodPut, "/v1/admin/roles/"+role.ID+"/activation", input, nil)
		requireStatus(t, status, http.StatusBadRequest, body)
	}
	status, body = request(t, f, http.MethodPut, "/v1/admin/roles/control.admin/activation", `{"automatic":true}`, nil)
	requireStatus(t, status, http.StatusConflict, body)
}

func TestUnixAPITokensRequireAnActiveOwnerWithinRights(t *testing.T) {
	f := startFixture(t)
	u := createPreAuthUser(t, f, "dave")
	status, body := request(t, f, http.MethodPost, "/v1/admin/users/"+u.ID+"/tokens",
		`{"name":"ci","audience":"demo","scope":[{"service":"demo","action":"read","resource":"/d"}],"ttl_seconds":3600}`, nil)
	requireStatus(t, status, http.StatusConflict, body)
	if code := object[ErrorResponse](t, body).Error.Code; code != "invalid_user_state" {
		t.Fatalf("unexpected code %q", code)
	}
	status, body = request(t, f, http.MethodGet, "/v1/admin/users/"+u.ID+"/tokens", "", nil)
	requireStatus(t, status, http.StatusOK, body)
	status, body = request(t, f, http.MethodPost, "/v1/admin/users/"+u.ID+"/tokens/00000000-0000-4000-8000-000000000000/revoke", "{}", nil)
	requireStatus(t, status, http.StatusNotFound, body)
	status, body = request(t, f, http.MethodPost, "/v1/admin/users/"+u.ID+"/tokens",
		`{"name":"ci","audience":"demo","scope":[{"service":"demo","action":"read","resource":"/*"}]}`, nil)
	requireStatus(t, status, http.StatusBadRequest, body)
}
