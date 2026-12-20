package accessguard

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/iNem0o/huisclos/internal/access"
	"github.com/iNem0o/huisclos/internal/state"
)

func TestWebhooksForwardTheExactVerifiedBody(t *testing.T) {
	ctx := context.Background()
	app := initializedApp(t)
	key := filepath.Join(filepath.Dir(app.Database), "webhook.key")
	if err := os.WriteFile(key, bytes.Repeat([]byte{7}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	app.WebhookKeyFile = key
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	store := app.stateStore()
	operator := state.Actor{UID: uint32(os.Geteuid())}
	write := state.Permission{Service: "demo", Action: "write", Resource: "/hooks"}
	owner, _ := store.CreateUser(ctx, operator, state.UserInput{Username: "hook-owner"})
	invitation, _, _ := store.CreateInvitation(ctx, operator, owner.ID, time.Hour)
	ceremony, _ := store.CreateCeremony(ctx, state.CeremonyInput{Kind: state.CeremonyEnroll, UserID: owner.ID, InvitationID: invitation.ID, Data: []byte("{}"), TTL: time.Minute})
	if _, err := store.CompleteEnrollment(ctx, ceremony, state.NewCredential{ID: []byte("k"), Name: "P", PublicKey: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	role, _ := store.CreateRole(ctx, operator, state.RoleInput{Name: "writers", Permissions: []state.Permission{write}})
	if _, err := store.SetUserRoles(ctx, operator, owner.ID, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	_, gitlabSecret, err := store.CreateWebhook(ctx, operator, nil, owner.ID, state.WebhookInput{Name: "gl", Audience: "demo", Provider: state.ProviderGitLabToken, Method: "POST", Path: "/hooks/gitlab"})
	if err != nil {
		t.Fatal(err)
	}
	_, githubSecret, err := store.CreateWebhook(ctx, operator, app.webhookSealer(), owner.ID, state.WebhookInput{Name: "gh", Audience: "demo", Provider: state.ProviderGitHubHMAC, Method: "POST", Path: "/hooks/github"})
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := access.NewPolicy(nil)
	guard := &Middleware{Permission: &write, AcceptWebhooks: true, AcceptTokens: true, policy: policy, control: app}
	body := []byte("{ \"ref\" : \"refs/heads/main\",\n\t\"é\": [1, 2] }")
	serve := func(path string, headers map[string]string, payload []byte) (int, []byte, http.Header) {
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload))
		for name, value := range headers {
			r.Header.Add(name, value)
		}
		w := httptest.NewRecorder()
		var received []byte
		var forwarded http.Header
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			received, _ = io.ReadAll(r.Body)
			forwarded = r.Header.Clone()
			w.WriteHeader(http.StatusNoContent)
			return nil
		})
		if err := guard.ServeHTTP(w, r, next); err != nil {
			t.Fatal(err)
		}
		return w.Code, received, forwarded
	}
	status, received, forwarded := serve("/hooks/gitlab", map[string]string{"X-Gitlab-Token": gitlabSecret}, body)
	if status != http.StatusNoContent || !bytes.Equal(received, body) || forwarded.Get("X-Gitlab-Token") != "" || forwarded.Get(AuthMethodHeader) != "webhook" {
		t.Fatalf("gitlab delivery: %d %q %v", status, received, forwarded)
	}
	mac := hmac.New(sha256.New, []byte(githubSecret))
	mac.Write(body)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	status, received, forwarded = serve("/hooks/github", map[string]string{"X-Hub-Signature-256": signature}, body)
	if status != http.StatusNoContent || !bytes.Equal(received, body) || forwarded.Get("X-Hub-Signature-256") != signature {
		t.Fatalf("github delivery: %d %q", status, received)
	}
	for name, c := range map[string]struct {
		path    string
		headers map[string]string
		payload []byte
		status  int
	}{
		"altered body":   {"/hooks/github", map[string]string{"X-Hub-Signature-256": signature}, append([]byte{' '}, body...), http.StatusUnauthorized},
		"wrong path":     {"/hooks/other", map[string]string{"X-Gitlab-Token": gitlabSecret}, body, http.StatusUnauthorized},
		"two proofs":     {"/hooks/gitlab", map[string]string{"X-Gitlab-Token": gitlabSecret, "X-Hub-Signature-256": signature}, body, http.StatusBadRequest},
		"webhook+token":  {"/hooks/gitlab", map[string]string{"X-Gitlab-Token": gitlabSecret, TokenHeader: "hct_x"}, body, http.StatusBadRequest},
		"oversized body": {"/hooks/gitlab", map[string]string{"X-Gitlab-Token": gitlabSecret}, bytes.Repeat([]byte("a"), MaxWebhookBody+1), http.StatusRequestEntityTooLarge},
	} {
		if status, _, _ := serve(c.path, c.headers, c.payload); status != c.status {
			t.Errorf("%s: %d, want %d", name, status, c.status)
		}
	}
}
