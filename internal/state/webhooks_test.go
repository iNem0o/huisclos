package state

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"testing"
)

func sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func testSealer(t *testing.T, fill byte) *Sealer {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = fill
	}
	sealer, err := NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	return sealer
}

var hookPermission = Permission{Service: "demo", Action: "write", Resource: "/documents"}

func TestGitLabTokenWebhooksAreRouteAndOwnerBound(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	info, secret, err := s.CreateWebhook(ctx, testActor, nil, u.ID, WebhookInput{Name: "gitlab", Audience: "demo", Provider: ProviderGitLabToken, Method: "POST", Path: "/hooks/gitlab"})
	if err != nil || !ValidSecret(secret) {
		t.Fatalf("create: %+v %v", info, err)
	}
	delivery := WebhookDelivery{Method: "POST", Path: "/hooks/gitlab", Token: secret, Body: []byte(`{"object_kind":"push"}`)}
	if p, err := s.AuthorizeWebhook(ctx, nil, delivery, hookPermission); err != nil || p.WebhookID != info.ID {
		t.Fatalf("valid delivery refused: %v", err)
	}
	for name, mutate := range map[string]func(*WebhookDelivery){
		"wrong path":   func(d *WebhookDelivery) { d.Path = "/hooks/other" },
		"wrong method": func(d *WebhookDelivery) { d.Method = "PUT" },
		"wrong secret": func(d *WebhookDelivery) { d.Token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
		"no proof":     func(d *WebhookDelivery) { d.Token = "" },
		"both proofs":  func(d *WebhookDelivery) { d.Signature = "sha256=00" },
	} {
		d := delivery
		mutate(&d)
		if _, err := s.AuthorizeWebhook(ctx, nil, d, hookPermission); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	if _, err := s.AuthorizeWebhook(ctx, nil, delivery, Permission{Service: "other", Action: "write", Resource: "/documents"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("webhook used for another audience: %v", err)
	}
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, []string{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeWebhook(ctx, nil, delivery, hookPermission); !errors.Is(err, ErrForbidden) {
		t.Fatalf("webhook survived its owner's role removal: %v", err)
	}
	if err := s.RevokeWebhook(ctx, testActor, u.ID, info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeWebhook(ctx, nil, delivery, hookPermission); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked webhook accepted: %v", err)
	}
	for name, input := range map[string]WebhookInput{
		"get":        {Name: "x", Audience: "demo", Provider: ProviderGitLabToken, Method: "GET", Path: "/h"},
		"relative":   {Name: "x", Audience: "demo", Provider: ProviderGitLabToken, Method: "POST", Path: "h"},
		"wildcard":   {Name: "x", Audience: "demo", Provider: ProviderGitLabToken, Method: "POST", Path: "/hooks/*"},
		"traversal":  {Name: "x", Audience: "demo", Provider: ProviderGitLabToken, Method: "POST", Path: "/a/../h"},
		"provider":   {Name: "x", Audience: "demo", Provider: "anything", Method: "POST", Path: "/h"},
		"control":    {Name: "x", Audience: "control", Provider: ProviderGitLabToken, Method: "POST", Path: "/h"},
		"query path": {Name: "x", Audience: "demo", Provider: ProviderGitLabToken, Method: "POST", Path: "/h?x=1"},
	} {
		if _, _, err := s.CreateWebhook(ctx, testActor, nil, u.ID, input); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

func TestGitHubHMACWebhooksVerifyExactBytesWithSealedSecret(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	input := WebhookInput{Name: "github", Audience: "demo", Provider: ProviderGitHubHMAC, Method: "POST", Path: "/hooks/github"}
	if _, _, err := s.CreateWebhook(ctx, testActor, nil, u.ID, input); !errors.Is(err, ErrNoSealer) {
		t.Fatalf("HMAC webhook without a key: %v", err)
	}
	sealer := testSealer(t, 1)
	info, secret, err := s.CreateWebhook(ctx, testActor, sealer, u.ID, input)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("{\"zen\": \"Keep it logically awesome.\",\n \"é\": 1}")
	delivery := WebhookDelivery{Method: "POST", Path: "/hooks/github", Signature: sign(secret, body), Body: body}
	if p, err := s.AuthorizeWebhook(ctx, sealer, delivery, hookPermission); err != nil || p.WebhookID != info.ID {
		t.Fatalf("valid signature refused: %v", err)
	}
	altered := delivery
	altered.Body = []byte("{\"zen\":\"Keep it logically awesome.\",\"é\":1}")
	if _, err := s.AuthorizeWebhook(ctx, sealer, altered, hookPermission); !errors.Is(err, ErrNotFound) {
		t.Fatal("re-serialized body accepted")
	}
	if _, err := s.AuthorizeWebhook(ctx, testSealer(t, 2), delivery, hookPermission); !errors.Is(err, ErrNotFound) {
		t.Fatal("signature verified with a different key")
	}
	if _, _, err := s.CreateWebhook(ctx, testActor, sealer, u.ID, input); !errors.Is(err, ErrConflict) {
		t.Fatalf("two HMAC webhooks on one route: %v", err)
	}
	// A sealed secret is bound to its row: it cannot be opened as another ID.
	var sealed []byte
	if err := s.db.QueryRow("SELECT sealed_secret FROM webhooks WHERE id=?", info.ID).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if _, err := sealer.open("00000000-0000-4000-8000-000000000000", sealed); !errors.Is(err, ErrIntegrity) {
		t.Fatal("sealed secret opened under another record ID")
	}
	if _, err := s.ResetUser(ctx, testActor, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeWebhook(ctx, sealer, delivery, hookPermission); !errors.Is(err, ErrNotFound) {
		t.Fatal("reset did not revoke the webhook")
	}
}

func TestWebhookKeyFileIsCreatedOnceAndPrivately(t *testing.T) {
	dir := privateTempDir(t)
	path := dir + "/webhook.key"
	if err := CreateSealerFile(path); err != nil {
		t.Fatal(err)
	}
	if err := CreateSealerFile(path); !errors.Is(err, ErrExists) {
		t.Fatalf("existing key overwritten: %v", err)
	}
	if _, err := LoadSealerFile(path); err != nil {
		t.Fatalf("created key unusable: %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSealerFile(path); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("group-readable key accepted: %v", err)
	}
}
