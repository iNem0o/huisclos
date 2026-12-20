package state

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var writeDocs = Permission{Service: "demo", Action: "write", Resource: "/documents"}

func tokenFixture(t *testing.T) (*Store, User) {
	t.Helper()
	s, _ := fixture(t)
	u, _ := activeWithCredential(t, s, "machine-owner")
	role, err := s.CreateRole(context.Background(), testActor, RoleInput{Name: "docs", Permissions: []Permission{readDocs, writeDocs}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetUserRoles(context.Background(), testActor, u.ID, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	return s, u
}

func TestTokenRightsAreTheIntersectionOfScopeOwnerAndRoute(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	info, token, err := s.CreateToken(ctx, testActor, u.ID, TokenInput{Name: "ci", Audience: "demo", Scope: []Permission{readDocs}, TTL: time.Hour})
	if err != nil || !strings.HasPrefix(token, "hct_") || info.State != "ACTIVE" {
		t.Fatalf("issuance: %+v %v", info, err)
	}
	if p, err := s.AuthorizeToken(ctx, token, readDocs); err != nil || p.User.ID != u.ID || p.TokenID != info.ID {
		t.Fatalf("valid token refused: %v", err)
	}
	if _, err := s.AuthorizeToken(ctx, token, writeDocs); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token used beyond its frozen scope: %v", err)
	}
	other := Permission{Service: "other", Action: "read", Resource: "/documents"}
	if _, err := s.AuthorizeToken(ctx, token, other); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token used for another audience: %v", err)
	}
	// Removing the owner's role removes the token's effective right.
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, []string{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeToken(ctx, token, readDocs); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token survived its owner's role removal: %v", err)
	}
	// An owner who is no longer ACTIVE has no machine access at all.
	if _, err := s.DisableUser(ctx, testActor, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeToken(ctx, token, readDocs); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token of a disabled owner accepted: %v", err)
	}
}

func TestTokenScopeIsBoundedAtIssuance(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	admin := Permission{Service: "demo", Action: "admin", Resource: "/"}
	if _, _, err := s.CreateToken(ctx, testActor, u.ID, TokenInput{Name: "x", Audience: "demo", Scope: []Permission{admin}, TTL: time.Hour}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token scope wider than the owner's rights: %v", err)
	}
	for name, input := range map[string]TokenInput{
		"empty scope":      {Name: "x", Audience: "demo", TTL: time.Hour},
		"foreign audience": {Name: "x", Audience: "other", Scope: []Permission{readDocs}, TTL: time.Hour},
		"control audience": {Name: "x", Audience: "control", Scope: []Permission{{Service: "control", Action: "a", Resource: "/"}}, TTL: time.Hour},
		"wildcard":         {Name: "x", Audience: "demo", Scope: []Permission{{Service: "demo", Action: "read", Resource: "/*"}}, TTL: time.Hour},
		"duplicate":        {Name: "x", Audience: "demo", Scope: []Permission{readDocs, readDocs}, TTL: time.Hour},
		"too long":         {Name: "x", Audience: "demo", Scope: []Permission{readDocs}, TTL: MaxTokenTTL + time.Hour},
		"no name":          {Audience: "demo", Scope: []Permission{readDocs}, TTL: time.Hour},
	} {
		if _, _, err := s.CreateToken(ctx, testActor, u.ID, input); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	// A role granted later does not widen an existing token.
	info, token, err := s.CreateToken(ctx, testActor, u.ID, TokenInput{Name: "narrow", Audience: "demo", Scope: []Permission{readDocs}, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	role, _ := s.CreateRole(ctx, testActor, RoleInput{Name: "admins", Permissions: []Permission{admin}})
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, append(append([]string{}, u.RoleIDs...), role.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeToken(ctx, token, admin); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token %s widened by a later role: %v", info.ID, err)
	}
	pending := user(t, s, "pending")
	if _, _, err := s.CreateToken(ctx, testActor, pending.ID, TokenInput{Name: "x", Audience: "demo", Scope: []Permission{readDocs}, TTL: time.Hour}); !errors.Is(err, ErrUserState) {
		t.Fatalf("token issued for a non-ACTIVE owner: %v", err)
	}
}

func TestTokenRotationRevocationAndExpiry(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	info, first, err := s.CreateToken(ctx, testActor, u.ID, TokenInput{Name: "agent", Audience: "demo", Scope: []Permission{readDocs}, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	rotated, second, err := s.RotateToken(ctx, testActor, u.ID, info.ID, time.Minute)
	if err != nil || rotated.RotationGraceUntil == nil || second == first {
		t.Fatalf("rotation with grace: %+v %v", rotated, err)
	}
	for _, token := range []string{first, second} {
		if _, err := s.AuthorizeToken(ctx, token, readDocs); err != nil {
			t.Fatalf("token refused during the grace window: %v", err)
		}
	}
	_, third, err := s.RotateToken(ctx, testActor, u.ID, info.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{first, second} {
		if _, err := s.AuthorizeToken(ctx, token, readDocs); !errors.Is(err, ErrNotFound) {
			t.Fatalf("replaced secret still accepted: %v", err)
		}
	}
	if _, err := s.AuthorizeToken(ctx, third, readDocs); err != nil {
		t.Fatalf("new secret refused: %v", err)
	}
	if err := s.RevokeToken(ctx, testActor, u.ID, info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeToken(ctx, third, readDocs); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked token accepted: %v", err)
	}
	if err := s.RevokeToken(ctx, testActor, u.ID, info.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double revocation: %v", err)
	}
	_, short, err := s.CreateToken(ctx, testActor, u.ID, TokenInput{Name: "short", Audience: "demo", Scope: []Permission{readDocs}, TTL: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	if _, err := s.AuthorizeToken(ctx, short, readDocs); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired token accepted: %v", err)
	}
	if _, _, err := s.RotateToken(ctx, testActor, u.ID, info.ID, 2*time.Hour); !errors.Is(err, ErrInvalid) {
		t.Fatalf("excessive grace accepted: %v", err)
	}
}

func TestForgedTokensAndResetRevokeEverything(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	_, token, err := s.CreateToken(ctx, testActor, u.ID, TokenInput{Name: "ci", Audience: "demo", Scope: []Permission{readDocs}, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	tampered := token[:len(token)-1] + map[bool]string{true: "A", false: "B"}[token[len(token)-1] != 'A']
	for _, forged := range []string{"", "Bearer " + token, token + " ", strings.ToUpper(token), "hct_short", tampered, strings.Replace(token, "hct_", "hcx_", 1)} {
		if _, err := s.AuthorizeToken(ctx, forged, readDocs); !errors.Is(err, ErrNotFound) {
			t.Fatalf("forged token %q accepted: %v", forged, err)
		}
	}
	list, err := s.ListTokens(ctx, u.ID)
	if err != nil || len(list) != 1 || strings.Contains(list[0].Name, "hct_") {
		t.Fatalf("listing: %+v %v", list, err)
	}
	if _, err := s.ResetUser(ctx, testActor, u.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.ListTokens(ctx, u.ID); list[0].State != "REVOKED" {
		t.Fatal("reset did not revoke machine tokens")
	}
}
