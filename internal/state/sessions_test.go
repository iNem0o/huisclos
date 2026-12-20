package state

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// activeWithCredential creates an ACTIVE user owning one credential, the way a
// completed enrollment would leave it (fixture only; no production path).
func activeWithCredential(t *testing.T, s *Store, name string) (User, []byte) {
	t.Helper()
	ctx := context.Background()
	u := user(t, s, name)
	invitation, _, err := s.CreateInvitation(ctx, testActor, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.CreateCeremony(ctx, CeremonyInput{Kind: CeremonyEnroll, UserID: u.ID, InvitationID: invitation.ID, Data: []byte("{}"), TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	id := []byte("credential-" + name)
	enrolled, err := s.CompleteEnrollment(ctx, token, NewCredential{ID: id, Name: "Passkey", PublicKey: []byte{1}, AAGUID: make([]byte, 16), SignCount: 0})
	if err != nil || enrolled.State != Active {
		t.Fatalf("fixture enrollment: %+v %v", enrolled, err)
	}
	return enrolled, id
}

func login(t *testing.T, s *Store, u User, credential []byte, count uint32, p SessionPolicy) string {
	t.Helper()
	ctx := context.Background()
	ceremony, err := s.CreateCeremony(ctx, CeremonyInput{Kind: CeremonyLogin, Data: []byte("{}"), TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	token, principal, err := s.CompleteLogin(ctx, ceremony, LoginProof{UserID: u.ID, CredentialID: credential, SignCount: count}, p)
	if err != nil || principal.User.ID != u.ID || !ValidSecret(token) {
		t.Fatalf("login: %v", err)
	}
	return token
}

func grant(t *testing.T, s *Store, u User, p Permission) {
	t.Helper()
	ctx := context.Background()
	role, err := s.CreateRole(ctx, testActor, RoleInput{Name: "readers-" + u.Username, Permissions: []Permission{p}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
}

var readDocs = Permission{Service: "demo", Action: "read", Resource: "/documents"}

func TestSessionAuthorizesOnlyCurrentExactPermissions(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	u, credential := activeWithCredential(t, s, "reader")
	token := login(t, s, u, credential, 1, DefaultSessionPolicy)
	if p, err := s.AuthorizeSession(ctx, token, nil, DefaultSessionPolicy); err != nil || p.User.ID != u.ID {
		t.Fatalf("valid session refused: %v", err)
	}
	if _, err := s.AuthorizeSession(ctx, token, &readDocs, DefaultSessionPolicy); !errors.Is(err, ErrForbidden) {
		t.Fatalf("permission granted without a role: %v", err)
	}
	grant(t, s, u, readDocs)
	if _, err := s.AuthorizeSession(ctx, token, &readDocs, DefaultSessionPolicy); err != nil {
		t.Fatalf("granted permission refused: %v", err)
	}
	for _, other := range []Permission{
		{Service: "demo", Action: "write", Resource: "/documents"},
		{Service: "demo", Action: "read", Resource: "/documents/"},
		{Service: "other", Action: "read", Resource: "/documents"},
	} {
		if _, err := s.AuthorizeSession(ctx, token, &other, DefaultSessionPolicy); !errors.Is(err, ErrForbidden) {
			t.Fatalf("non-exact permission %+v granted: %v", other, err)
		}
	}
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, []string{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeSession(ctx, token, &readDocs, DefaultSessionPolicy); !errors.Is(err, ErrForbidden) {
		t.Fatalf("removed role still grants access: %v", err)
	}
}

func TestSessionsDieWithUserEpochOrStateGeneration(t *testing.T) {
	ctx := context.Background()
	for name, invalidate := range map[string]func(*Store, User){
		"disabled": func(s *Store, u User) {
			if _, err := s.DisableUser(ctx, testActor, u.ID); err != nil {
				t.Fatal(err)
			}
		},
		"epoch": func(s *Store, u User) {
			if _, err := s.db.Exec("UPDATE users SET auth_epoch=auth_epoch+1 WHERE id=?", u.ID); err != nil {
				t.Fatal(err)
			}
		},
		"generation": func(s *Store, _ User) {
			if _, err := s.db.Exec("UPDATE meta SET value='00000000-0000-4000-8000-0000000000aa' WHERE key='generation'"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := fixture(t)
			u, credential := activeWithCredential(t, s, "victim")
			token := login(t, s, u, credential, 1, DefaultSessionPolicy)
			invalidate(s, u)
			if _, err := s.AuthorizeSession(ctx, token, nil, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
				t.Fatalf("session survived %s: %v", name, err)
			}
			var remaining int
			if err := s.db.QueryRow("SELECT count(*) FROM sessions").Scan(&remaining); err != nil || remaining != 0 {
				t.Fatalf("invalidated session row kept: %d %v", remaining, err)
			}
		})
	}
}

func TestSessionsExpireAbsolutelyAndOnInactivity(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	u, credential := activeWithCredential(t, s, "sleeper")
	short := SessionPolicy{Absolute: 20 * time.Millisecond, Idle: 20 * time.Millisecond}
	token := login(t, s, u, credential, 1, short)
	time.Sleep(40 * time.Millisecond)
	if _, err := s.AuthorizeSession(ctx, token, nil, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absolute expiry ignored: %v", err)
	}
	idle := login(t, s, u, credential, 2, SessionPolicy{Absolute: time.Hour, Idle: time.Hour})
	time.Sleep(30 * time.Millisecond)
	if _, err := s.AuthorizeSession(ctx, idle, nil, SessionPolicy{Absolute: time.Hour, Idle: 10 * time.Millisecond}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("idle expiry ignored: %v", err)
	}
}

func TestLoginRequiresActiveUserAndOwnedActiveCredentialOnce(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	u, credential := activeWithCredential(t, s, "owner")
	other, otherCredential := activeWithCredential(t, s, "other")
	ceremony, err := s.CreateCeremony(ctx, CeremonyInput{Kind: CeremonyLogin, Data: []byte("{}"), TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CompleteLogin(ctx, ceremony, LoginProof{UserID: u.ID, CredentialID: otherCredential, SignCount: 1}, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("login with another user's credential: %v", err)
	}
	// A failed finalization rolls back atomically; the portal then discards the
	// ceremony, after which it can never complete.
	if err := s.DiscardCeremony(ctx, ceremony); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CompleteLogin(ctx, ceremony, LoginProof{UserID: u.ID, CredentialID: credential, SignCount: 1}, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a discarded login ceremony completed: %v", err)
	}
	if _, err := s.db.Exec("UPDATE webauthn_credentials SET state='REVOKED' WHERE id=?", credential); err != nil {
		t.Fatal(err)
	}
	ceremony, _ = s.CreateCeremony(ctx, CeremonyInput{Kind: CeremonyLogin, Data: []byte("{}"), TTL: time.Minute})
	if _, _, err := s.CompleteLogin(ctx, ceremony, LoginProof{UserID: u.ID, CredentialID: credential, SignCount: 2}, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked credential logged in: %v", err)
	}
	if _, _, err := s.LoginCandidate(ctx, u.ID); err != nil {
		t.Fatalf("active user without usable key must still resolve: %v", err)
	}
	if _, err := s.DisableUser(ctx, testActor, other.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LoginCandidate(ctx, other.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled user is a login candidate: %v", err)
	}
	enrollToken, _ := s.CreateCeremony(ctx, CeremonyInput{Kind: CeremonyEnroll, UserID: u.ID, InvitationID: "", Data: []byte("{}"), TTL: time.Minute})
	if enrollToken != "" {
		t.Fatal("an enroll ceremony without invitation was accepted by the schema")
	}
}

func TestCounterRegressionIsAuditedAndLogoutRevokes(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	u, credential := activeWithCredential(t, s, "cloned")
	_ = login(t, s, u, credential, 5, DefaultSessionPolicy)
	token := login(t, s, u, credential, 3, DefaultSessionPolicy)
	events, err := s.Audit(ctx, 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		found = found || (event.Action == "credential.counter_regression" && event.TargetID == u.ID)
	}
	if !found {
		t.Fatal("counter regression was not audited")
	}
	if err := s.RevokeSession(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeSession(ctx, token, nil, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("logged-out session still valid: %v", err)
	}
	if err := s.RevokeSession(ctx, strings.Repeat("D", 43)); err != nil {
		t.Fatalf("unknown token logout: %v", err)
	}
	for _, bad := range []string{"", "short", strings.Repeat("E", 43)} {
		if _, err := s.AuthorizeSession(ctx, bad, nil, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
			t.Fatalf("bogus token %q accepted: %v", bad, err)
		}
	}
}
