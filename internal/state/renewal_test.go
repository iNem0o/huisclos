package state

import (
	"context"
	"errors"
	"testing"
	"time"
)

func backdate(t *testing.T, s *Store, token, column string, at time.Time) {
	t.Helper()
	if _, err := s.db.Exec("UPDATE sessions SET "+column+"=? WHERE id_hash=?", formatFixed(at), HashSecret(token)); err != nil {
		t.Fatal(err)
	}
}

func TestSessionRenewalRotatesTheTokenAndKeepsAuthTime(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	u, credential := activeWithCredential(t, s, "renewer")
	grant(t, s, u, readDocs)
	first := login(t, s, u, credential, 1, DefaultSessionPolicy)
	original, err := s.AuthorizeSession(ctx, first, &readDocs, DefaultSessionPolicy)
	if err != nil || original.Lineage != HashSecret(first) {
		t.Fatalf("lineage of a fresh session: %+v %v", original, err)
	}
	if renewed, _, err := s.RenewSession(ctx, first); err != nil || renewed != "" {
		t.Fatalf("a young token was renewed: %q %v", renewed, err)
	}

	backdate(t, s, first, "created_at", time.Now().Add(-SessionRenewal-time.Minute))
	second, expires, err := s.RenewSession(ctx, first)
	if err != nil || !ValidSecret(second) || second == first {
		t.Fatalf("due renewal: %v", err)
	}
	renewedPrincipal, err := s.AuthorizeSession(ctx, second, &readDocs, DefaultSessionPolicy)
	if err != nil || renewedPrincipal.Lineage != original.Lineage || !renewedPrincipal.AuthTime.Equal(original.AuthTime) {
		t.Fatalf("renewal changed the authentication: %+v %v", renewedPrincipal, err)
	}
	if expires.Sub(original.AuthTime) > DefaultSessionPolicy.Absolute+time.Second {
		t.Fatal("renewal extended the absolute lifetime")
	}
	// The old token keeps working during the grace period, is never renewed
	// twice, and stops working once its grace has passed.
	if _, err := s.AuthorizeSession(ctx, first, &readDocs, DefaultSessionPolicy); err != nil {
		t.Fatalf("old token refused within its grace: %v", err)
	}
	if again, _, err := s.RenewSession(ctx, first); err != nil || again != "" {
		t.Fatalf("retired token renewed again: %q %v", again, err)
	}
	backdate(t, s, first, "expires_at", time.Now().Add(-time.Second))
	if _, err := s.AuthorizeSession(ctx, first, &readDocs, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old token valid after its grace: %v", err)
	}
	if _, err := s.AuthorizeLineage(ctx, original.Lineage, &readDocs, DefaultSessionPolicy); err != nil {
		t.Fatalf("open flows lose the session after a renewal: %v", err)
	}
}

func TestLineageFollowsRightsAndLogoutEndsEveryToken(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	u, credential := activeWithCredential(t, s, "lineage")
	grant(t, s, u, readDocs)
	first := login(t, s, u, credential, 1, DefaultSessionPolicy)
	principal, _ := s.AuthorizeSession(ctx, first, &readDocs, DefaultSessionPolicy)
	backdate(t, s, first, "created_at", time.Now().Add(-SessionRenewal-time.Minute))
	second, _, err := s.RenewSession(ctx, first)
	if err != nil || second == "" {
		t.Fatal(err)
	}
	other := Permission{Service: "demo", Action: "write", Resource: "/documents"}
	if _, err := s.AuthorizeLineage(ctx, principal.Lineage, &other, DefaultSessionPolicy); !errors.Is(err, ErrForbidden) {
		t.Fatalf("lineage granted a permission the roles do not: %v", err)
	}
	if _, err := s.AuthorizeLineage(ctx, "0000000000000000000000000000000000000000000000000000000000000000", &readDocs, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown lineage accepted: %v", err)
	}
	if err := s.RevokeSession(ctx, second); err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{"renewed": second, "retired in grace": first} {
		if _, err := s.AuthorizeSession(ctx, token, &readDocs, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s token survived logout: %v", name, err)
		}
	}
	if _, err := s.AuthorizeLineage(ctx, principal.Lineage, &readDocs, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("lineage survived logout: %v", err)
	}
}

func TestSessionsOpenedBeforeSchemaV4UseTheirOwnHashAsLineage(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	u, credential := activeWithCredential(t, s, "legacy")
	grant(t, s, u, readDocs)
	token := login(t, s, u, credential, 1, DefaultSessionPolicy)
	if _, err := s.db.Exec("DELETE FROM session_lineages WHERE id_hash=?", HashSecret(token)); err != nil {
		t.Fatal(err)
	}
	principal, err := s.AuthorizeSession(ctx, token, &readDocs, DefaultSessionPolicy)
	if err != nil || principal.Lineage != HashSecret(token) {
		t.Fatalf("legacy lineage: %+v %v", principal, err)
	}
	if _, err := s.AuthorizeLineage(ctx, principal.Lineage, &readDocs, DefaultSessionPolicy); err != nil {
		t.Fatalf("legacy session flow refused: %v", err)
	}
	if err := s.RevokeSession(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeLineage(ctx, principal.Lineage, &readDocs, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("legacy session survived logout: %v", err)
	}
}

// "Sign out my other devices" keeps every token of the calling lineage
// (renewed or retired in grace) and ends all other sessions of the user,
// counted once per lineage; other users are untouched.
func TestRevokeOtherSessionsKeepsTheCallingLineage(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	u, credential := activeWithCredential(t, s, "many")
	grant(t, s, u, readDocs)
	v, otherCredential := activeWithCredential(t, s, "bystander")
	grant(t, s, v, readDocs)
	renew := func(token string) string {
		t.Helper()
		backdate(t, s, token, "created_at", time.Now().Add(-SessionRenewal-time.Minute))
		next, _, err := s.RenewSession(ctx, token)
		if err != nil || next == "" {
			t.Fatalf("renewal: %v", err)
		}
		return next
	}
	here := login(t, s, u, credential, 1, DefaultSessionPolicy)
	hereRenewed := renew(here)
	phone := login(t, s, u, credential, 2, DefaultSessionPolicy)
	phoneRenewed := renew(phone)
	tablet := login(t, s, u, credential, 3, DefaultSessionPolicy)
	bystander := login(t, s, v, otherCredential, 1, DefaultSessionPolicy)
	principal, err := s.AuthorizeSession(ctx, hereRenewed, &readDocs, DefaultSessionPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := s.CountOtherSessions(ctx, u.ID, principal.Lineage); err != nil || count != 2 {
		t.Fatalf("other sessions counted per lineage: %d %v", count, err)
	}
	closed, err := s.RevokeOtherSessions(ctx, u.ID, principal.Lineage)
	if err != nil || closed != 2 {
		t.Fatalf("revoke others: %d %v", closed, err)
	}
	for name, token := range map[string]string{"current": hereRenewed, "current in grace": here, "other user": bystander} {
		if _, err := s.AuthorizeSession(ctx, token, &readDocs, DefaultSessionPolicy); err != nil {
			t.Fatalf("%s session ended: %v", name, err)
		}
	}
	for name, token := range map[string]string{"phone": phone, "phone renewed": phoneRenewed, "tablet": tablet} {
		if _, err := s.AuthorizeSession(ctx, token, &readDocs, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s session survived: %v", name, err)
		}
	}
	if _, err := s.AuthorizeLineage(ctx, HashSecret(phone), &readDocs, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an open flow of a closed session survived: %v", err)
	}
	events, err := s.Audit(ctx, 200, 0)
	if err != nil || events[len(events)-1].Action != "session.others_revoked" || events[len(events)-1].TargetID != u.ID {
		t.Fatalf("revocation not audited: %v", err)
	}
	if closed, err := s.RevokeOtherSessions(ctx, u.ID, principal.Lineage); err != nil || closed != 0 {
		t.Fatalf("second call: %d %v", closed, err)
	}
	if again, _ := s.Audit(ctx, 200, 0); len(again) != len(events) {
		t.Fatal("a no-op revocation was audited")
	}
	if _, err := s.RevokeOtherSessions(ctx, "not an id!", principal.Lineage); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid user accepted: %v", err)
	}
}
