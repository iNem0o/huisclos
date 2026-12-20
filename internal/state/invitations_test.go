package state

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestInvitationSecretIsReturnedOnceAndNeverStored(t *testing.T) {
	ctx := context.Background()
	s, path := fixture(t)
	u := user(t, s, "invitee")
	before := time.Now().UTC()
	invitation, secret, err := s.CreateInvitation(ctx, testActor, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !ValidSecret(secret) || invitation.State != InvitationPending || invitation.UserID != u.ID {
		t.Fatalf("unexpected invitation: %+v", invitation)
	}
	if invitation.ExpiresAt.Before(before.Add(59*time.Minute)) || invitation.ExpiresAt.After(time.Now().UTC().Add(time.Hour)) {
		t.Fatalf("unexpected expiry: %s", invitation.ExpiresAt)
	}
	var stored string
	if err := s.db.QueryRow("SELECT secret_hash FROM invitations WHERE id=?", invitation.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != HashSecret(secret) || strings.Contains(stored, secret) {
		t.Fatal("stored value is not the secret hash")
	}
	if _, err := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path, path + "-wal"} {
		data, err := os.ReadFile(file)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(secret)) {
			t.Fatalf("plaintext invitation secret found in %s", file)
		}
	}
	listed, err := s.ListInvitations(ctx, u.ID)
	if err != nil || len(listed) != 1 || listed[0].ID != invitation.ID {
		t.Fatalf("listing: %+v %v", listed, err)
	}
	events, err := s.Audit(ctx, 200, 0)
	if err != nil || events[len(events)-1].Action != "invitation.created" || events[len(events)-1].TargetID != invitation.ID {
		t.Fatalf("invitation not audited: %v", err)
	}
}

func TestNewInvitationSupersedesAndRevocationIsFinal(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	u := user(t, s, "reinvite")
	first, _, err := s.CreateInvitation(ctx, testActor, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := s.CreateInvitation(ctx, testActor, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := s.ListInvitations(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]InvitationState{}
	for _, invitation := range listed {
		states[invitation.ID] = invitation.State
	}
	if states[first.ID] != InvitationSuperseded || states[second.ID] != InvitationPending {
		t.Fatalf("earlier invitation still usable: %+v", states)
	}
	revoked, err := s.RevokeInvitation(ctx, testActor, u.ID)
	if err != nil || revoked.ID != second.ID || revoked.State != InvitationRevoked {
		t.Fatalf("revocation: %+v %v", revoked, err)
	}
	if _, err := s.RevokeInvitation(ctx, testActor, u.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second revocation found a pending invitation: %v", err)
	}
}

func TestInvitationsOnlyForPreAuthUsers(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	active := user(t, s, "active")
	seedActive(t, s, active.ID)
	if _, _, err := s.CreateInvitation(ctx, testActor, active.ID, time.Hour); !errors.Is(err, ErrUserState) {
		t.Fatalf("invitation issued for an ACTIVE user: %v", err)
	}
	disabled := user(t, s, "disabled")
	if _, err := s.DisableUser(ctx, testActor, disabled.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateInvitation(ctx, testActor, disabled.ID, time.Hour); !errors.Is(err, ErrUserState) {
		t.Fatalf("invitation issued for a DISABLED user: %v", err)
	}
	if _, _, err := s.CreateInvitation(ctx, testActor, "00000000-0000-4000-8000-000000000000", time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatalf("invitation for unknown user: %v", err)
	}
	for _, id := range []string{"", "not-an-id", "../x"} {
		if _, _, err := s.CreateInvitation(ctx, testActor, id, time.Hour); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid id %q accepted: %v", id, err)
		}
	}
	if _, _, err := s.CreateInvitation(ctx, testActor, active.ID, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero TTL accepted: %v", err)
	}
}

func TestConcurrentInvitationsLeaveExactlyOnePending(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	u := user(t, s, "race")
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = s.CreateInvitation(ctx, testActor, u.ID, time.Hour)
		}()
	}
	wg.Wait()
	var pending int
	if err := s.db.QueryRow("SELECT count(*) FROM invitations WHERE user_id=? AND state='PENDING'", u.ID).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 1 {
		t.Fatalf("expected exactly one pending invitation, got %d", pending)
	}
}

func TestValidSecretAcceptsOnlyCanonicalEncoding(t *testing.T) {
	secret, hash, err := newSecret()
	if err != nil || !ValidSecret(secret) || hash != HashSecret(secret) || len(hash) != 64 {
		t.Fatal("generated secret rejected")
	}
	for _, candidate := range []string{"", "short", secret + "A", secret[:42] + "+", secret[:42] + "=", strings.Repeat("a", 44)} {
		if ValidSecret(candidate) {
			t.Fatalf("non-canonical secret accepted: %q", candidate)
		}
	}
}

func TestNewSecretNeverLooksLikeAnSQLComment(t *testing.T) {
	for range 20000 {
		secret, _, err := newSecret()
		if err != nil || !ValidSecret(secret) || strings.Contains(secret, "--") {
			t.Fatalf("unusable secret %q: %v", secret, err)
		}
	}
	// Sessions opened before this rule keep working.
	if !ValidSecret("3--tZ7-P4MnJrDdCyol41bUp77zbSEwMZS5TcjervHo") {
		t.Fatal("an existing secret is no longer accepted")
	}
}

func enrollWithRole(t *testing.T, automatic bool) UserState {
	t.Helper()
	ctx := context.Background()
	s, _ := fixture(t)
	role, err := s.CreateRole(ctx, testActor, RoleInput{Name: "viewer"})
	if err != nil {
		t.Fatal(err)
	}
	if automatic {
		if _, err := s.db.Exec("INSERT INTO role_activation(role_id,mode) VALUES (?,'automatic')", role.ID); err != nil {
			t.Fatal(err)
		}
	}
	u := user(t, s, "member")
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	invitation, _, err := s.CreateInvitation(ctx, testActor, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.CreateCeremony(ctx, CeremonyInput{Kind: CeremonyEnroll, UserID: u.ID, InvitationID: invitation.ID, Data: []byte("{}"), TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := s.CompleteEnrollment(ctx, token, NewCredential{ID: []byte("credential-id"), Name: "Passkey", PublicKey: []byte{1}, AAGUID: make([]byte, 16)})
	if err != nil {
		t.Fatal(err)
	}
	return enrolled.State
}

func TestEnrollmentActivationFollowsRolePolicy(t *testing.T) {
	if got := enrollWithRole(t, false); got != PendingActivation {
		t.Fatalf("role without activation policy activated directly: %s", got)
	}
	if got := enrollWithRole(t, true); got != Active {
		t.Fatalf("automatic role did not activate: %s", got)
	}
	ctx := context.Background()
	s, _ := fixture(t)
	if _, err := s.db.Exec("INSERT INTO role_activation(role_id,mode) VALUES ('control.admin','automatic')"); err == nil {
		t.Fatal("control.admin can be made automatic")
	}
	if _, err := s.CompleteEnrollment(ctx, strings.Repeat("C", 43), NewCredential{ID: []byte("x"), Name: "P", PublicKey: []byte{1}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown ceremony accepted: %v", err)
	}
	if _, err := s.CompleteEnrollment(ctx, strings.Repeat("C", 43), NewCredential{ID: []byte("x"), Name: "P", PublicKey: []byte{1}, BackupState: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("backup state without eligibility accepted: %v", err)
	}
}
