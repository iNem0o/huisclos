package state

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestIndependentActivationAndAdministeredReset(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	admin, err := s.Bootstrap(ctx, testActor, UserInput{Username: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	invitation, _, err := s.CreateInvitation(ctx, testActor, admin.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ceremony, _ := s.CreateCeremony(ctx, CeremonyInput{Kind: CeremonyEnroll, UserID: admin.ID, InvitationID: invitation.ID, Data: []byte("{}"), TTL: time.Minute})
	enrolled, err := s.CompleteEnrollment(ctx, ceremony, NewCredential{ID: []byte("admin-key"), Name: "P", PublicKey: []byte{1}})
	if err != nil || enrolled.State != PendingActivation {
		t.Fatalf("admin enrollment: %+v %v", enrolled, err)
	}
	activated, err := s.ActivateUser(ctx, testActor, admin.ID)
	if err != nil || activated.State != Active {
		t.Fatalf("activation: %+v %v", activated, err)
	}
	if _, err := s.ActivateUser(ctx, testActor, admin.ID); !errors.Is(err, ErrUserState) {
		t.Fatalf("activation of an ACTIVE account: %v", err)
	}
	preAuth := user(t, s, "fresh")
	if _, err := s.ActivateUser(ctx, testActor, preAuth.ID); !errors.Is(err, ErrUserState) {
		t.Fatalf("PRE_AUTH activated without enrollment: %v", err)
	}
	token := login(t, s, activated, []byte("admin-key"), 1, DefaultSessionPolicy)
	reset, err := s.ResetUser(ctx, testActor, admin.ID)
	if err != nil || reset.State != PreAuth || reset.AuthEpoch <= activated.AuthEpoch || len(reset.RoleIDs) != 1 {
		t.Fatalf("reset: %+v %v", reset, err)
	}
	if _, err := s.AuthorizeSession(ctx, token, nil, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session survived reset: %v", err)
	}
	if ids, err := s.ActiveCredentialIDs(ctx, admin.ID); err != nil || len(ids) != 0 {
		t.Fatalf("passkeys survived reset: %d %v", len(ids), err)
	}
	if _, _, err := s.CreateInvitation(ctx, testActor, admin.ID, time.Hour); err != nil {
		t.Fatalf("re-invitation after reset: %v", err)
	}
}

func TestRoleActivationPolicyAndAdminCredentialRevocation(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	role, err := s.CreateRole(ctx, testActor, RoleInput{Name: "readers"})
	if err != nil || role.AutomaticActivation {
		t.Fatalf("new roles must require independent activation: %+v %v", role, err)
	}
	if role, err = s.SetRoleActivation(ctx, testActor, role.ID, true); err != nil || !role.AutomaticActivation {
		t.Fatalf("automatic: %+v %v", role, err)
	}
	if role, err = s.SetRoleActivation(ctx, testActor, role.ID, false); err != nil || role.AutomaticActivation {
		t.Fatalf("independent: %+v %v", role, err)
	}
	if _, err := s.SetRoleActivation(ctx, testActor, AdminRoleID, true); !errors.Is(err, ErrImmutableRole) {
		t.Fatalf("control.admin made automatic: %v", err)
	}
	u, credential := activeWithCredential(t, s, "single")
	if err := s.RevokeCredential(ctx, testActor, u.ID, credential, true); !errors.Is(err, ErrLastCredential) {
		t.Fatalf("self-service path removed the last passkey: %v", err)
	}
	token := login(t, s, u, credential, 1, DefaultSessionPolicy)
	if err := s.RevokeCredential(ctx, testActor, u.ID, credential, false); err != nil {
		t.Fatalf("operator revocation: %v", err)
	}
	if _, err := s.AuthorizeSession(ctx, token, nil, DefaultSessionPolicy); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session of a revoked passkey survived: %v", err)
	}
	other, _ := activeWithCredential(t, s, "other")
	if err := s.RevokeCredential(ctx, testActor, other.ID, credential, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked another user's credential: %v", err)
	}
	list, err := s.ListCredentials(ctx, u.ID)
	if err != nil || len(list) != 1 || list[0].State != "REVOKED" {
		t.Fatalf("credential listing: %+v %v", list, err)
	}
	if _, err := DecodeCredentialID("not base64url!"); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid credential ID decoded")
	}
}
