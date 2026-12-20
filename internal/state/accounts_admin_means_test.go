package state

import (
	"context"
	"errors"
	"testing"
)

func TestAdministratorsKeepTwoIndependentPasskeys(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	u, first := activeWithCredential(t, s, "admin-two")
	if _, err := s.db.Exec("INSERT INTO user_roles(user_id,role_id) VALUES (?,?)", u.ID, AdminRoleID); err != nil {
		t.Fatal(err)
	}
	second := []byte("credential-admin-two-second")
	third := []byte("credential-admin-two-third")
	for _, id := range [][]byte{second, third} {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := insertCredential(ctx, tx, u.ID, NewCredential{ID: id, Name: "Spare", PublicKey: []byte{1}, AAGUID: make([]byte, 16)}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	// Three keys: one may go; at two, self-service removal stops.
	if err := s.RevokeCredential(ctx, webActor, u.ID, third, true); err != nil {
		t.Fatalf("removal down to two passkeys: %v", err)
	}
	if err := s.RevokeCredential(ctx, webActor, u.ID, second, true); !errors.Is(err, ErrAdminSecondMeans) {
		t.Fatalf("administrator dropped to one passkey: %v", err)
	}
	// Operator recovery (keepOne=false) is never blocked by this policy.
	if err := s.RevokeCredential(ctx, testActor, u.ID, second, false); err != nil {
		t.Fatalf("operator recovery blocked: %v", err)
	}
	if err := s.RevokeCredential(ctx, webActor, u.ID, first, true); !errors.Is(err, ErrLastCredential) {
		t.Fatalf("last passkey removed: %v", err)
	}
	// A non-administrator may go down to one passkey.
	v, keep := activeWithCredential(t, s, "member-one")
	tx, _ := s.db.BeginTx(ctx, nil)
	extra := []byte("credential-member-extra")
	if err := insertCredential(ctx, tx, v.ID, NewCredential{ID: extra, Name: "Spare", PublicKey: []byte{1}, AAGUID: make([]byte, 16)}); err != nil {
		t.Fatal(err)
	}
	tx.Commit()
	if err := s.RevokeCredential(ctx, webActor, v.ID, extra, true); err != nil {
		t.Fatalf("member removal: %v", err)
	}
	_ = keep
}
