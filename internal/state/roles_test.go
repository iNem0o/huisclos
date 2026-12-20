//go:build linux

package state

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
)

func TestUsersRolesAndAuditHaveBoundedCursorPagination(t *testing.T) {
	s, _ := fixture(t)
	ctx := context.Background()
	for n := range 5 {
		user(t, s, fmt.Sprintf("user-%d", n))
		if _, err := s.CreateRole(ctx, testActor, RoleInput{Name: fmt.Sprintf("role-%d", n)}); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	after := ""
	for {
		page, err := s.ListUsers(ctx, 2, after)
		if err != nil || len(page) > 2 {
			t.Fatalf("user page: %v %v", page, err)
		}
		if len(page) == 0 {
			break
		}
		for _, user := range page {
			if seen[user.ID] {
				t.Fatal("duplicate user across pages")
			}
			seen[user.ID] = true
			after = user.ID
		}
	}
	if len(seen) != 5 {
		t.Fatalf("users paginated=%d", len(seen))
	}
	seen, after = map[string]bool{}, ""
	for {
		page, err := s.ListRoles(ctx, 2, after)
		if err != nil || len(page) > 2 {
			t.Fatalf("role page: %v %v", page, err)
		}
		if len(page) == 0 {
			break
		}
		for _, role := range page {
			if seen[role.ID] {
				t.Fatal("duplicate role across pages")
			}
			seen[role.ID] = true
			after = role.ID
		}
	}
	if len(seen) != 6 || !seen[AdminRoleID] {
		t.Fatalf("roles paginated=%v", seen)
	}
	first, err := s.Audit(ctx, 2, 0)
	if err != nil || len(first) != 2 {
		t.Fatal("audit page missing", err)
	}
	second, err := s.Audit(ctx, 2, first[1].Sequence)
	if err != nil || len(second) != 2 || second[0].Sequence <= first[1].Sequence {
		t.Fatal("audit cursor invalid", err)
	}
	if _, err := s.ListUsers(ctx, 201, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("unbounded users accepted")
	}
	if _, err := s.ListRoles(ctx, 201, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("unbounded roles accepted")
	}
	if _, err := s.Audit(ctx, 201, 0); !errors.Is(err, ErrInvalid) {
		t.Fatal("unbounded audit accepted")
	}
}

func TestRoleChangesAndBackupRollbackWhenAuditUnavailable(t *testing.T) {
	s, path := fixture(t)
	ctx := context.Background()
	u := user(t, s, "member")
	p := Permission{Service: "app", Action: "GET", Resource: "/one"}
	r, err := s.CreateRole(ctx, testActor, RoleInput{Name: "role", Permissions: []Permission{p}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, []string{r.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'audit fixture failure'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, nil); !errors.Is(err, ErrAudit) {
		t.Fatal("roles changed without audit", err)
	}
	if _, err := s.SetRolePermissions(ctx, testActor, r.ID, nil); !errors.Is(err, ErrAudit) {
		t.Fatal("permissions changed without audit", err)
	}
	if _, err := s.CreateRole(ctx, testActor, RoleInput{Name: "never-created"}); !errors.Is(err, ErrAudit) {
		t.Fatal("role created without audit", err)
	}
	if _, err := s.Backup(ctx, testActor); !errors.Is(err, ErrAudit) {
		t.Fatal("backup created without audit", err)
	}
	current, err := s.GetUser(ctx, u.ID)
	if err != nil || !reflect.DeepEqual(current.RoleIDs, []string{r.ID}) {
		t.Fatalf("partial user roles: %+v %v", current, err)
	}
	roles, err := s.ListRoles(ctx, 200, "")
	if err != nil || len(roles) != 2 {
		t.Fatalf("partial role creation: %+v %v", roles, err)
	}
	for _, role := range roles {
		if role.ID == r.ID && !reflect.DeepEqual(role.Permissions, []Permission{p}) {
			t.Fatal("partial permission update")
		}
	}
	files, err := filepath.Glob(filepath.Join(filepath.Dir(path), "backups", "*.sqlite"))
	if err != nil || len(files) != 0 {
		t.Fatalf("unaudited backup left behind: %v %v", files, err)
	}
}

func TestRoleGrowthDoesNotExpandCredentialScopeAndOldEpochStaysRevoked(t *testing.T) {
	s, _ := fixture(t)
	ctx := context.Background()
	u := user(t, s, "worker")
	p := Permission{Service: "app", Action: "GET", Resource: "/one"}
	q := Permission{Service: "app", Action: "GET", Resource: "/two"}
	r, err := s.CreateRole(ctx, testActor, RoleInput{Name: "reader", Permissions: []Permission{p}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, []string{r.ID}); err != nil {
		t.Fatal(err)
	}
	seedActive(t, s, u.ID)
	check := AccessCheck{UserID: u.ID, AuthEpoch: u.AuthEpoch, Permission: p, CredentialScope: []Permission{p}, PolicyScope: []Permission{p, q}}
	if _, err := s.SetRolePermissions(ctx, testActor, r.ID, []Permission{p, q}); err != nil {
		t.Fatal(err)
	}
	check.Permission = q
	if decision, err := s.CheckAccess(ctx, check); err != nil || decision.Allowed || decision.Reason != "credential_scope_denied" {
		t.Fatalf("scope expanded: %+v %v", decision, err)
	}
	check.Permission = p
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if decision, err := s.CheckAccess(ctx, check); err != nil || decision.Allowed || decision.Reason != "role_denied" {
		t.Fatalf("removed role cached: %+v %v", decision, err)
	}
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, []string{r.ID}); err != nil {
		t.Fatal(err)
	}
	current, err := s.DisableUser(ctx, testActor, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	seedActive(t, s, u.ID) // Simulate a future newly verified enrollment in this fixture only.
	if decision, err := s.CheckAccess(ctx, check); err != nil || decision.Allowed || decision.Reason != "epoch_mismatch" {
		t.Fatalf("old credential revived: %+v %v", decision, err)
	}
	check.AuthEpoch = current.AuthEpoch
	if decision, err := s.CheckAccess(ctx, check); err != nil || !decision.Allowed {
		t.Fatalf("new epoch intersection failed: %+v %v", decision, err)
	}
	if _, err := s.db.Exec("PRAGMA query_only=1"); err != nil {
		t.Fatal(err)
	}
	if decision, err := s.CheckAccess(ctx, check); err == nil || decision.Allowed {
		t.Fatalf("storage failure became allow: %+v %v", decision, err)
	}
}
