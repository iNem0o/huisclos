//go:build linux

package state

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var testActor = Actor{UID: uint32(os.Geteuid())}

// privateTempDir returns a test directory with an explicit 0700 mode. The
// subdirectory created by t.TempDir follows the host umask (0002 on many
// desktop Linux setups), which the product correctly rejects as an unsafe
// ancestor; tests must not depend on that ambient setting.
func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func fixture(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(privateTempDir(t), "state", "access.sqlite")
	if err := Initialize(context.Background(), path); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func user(t *testing.T, s *Store, name string) User {
	t.Helper()
	u, err := s.CreateUser(context.Background(), testActor, UserInput{Username: name, DisplayName: "Test " + name})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func seedActive(t *testing.T, s *Store, id string) {
	t.Helper()
	// Test fixture only: there is intentionally no public activation API.
	if _, err := s.db.Exec("UPDATE users SET state='ACTIVE' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
}

func TestInitializedStoreHasPrivateFilesAndPerConnectionPragmas(t *testing.T) {
	s, path := fixture(t)
	info, err := s.Info(context.Background())
	if err != nil || info.SchemaVersion != SchemaVersion || info.UserCount != 0 || info.RoleCount != 1 || info.Bootstrapped || !idPattern.MatchString(info.Generation) {
		t.Fatalf("unexpected initialized info: %+v %v", info, err)
	}
	t.Logf("real SQLite runtime: %s", info.SQLiteVersion)
	for _, file := range []string{path, path + ".lock"} {
		st, err := os.Stat(file)
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("private mode not retained for %s: %v", file, err)
		}
	}
	// Force replacement connections: every one must inherit the DSN pragmas.
	s.db.SetMaxIdleConns(0)
	for _, pair := range []struct {
		pragma string
		want   int
	}{{"foreign_keys", 1}, {"trusted_schema", 0}, {"synchronous", 2}, {"busy_timeout", busyTimeoutMS}} {
		var got int
		if err := s.db.QueryRow("PRAGMA " + pair.pragma).Scan(&got); err != nil || got != pair.want {
			t.Fatalf("connection pragma %s=%d, want %d: %v", pair.pragma, got, pair.want, err)
		}
	}
	s.db.SetMaxIdleConns(1)
	var journal string
	if err := s.db.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil || journal != "wal" {
		t.Fatalf("journal=%s error=%v", journal, err)
	}
}

func TestLifetimeLockAndExplicitInitialization(t *testing.T) {
	s, path := fixture(t)
	if other, err := Open(path); !errors.Is(err, ErrLocked) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("second owner accepted: %v", err)
	}
	if _, err := Inspect(context.Background(), path); !errors.Is(err, ErrLocked) {
		t.Fatalf("offline inspect bypassed lock: %v", err)
	}
	if _, err := Migrate(context.Background(), path); !errors.Is(err, ErrLocked) {
		t.Fatalf("offline migration bypassed lock: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Initialize(context.Background(), path); !errors.Is(err, ErrExists) {
		t.Fatalf("initializer overwrote existing file: %v", err)
	}
	if result, err := Migrate(context.Background(), path); err != nil || result.Backup != nil {
		t.Fatalf("current explicit migration should validate unchanged: %+v %v", result, err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	reopened.Close()
	missing := filepath.Join(filepath.Dir(path), "absent.sqlite")
	if _, err := Open(missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Open should not initialize missing database: %v", err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Open created a missing database")
	}
}

func TestPrivatePathRejectsUnsafePermissionsSymlinksAndHardlinks(t *testing.T) {
	for _, kind := range []string{"parent-mode", "db-mode", "db-link", "parent-link", "hardlink", "lock-link", "unsafe-ancestor"} {
		t.Run(kind, func(t *testing.T) {
			s, path := fixture(t)
			s.Close()
			switch kind {
			case "parent-mode":
				if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
			case "db-mode":
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			case "db-link":
				link := filepath.Join(filepath.Dir(path), "link.sqlite")
				if err := os.Symlink(path, link); err != nil {
					t.Fatal(err)
				}
				path = link
			case "parent-link":
				link := filepath.Join(privateTempDir(t), "link")
				if err := os.Symlink(filepath.Dir(path), link); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(link, filepath.Base(path))
			case "hardlink":
				if err := os.Link(path, filepath.Join(filepath.Dir(path), "hard.sqlite")); err != nil {
					t.Fatal(err)
				}
			case "lock-link":
				if err := os.Remove(path + ".lock"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path, path+".lock"); err != nil {
					t.Fatal(err)
				}
			case "unsafe-ancestor":
				unsafe := privateTempDir(t)
				if err := os.Chmod(unsafe, 0o777); err != nil {
					t.Fatal(err)
				}
				private := filepath.Join(unsafe, "private")
				if err := os.Mkdir(private, 0o700); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(private, "db.sqlite")
			}
			if other, err := Open(path); !errors.Is(err, ErrUnsafePath) {
				if other != nil {
					other.Close()
				}
				t.Fatalf("unsafe %s accepted: %v", kind, err)
			}
		})
	}
	if err := Initialize(context.Background(), "relative.sqlite"); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("relative path accepted: %v", err)
	}
}

func TestUnknownFutureOrAlteredSchemaNeverOpens(t *testing.T) {
	for _, mutation := range []string{
		"PRAGMA application_id=0", fmt.Sprintf("PRAGMA user_version=%d", SchemaVersion+1),
		fmt.Sprintf("PRAGMA user_version=%d", SchemaVersion-1), "PRAGMA user_version=2", "PRAGMA user_version=1", "PRAGMA user_version=0",
		"DROP INDEX session_lineages_by_lineage",
		"DELETE FROM schema_migrations WHERE version=2", "DROP INDEX invitations_one_pending",
		"UPDATE schema_migrations SET checksum='" + strings.Repeat("0", 64) + "'",
		"CREATE TABLE unexpected (id TEXT)", "CREATE TABLE sqliteevil (id TEXT)", "DROP TRIGGER immutable_admin_delete",
	} {
		t.Run(mutation, func(t *testing.T) {
			s, path := fixture(t)
			s.Close()
			db, err := openDB(context.Background(), path, false)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(mutation); err != nil {
				t.Fatal(err)
			}
			db.Close()
			if opened, err := Open(path); !errors.Is(err, ErrSchema) {
				if opened != nil {
					opened.Close()
				}
				t.Fatalf("schema accepted: %v", err)
			}
			if _, err := Migrate(context.Background(), path); !errors.Is(err, ErrSchema) {
				t.Fatalf("migration silently repaired unknown schema: %v", err)
			}
		})
	}
}

func TestBootstrapIsOneShotUnderConcurrencyAndCreatesNoActiveUser(t *testing.T) {
	s, _ := fixture(t)
	var wg sync.WaitGroup
	results := make(chan error, 16)
	for n := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			u, err := s.Bootstrap(context.Background(), testActor, UserInput{Username: fmt.Sprintf("admin-%d", n)})
			if err == nil && (u.State != PreAuth || !isAdmin(u) || u.AuthEpoch != 1) {
				results <- fmt.Errorf("bootstrap granted unexpected account: %+v", u)
				return
			}
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if !errors.Is(err, ErrBootstrapped) {
			t.Error(err)
		}
	}
	if winners != 1 {
		t.Fatalf("bootstrap winners=%d", winners)
	}
	info, err := s.Info(context.Background())
	if err != nil || !info.Bootstrapped || info.UserCount != 1 {
		t.Fatalf("bootstrap state=%+v %v", info, err)
	}
	var active int
	if err := s.db.QueryRow("SELECT count(*) FROM users WHERE state='ACTIVE'").Scan(&active); err != nil || active != 0 {
		t.Fatalf("activation occurred: %d %v", active, err)
	}
}

func TestAuditFailureRollsBackAllMutationParts(t *testing.T) {
	s, _ := fixture(t)
	u := user(t, s, "private-name")
	before, err := s.Audit(context.Background(), 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'audit fixture failure'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(context.Background(), testActor, UserInput{Username: "must-not-exist"}); !errors.Is(err, ErrAudit) {
		t.Fatalf("missing audit failure: %v", err)
	}
	if _, err := s.DisableUser(context.Background(), testActor, u.ID); !errors.Is(err, ErrAudit) {
		t.Fatalf("disable missing audit failure: %v", err)
	}
	if _, err := s.Bootstrap(context.Background(), testActor, UserInput{Username: "must-not-bootstrap"}); !errors.Is(err, ErrAudit) {
		t.Fatalf("bootstrap missing audit failure: %v", err)
	}
	current, err := s.GetUser(context.Background(), u.ID)
	if err != nil || current.State != PreAuth || current.AuthEpoch != u.AuthEpoch {
		t.Fatalf("partial disable: %+v %v", current, err)
	}
	info, err := s.Info(context.Background())
	if err != nil || info.UserCount != 1 || info.Bootstrapped {
		t.Fatalf("partial create/bootstrap: %+v %v", info, err)
	}
	after, err := s.Audit(context.Background(), 200, 0)
	if err != nil || len(after) != len(before) {
		t.Fatalf("audit changed after rollback: %v", err)
	}
	encoded, _ := json.Marshal(after)
	if strings.Contains(string(encoded), "private-name") || strings.Contains(string(encoded), "Test ") {
		t.Fatal("PII leaked into audit")
	}
}

func TestLastAdminAnchorAndActiveAdminProtection(t *testing.T) {
	s, _ := fixture(t)
	ctx := context.Background()
	a, err := s.Bootstrap(ctx, testActor, UserInput{Username: "administrator"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DisableUser(ctx, testActor, a.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("last PRE_AUTH disabled: %v", err)
	}
	if _, err := s.SetUserRoles(ctx, testActor, a.ID, nil); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("last role removed: %v", err)
	}
	b := user(t, s, "second-admin")
	if _, err := s.SetUserRoles(ctx, testActor, b.ID, []string{AdminRoleID}); err != nil {
		t.Fatal(err)
	}
	seedActive(t, s, a.ID)
	if _, err := s.DisableUser(ctx, testActor, a.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("PRE_AUTH substituted for last ACTIVE: %v", err)
	}
	seedActive(t, s, b.ID)
	errorsCh := make(chan error, 2)
	go func() { _, err := s.DisableUser(ctx, testActor, a.ID); errorsCh <- err }()
	go func() { _, err := s.DisableUser(ctx, testActor, b.ID); errorsCh <- err }()
	winners, blocked := 0, 0
	for range 2 {
		err := <-errorsCh
		if err == nil {
			winners++
		} else if errors.Is(err, ErrLastAdmin) {
			blocked++
		} else {
			t.Error(err)
		}
	}
	if winners != 1 || blocked != 1 {
		t.Fatalf("concurrent last admins: succeeded=%d blocked=%d", winners, blocked)
	}
}

func TestRBACIntersectsAllScopesAndCurrentRoles(t *testing.T) {
	s, _ := fixture(t)
	ctx := context.Background()
	u := user(t, s, "reader")
	p := Permission{Service: "dashboard", Action: "GET", Resource: "/reports"}
	role, err := s.CreateRole(ctx, testActor, RoleInput{Name: "readers", Permissions: []Permission{p}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	check := AccessCheck{UserID: u.ID, AuthEpoch: u.AuthEpoch, Permission: p, CredentialScope: []Permission{p}, PolicyScope: []Permission{p}}
	if d, err := s.CheckAccess(ctx, check); err != nil || d.Allowed || d.Reason != "inactive_user" {
		t.Fatalf("PRE_AUTH authorized: %+v %v", d, err)
	}
	seedActive(t, s, u.ID)
	if d, err := s.CheckAccess(ctx, check); err != nil || !d.Allowed {
		t.Fatalf("valid intersection denied: %+v %v", d, err)
	}
	for _, name := range []string{"credential", "policy", "epoch", "different resource"} {
		candidate := check
		switch name {
		case "credential":
			candidate.CredentialScope = nil
		case "policy":
			candidate.PolicyScope = nil
		case "epoch":
			candidate.AuthEpoch++
		case "different resource":
			candidate.Permission.Resource = "/reports/child"
		}
		if d, err := s.CheckAccess(ctx, candidate); err != nil || d.Allowed {
			t.Fatalf("%s was allowed: %+v %v", name, d, err)
		}
	}
	if _, err := s.SetRolePermissions(ctx, testActor, role.ID, nil); err != nil {
		t.Fatal(err)
	}
	if d, err := s.CheckAccess(ctx, check); err != nil || d.Allowed {
		t.Fatalf("revoked role cached: %+v %v", d, err)
	}
	if _, err := s.SetRolePermissions(ctx, testActor, role.ID, []Permission{p}); err != nil {
		t.Fatal(err)
	}
	u, err = s.DisableUser(ctx, testActor, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	check.AuthEpoch = u.AuthEpoch
	if d, err := s.CheckAccess(ctx, check); err != nil || d.Allowed {
		t.Fatalf("disabled user allowed with current epoch: %+v %v", d, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if d, err := s.CheckAccess(ctx, check); !errors.Is(err, ErrClosed) || d.Allowed {
		t.Fatalf("closed storage allowed: %+v %v", d, err)
	}
}

func TestControlRoleCannotGrantApplicationRightsOrBeModified(t *testing.T) {
	s, _ := fixture(t)
	ctx := context.Background()
	u, err := s.Bootstrap(ctx, testActor, UserInput{Username: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	seedActive(t, s, u.ID)
	p := Permission{Service: "dashboard", Action: "GET", Resource: "/admin"}
	d, err := s.CheckAccess(ctx, AccessCheck{UserID: u.ID, AuthEpoch: u.AuthEpoch, Permission: p, CredentialScope: []Permission{p}, PolicyScope: []Permission{p}})
	if err != nil || d.Allowed || d.Reason != "role_denied" {
		t.Fatalf("control granted app authority: %+v %v", d, err)
	}
	if _, err := s.SetRolePermissions(ctx, testActor, AdminRoleID, []Permission{p}); !errors.Is(err, ErrImmutableRole) {
		t.Fatalf("builtin modified: %v", err)
	}
	for _, p := range []Permission{{Service: "control", Action: "read", Resource: "/"}, {Service: "control.admin", Action: "read", Resource: "/"}, {Service: "app", Action: "*", Resource: "/"}, {Service: "app", Action: "GET", Resource: "/*"}} {
		if _, err := s.CreateRole(ctx, testActor, RoleInput{Name: "invalid", Permissions: []Permission{p}}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unsafe permission accepted: %+v %v", p, err)
		}
	}
	if _, err := s.db.Exec("UPDATE roles SET name='changed' WHERE id=?", AdminRoleID); err == nil {
		t.Fatal("DB builtin constraint missing")
	}
	if _, err := s.db.Exec("INSERT INTO user_roles(user_id,role_id) VALUES (?,?)", u.ID, "missing-role"); err == nil {
		t.Fatal("foreign key was not enforced")
	}
}

func TestBackupRestoreInvalidatesUsersEpochsAndGeneration(t *testing.T) {
	s, path := fixture(t)
	ctx := context.Background()
	a, err := s.Bootstrap(ctx, testActor, UserInput{Username: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	seedActive(t, s, a.ID)
	b := user(t, s, "member")
	seedActive(t, s, b.ID)
	before, err := s.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := s.Backup(ctx, testActor)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(filepath.Dir(path), "backups", backup.ID+".sqlite")
	content, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(content)); got != backup.SHA256 || int64(len(content)) != backup.Size {
		t.Fatal("backup inventory does not match bytes")
	}
	// Changes AFTER the snapshot must not be treated as restored live access.
	if _, err := s.DisableUser(ctx, testActor, b.ID); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(privateTempDir(t), "state", "restored.sqlite")
	if err := Restore(ctx, file, destination); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	after, err := restored.Info(ctx)
	if err != nil || after.Generation == before.Generation || !after.Bootstrapped {
		t.Fatalf("restore metadata: %+v %v", after, err)
	}
	for _, old := range []User{a, b} {
		u, err := restored.GetUser(ctx, old.ID)
		if err != nil || u.State != Disabled || u.AuthEpoch != old.AuthEpoch+1 {
			t.Fatalf("restored live access: %+v %v", u, err)
		}
	}
	if err := Restore(ctx, file, destination); !errors.Is(err, ErrExists) {
		t.Fatalf("restore overwrote destination: %v", err)
	}
	if _, err := restored.Bootstrap(ctx, testActor, UserInput{Username: "replacement"}); !errors.Is(err, ErrBootstrapped) {
		t.Fatalf("restore silently reset bootstrap: %v", err)
	}
	audit, err := restored.Audit(ctx, 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	if audit[len(audit)-1].Action != "state.restored" {
		t.Fatal("restore audit missing")
	}
}

func TestBusyReadOnlyAndFullNeverCommitPartialUsers(t *testing.T) {
	t.Run("busy", func(t *testing.T) {
		s, path := fixture(t)
		ctx := context.Background()
		other, err := openDB(ctx, path, false)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		tx, err := other.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		start := time.Now()
		_, err = s.CreateUser(ctx, testActor, UserInput{Username: "blocked"})
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("busy not reported: %v", err)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("busy wait unbounded")
		}
		tx.Rollback()
		info, err := s.Info(ctx)
		if err != nil || info.UserCount != 0 {
			t.Fatalf("busy changed user state: %+v %v", info, err)
		}
	})
	t.Run("readonly", func(t *testing.T) {
		s, _ := fixture(t)
		if _, err := s.db.Exec("PRAGMA query_only=1"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CreateUser(context.Background(), testActor, UserInput{Username: "readonly"}); err == nil {
			t.Fatal("readonly mutation succeeded")
		}
		var count int
		if err := s.db.QueryRow("SELECT count(*) FROM users").Scan(&count); err != nil || count != 0 {
			t.Fatalf("readonly partial mutation %d %v", count, err)
		}
	})
	t.Run("full", func(t *testing.T) {
		s, _ := fixture(t)
		ctx := context.Background()
		var pages int
		if err := s.db.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(fmt.Sprintf("PRAGMA max_page_count=%d", pages)); err != nil {
			t.Fatal(err)
		}
		failed := false
		for n := range 200 {
			var before int
			if err := s.db.QueryRow("SELECT count(*) FROM users").Scan(&before); err != nil {
				t.Fatal(err)
			}
			_, err := s.CreateUser(ctx, testActor, UserInput{Username: fmt.Sprintf("full-%d", n), DisplayName: strings.Repeat("x", 256)})
			if err == nil {
				continue
			}
			var coded interface{ Code() int }
			if !errors.As(err, &coded) || coded.Code()&0xff != 13 {
				t.Fatalf("expected real SQLITE_FULL, got %v", err)
			}
			var after int
			if err := s.db.QueryRow("SELECT count(*) FROM users").Scan(&after); err != nil || after != before {
				t.Fatalf("FULL partially committed: %d -> %d %v", before, after, err)
			}
			failed = true
			break
		}
		if !failed {
			t.Fatal("fixture did not trigger SQLITE_FULL within bounded writes")
		}
	})
}
