package state

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// initializeV1 builds a database exactly as the released v1 binary did, from
// the immutable v1 migration. It exists only to exercise real upgrades.
func initializeV1(t *testing.T) string {
	t.Helper()
	return initializeAt(t, 1)
}

// initializeAt builds a database at an older released version by applying the
// immutable migrations up to that version, as that release's binary did.
func initializeAt(t *testing.T, version int) string {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(privateTempDir(t), "state", "access.sqlite")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	file, err := reserve(path)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	db, err := openDB(ctx, path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, m := range migrations[:version] {
		for _, object := range m.objects {
			if _, err := tx.Exec(object.ddl); err != nil {
				t.Fatal(err)
			}
		}
	}
	generation, _ := newID()
	now := timestamp()
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{fmt.Sprintf("PRAGMA application_id=%d", applicationID), nil},
		{fmt.Sprintf("PRAGMA user_version=%d", version), nil},
		{"INSERT INTO meta(key,value) VALUES ('generation',?),('bootstrapped','0')", []any{generation}},
		{"INSERT INTO roles(id,name,builtin,created_at,updated_at) VALUES (?,?,1,?,?)", []any{AdminRoleID, AdminRoleID, now, now}},
	} {
		if _, err := tx.Exec(statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range migrations[:version] {
		if _, err := tx.Exec("INSERT INTO schema_migrations(version,checksum,state,applied_at) VALUES (?,?,'applied',?)", m.version, migrationChecksum(m), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := configureWAL(ctx, db); err != nil {
		t.Fatal(err)
	}
	return path
}

func schemaVersionOf(t *testing.T, path string) int {
	t.Helper()
	db, err := openDB(context.Background(), path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	version, err := knownSchemaVersion(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	return version
}

func TestV1ChecksumIsUnchangedForReleasedDatabases(t *testing.T) {
	// Checksum of the 12 v1 objects of the released binary (commit 4a6d23b),
	// computed independently from that commit's source. Changing the v1 DDL
	// would orphan every existing database; append a migration instead.
	const released = "1ac4df9874e629bbc041b6e8b9242f7c7f9664ab172c607f53239e7e937ceb70"
	if got := migrationChecksum(migrations[0]); got != released || len(migrations[0].objects) != 12 {
		t.Fatalf("v1 migration changed: %s (%d objects)", got, len(migrations[0].objects))
	}
}

func TestMigrateUpgradesV1WithVerifiedBackupAndAudit(t *testing.T) {
	ctx := context.Background()
	path := initializeV1(t)
	legacy, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.version != 1 {
		t.Fatalf("fixture is not v1: %d", legacy.version)
	}
	before := user(t, legacy, "legacy")
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	if s, err := Open(path); !errors.Is(err, ErrUpgrade) {
		if s != nil {
			s.Close()
		}
		t.Fatalf("service opened a v1 database: %v", err)
	}
	if schemaVersionOf(t, path) != 1 {
		t.Fatal("refused open modified the database")
	}
	if info, err := Inspect(ctx, path); err != nil || info.SchemaVersion != 1 {
		t.Fatalf("offline inspect of v1: %+v %v", info, err)
	}

	result, err := Migrate(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if result.FromVersion != 1 || result.ToVersion != SchemaVersion || result.Backup == nil {
		t.Fatalf("unexpected migration result: %+v", result)
	}
	snapshot := filepath.Join(filepath.Dir(path), "backups", result.Backup.ID+".sqlite")
	data, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != result.Backup.SHA256 || int64(len(data)) != result.Backup.Size {
		t.Fatal("pre-upgrade backup does not match its reported hash/size")
	}
	if schemaVersionOf(t, snapshot) != 1 {
		t.Fatal("pre-upgrade backup is not a v1 snapshot")
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("migrated database does not open: %v", err)
	}
	defer s.Close()
	after, err := s.GetUser(ctx, before.ID)
	if err != nil || after.Username != before.Username || after.State != before.State || after.AuthEpoch != before.AuthEpoch {
		t.Fatalf("migration changed users: %+v %v", after, err)
	}
	events, err := s.Audit(ctx, 200, 0)
	if err != nil || len(events) == 0 {
		t.Fatalf("audit unavailable: %v", err)
	}
	last := events[len(events)-1]
	if last.Action != "state.migrated" || last.TargetID != fmt.Sprintf("v1-v%d", SchemaVersion) {
		t.Fatalf("migration not audited last: %+v", last)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	again, err := Migrate(ctx, path)
	if err != nil || again.FromVersion != SchemaVersion || again.ToVersion != SchemaVersion || again.Backup != nil {
		t.Fatalf("migrating a current database must be a no-op: %+v %v", again, err)
	}
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(path), "backups"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("no-op migration created backups: %d %v", len(entries), err)
	}
}

func TestMigrateWithoutBackupLeavesV1Untouched(t *testing.T) {
	path := initializeV1(t)
	// An unsafe backups directory makes the mandatory pre-upgrade backup fail.
	// Chmod because the umask would otherwise make it safe (0700 under 077).
	backups := filepath.Join(filepath.Dir(path), "backups")
	if err := os.Mkdir(backups, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(backups, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Migrate(context.Background(), path); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("migration proceeded without a safe backup: %v", err)
	}
	if schemaVersionOf(t, path) != 1 {
		t.Fatal("failed migration changed the schema")
	}
}

func TestRestoredV1BackupMustBeMigratedAndStaysClosed(t *testing.T) {
	ctx := context.Background()
	path := initializeV1(t)
	legacy, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	u := user(t, legacy, "historic")
	seedActive(t, legacy, u.ID)
	backup, err := legacy.Backup(ctx, testActor)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Close()
	destination := filepath.Join(privateTempDir(t), "state", "restored.sqlite")
	if err := Restore(ctx, filepath.Join(filepath.Dir(path), "backups", backup.ID+".sqlite"), destination); err != nil {
		t.Fatalf("v1 backup restore: %v", err)
	}
	if s, err := Open(destination); !errors.Is(err, ErrUpgrade) {
		if s != nil {
			s.Close()
		}
		t.Fatalf("restored v1 opened without migration: %v", err)
	}
	if _, err := Migrate(ctx, destination); err != nil {
		t.Fatal(err)
	}
	s, err := Open(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	restored, err := s.GetUser(ctx, u.ID)
	if err != nil || restored.State != Disabled || restored.AuthEpoch <= u.AuthEpoch {
		t.Fatalf("restored historic user is usable: %+v %v", restored, err)
	}
}

func TestRestoreRevokesV2BrowserState(t *testing.T) {
	ctx := context.Background()
	s, path := fixture(t)
	u := user(t, s, "browser")
	seedActive(t, s, u.ID)
	now := timestamp()
	sessionHash := fmt.Sprintf("%064x", 1)
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{"INSERT INTO invitations(id,user_id,secret_hash,state,created_at,expires_at,updated_at) VALUES (?,?,?,'PENDING',?,?,?)",
			[]any{"00000000-0000-4000-8000-000000000001", u.ID, fmt.Sprintf("%064x", 2), now, now, now}},
		{"INSERT INTO webauthn_credentials(id,user_id,name,public_key,attestation_type,aaguid,sign_count,transports,backup_eligible,backup_state,state,created_at,updated_at) VALUES (x'01',?,'k',x'01','none',zeroblob(16),0,'',0,0,'ACTIVE',?,?)",
			[]any{u.ID, now, now}},
		{"INSERT INTO sessions(id_hash,user_id,credential_id,auth_epoch,generation,created_at,auth_time,last_seen_at,expires_at) VALUES (?,?,x'01',1,?,?,?,?,?)",
			[]any{sessionHash, u.ID, "00000000-0000-4000-8000-000000000002", now, now, now, now}},
		{"INSERT INTO ceremonies(id_hash,kind,user_id,session_hash,data,created_at,expires_at) VALUES (?,'reauth',?,?,x'00',?,?)",
			[]any{fmt.Sprintf("%064x", 3), u.ID, sessionHash, now, now}},
	} {
		if _, err := s.db.Exec(statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	backup, err := s.Backup(ctx, testActor)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	destination := filepath.Join(privateTempDir(t), "state", "restored.sqlite")
	if err := Restore(ctx, filepath.Join(filepath.Dir(path), "backups", backup.ID+".sqlite"), destination); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var sessions, ceremonies, pending int
	for query, target := range map[string]*int{
		"SELECT count(*) FROM sessions":                           &sessions,
		"SELECT count(*) FROM ceremonies":                         &ceremonies,
		"SELECT count(*) FROM invitations WHERE state!='REVOKED'": &pending,
	} {
		if err := restored.db.QueryRow(query).Scan(target); err != nil {
			t.Fatal(err)
		}
	}
	if sessions != 0 || ceremonies != 0 || pending != 0 {
		t.Fatalf("historic browser state survived restore: sessions=%d ceremonies=%d invitations=%d", sessions, ceremonies, pending)
	}
}

func TestMigrateUpgradesEveryReleasedVersion(t *testing.T) {
	ctx := context.Background()
	for version := 1; version < SchemaVersion; version++ {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			path := initializeAt(t, version)
			legacy, err := openStore(path)
			if err != nil || legacy.version != version {
				t.Fatalf("fixture v%d: %v", version, err)
			}
			kept := user(t, legacy, "kept")
			legacy.Close()
			result, err := Migrate(ctx, path)
			if err != nil || result.FromVersion != version || result.ToVersion != SchemaVersion || result.Backup == nil {
				t.Fatalf("migration from v%d: %+v %v", version, result, err)
			}
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if got, err := s.GetUser(ctx, kept.ID); err != nil || got.Username != "kept" {
				t.Fatalf("user lost migrating from v%d: %v", version, err)
			}
		})
	}
}
