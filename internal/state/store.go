package state

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	_ "modernc.org/sqlite"
)

const busyTimeoutMS = 2000

var idPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

// Store has one owner, one bounded SQLite connection, and short serialized
// operations. It must be shared by Caddy reload generations, not opened twice.
type Store struct {
	mu       sync.Mutex
	db       *sql.DB
	lock     *os.File
	path     string
	version  int
	closed   bool
	closeErr error
	// changes counts committed transactions that modified at least one row.
	// Open flows are re-authorized when it moves (see Changes).
	changes atomic.Uint64
}

// Changes is a monotonic counter of committed writes. Any revocation, role or
// state change moves it; equal values mean no security state was modified.
func (s *Store) Changes() uint64 {
	if s == nil {
		return 0
	}
	return s.changes.Load()
}

func newID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", bytes[:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:]), nil
}

func timestamp() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func parseTime(value string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, ErrSchema
	}
	return t, nil
}

func openDB(ctx context.Context, path string, readOnly bool) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("mode", "rw")
	if readOnly {
		q.Set("mode", "ro")
		q.Add("_pragma", "query_only=1")
	} else {
		q.Set("_txlock", "immediate")
	}
	// DSN pragmas apply to EVERY newly opened connection, including replacement
	// connections after a driver error; setting them once on a pool is unsafe.
	for _, pragma := range []string{"foreign_keys=1", "trusted_schema=0", "synchronous=2", fmt.Sprintf("busy_timeout=%d", busyTimeoutMS)} {
		q.Add("_pragma", pragma)
	}
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func configureWAL(ctx context.Context, db *sql.DB) error {
	var journal string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&journal); err != nil {
		return storageError(err)
	}
	if strings.ToLower(journal) != "wal" {
		return ErrClosed
	}
	return nil
}

// Initialize is an explicit OFFLINE operation. It creates only a new database;
// it never adopts, truncates, repairs or chmods an existing file/directory.
func Initialize(ctx context.Context, path string) (err error) {
	path, err = privatePath(path, true)
	if err != nil {
		return err
	}
	lock, err := pathLock(path)
	if err != nil {
		return err
	}
	defer unlock(lock)
	if err := requireFreshDatabasePath(path); err != nil {
		return err
	}
	file, err := reserve(path)
	if err != nil {
		return err
	}
	completed := false
	defer func() {
		if !completed {
			removeDatabaseFiles(path)
		}
	}()
	if err := file.Close(); err != nil {
		return err
	}
	db, err := openDB(ctx, path, false)
	if err != nil {
		return storageError(err)
	}
	defer db.Close()
	if err := createSchema(ctx, db); err != nil {
		return storageError(err)
	}
	if err := validateSchema(ctx, db); err != nil {
		return err
	}
	if err := configureWAL(ctx, db); err != nil {
		return err
	}
	if err := db.Close(); err != nil {
		return err
	}
	if err := syncFileAndParent(path); err != nil {
		return err
	}
	completed = true
	return nil
}

// Open requires an existing initialized database at the CURRENT schema version
// and obtains an exclusive process lock until Close. It validates the schema
// but never migrates: an older known version fails with ErrUpgrade.
func Open(path string) (*Store, error) {
	s, err := openStore(path)
	if err != nil {
		return nil, err
	}
	if s.version != SchemaVersion {
		s.Close()
		return nil, ErrUpgrade
	}
	return s, nil
}

// openStore accepts any known released schema version. Only offline
// maintenance (Migrate, Inspect) may hold a store below the current version.
func openStore(path string) (*Store, error) {
	path, err := privatePath(path, false)
	if err != nil {
		return nil, err
	}
	if err := checkDatabaseFiles(path); err != nil {
		return nil, err
	}
	lock, err := pathLock(path)
	if err != nil {
		return nil, err
	}
	owned := false
	defer func() {
		if !owned {
			unlock(lock)
		}
	}()
	if err := checkDatabaseFiles(path); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db, err := openDB(ctx, path, false)
	if err != nil {
		return nil, storageError(err)
	}
	version, err := knownSchemaVersion(ctx, db)
	if err != nil {
		db.Close()
		return nil, err
	}
	if _, err := infoFrom(ctx, db, version); err != nil {
		db.Close()
		return nil, err
	}
	if err := configureWAL(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	owned = true
	return &Store{db: db, lock: lock, path: path, version: version}, nil
}

// MigrationResult reports an explicit offline schema migration. Backup is nil
// when the database was already current and nothing was changed.
type MigrationResult struct {
	FromVersion int         `json:"from_version"`
	ToVersion   int         `json:"to_version"`
	Backup      *BackupInfo `json:"backup,omitempty"`
}

// Migrate is explicit and offline. It takes the exclusive lock, validates the
// complete DDL of a known older version, writes a verified pre-upgrade backup,
// then applies every pending immutable step and the audit event in ONE
// transaction. Any failure leaves the previous schema unchanged.
func Migrate(ctx context.Context, path string) (MigrationResult, error) {
	s, err := openStore(path)
	if err != nil {
		return MigrationResult{}, err
	}
	defer s.Close()
	from := s.version
	if from == SchemaVersion {
		_, err := s.Info(ctx)
		return MigrationResult{FromVersion: from, ToVersion: from}, err
	}
	actor := Actor{UID: uint32(os.Geteuid())}
	backup, err := s.Backup(ctx, actor)
	if err != nil {
		return MigrationResult{}, err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if err := applyMigrations(ctx, tx, from); err != nil {
			return err
		}
		if err := validateSchema(ctx, tx); err != nil {
			return err
		}
		return appendAudit(ctx, tx, actor, "state.migrated", fmt.Sprintf("v%d-v%d", from, SchemaVersion))
	})
	if err != nil {
		return MigrationResult{}, err
	}
	s.mu.Lock()
	s.version = SchemaVersion
	s.mu.Unlock()
	if err := integrityCheck(ctx, s.db); err != nil {
		return MigrationResult{}, err
	}
	return MigrationResult{FromVersion: from, ToVersion: SchemaVersion, Backup: &backup}, nil
}

// Inspect is an offline inspection and also requires the exclusive lifetime
// lock. It reports older known versions without migrating them. Online status
// reads must go through the running service's local API.
func Inspect(ctx context.Context, path string) (Info, error) {
	s, err := openStore(path)
	if err != nil {
		return Info{}, err
	}
	defer s.Close()
	return s.Info(ctx)
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closeErr
	}
	s.closed = true
	if s.db == nil {
		return nil
	}
	if err := s.db.Close(); err != nil {
		// Retain process ownership if shutdown cannot be established safely.
		s.closeErr = err
		return err
	}
	s.closeErr = unlock(s.lock)
	return s.closeErr
}

func (s *Store) transaction(ctx context.Context, fn func(*sql.Tx) error) error {
	if s == nil {
		return ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.db == nil {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storageError(err)
	}
	defer tx.Rollback()
	var before, after int64
	if err := tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&before); err != nil {
		return storageError(err)
	}
	if err := fn(tx); err != nil {
		return storageError(err)
	}
	if err := tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&after); err != nil {
		return storageError(err)
	}
	if err := tx.Commit(); err != nil {
		return storageError(err)
	}
	if after != before {
		s.changes.Add(1)
	}
	return nil
}

func (s *Store) Info(ctx context.Context) (result Info, err error) {
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		result, err = infoFrom(ctx, tx, s.version)
		return err
	})
	if err != nil {
		return Info{}, err
	}
	return result, nil
}

func infoFrom(ctx context.Context, q querier, version int) (Info, error) {
	i := Info{SchemaVersion: version}
	var bootstrap string
	if err := q.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='generation'").Scan(&i.Generation); err != nil || !idPattern.MatchString(i.Generation) {
		return Info{}, ErrSchema
	}
	if err := q.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='bootstrapped'").Scan(&bootstrap); err != nil || (bootstrap != "0" && bootstrap != "1") {
		return Info{}, ErrSchema
	}
	i.Bootstrapped = bootstrap == "1"
	rpID, err := boundRelyingParty(ctx, q)
	if err != nil {
		return Info{}, err
	}
	i.RPID = rpID
	if err := q.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&i.SQLiteVersion); err != nil {
		return Info{}, err
	}
	if err := q.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&i.UserCount); err != nil {
		return Info{}, err
	}
	if err := q.QueryRowContext(ctx, "SELECT count(*) FROM roles").Scan(&i.RoleCount); err != nil {
		return Info{}, err
	}
	return i, nil
}

func storageError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if errors.Is(err, ErrAudit) {
		return err
	}
	var coded interface{ Code() int }
	if errors.As(err, &coded) {
		switch coded.Code() & 0xff {
		case 5, 6:
			return ErrBusy
		case 19:
			return ErrConflict
		case 13:
			return fmt.Errorf("%w: %w", ErrFull, err)
		}
	}
	if errors.Is(err, syscall.ENOSPC) {
		return fmt.Errorf("%w: %w", ErrFull, err)
	}
	return err
}

func checkDatabaseFiles(path string) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		file, err := openPrivateRead(path + suffix)
		if err != nil {
			if suffix != "" && errors.Is(err, ErrNotFound) {
				continue
			}
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
	}
	return nil
}

// A fresh database name must also have no historic SQLite sidecars. Publishing
// a new database beside an old WAL/journal could resurrect historic state when
// SQLite next opens it. Never remove or adopt such files implicitly.
func requireFreshDatabasePath(path string) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); err == nil {
			return ErrExists
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func removeDatabaseFiles(path string) {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		_ = os.Remove(path + suffix)
	}
}

func syncFileAndParent(path string) error {
	f, err := openPrivateRead(path)
	if err != nil {
		return err
	}
	err = f.Sync()
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func appendAudit(ctx context.Context, tx *sql.Tx, actor Actor, action, target string) error {
	if _, err := tx.ExecContext(ctx, "INSERT INTO audit_events(actor_uid,action,target_id,created_at) VALUES (?,?,?,?)", actor.UID, action, target, timestamp()); err != nil {
		return fmt.Errorf("%w: %w", ErrAudit, err)
	}
	return nil
}
