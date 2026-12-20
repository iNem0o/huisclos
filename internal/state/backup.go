package state

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func auditStandalone(ctx context.Context, db *sql.DB, actor Actor, action, target string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return storageError(err)
	}
	defer tx.Rollback()
	if err := appendAudit(ctx, tx, actor, action, target); err != nil {
		return err
	}
	return storageError(tx.Commit())
}

// Backup creates a coherent snapshot using SQLite VACUUM INTO. Its destination
// is server-generated under <database parent>/backups, never a client path.
// A prepared event precedes snapshot creation; the finished event follows safe
// publication. Failed final audit removes the published file. A power loss
// between filesystem publication and the final SQLite audit may leave an
// orphan backup, never new access rights.
// BackupInventory and ReconcileBackups (backup_inventory.go) reconcile the
// prepared/published events with the files after such an interruption.
func (s *Store) Backup(ctx context.Context, actor Actor) (info BackupInfo, err error) {
	// Filesystem steps (reserve, sync, publish) report ENOSPC directly.
	defer func() {
		if errors.Is(err, syscall.ENOSPC) && !errors.Is(err, ErrFull) {
			err = fmt.Errorf("%w: %w", ErrFull, err)
		}
	}()
	return s.backup(ctx, actor)
}

func (s *Store) backup(ctx context.Context, actor Actor) (BackupInfo, error) {
	if s == nil {
		return BackupInfo{}, ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.db == nil {
		return BackupInfo{}, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return BackupInfo{}, err
	}
	id, err := newID()
	if err != nil {
		return BackupInfo{}, err
	}
	final, err := privatePath(filepath.Join(filepath.Dir(s.path), "backups", id+".sqlite"), true)
	if err != nil {
		return BackupInfo{}, err
	}
	pending := filepath.Join(filepath.Dir(final), ".pending-"+id+".sqlite")
	f, err := reserve(pending)
	if err != nil {
		return BackupInfo{}, err
	}
	defer os.Remove(pending)
	if err := f.Close(); err != nil {
		return BackupInfo{}, err
	}
	if err := auditStandalone(ctx, s.db, actor, "backup.prepared", id); err != nil {
		return BackupInfo{}, err
	}
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", pending); err != nil {
		return BackupInfo{}, storageError(err)
	}
	clone, err := openDB(ctx, pending, true)
	if err != nil {
		return BackupInfo{}, storageError(err)
	}
	if err := validateSchemaAt(ctx, clone, s.version); err != nil {
		clone.Close()
		return BackupInfo{}, err
	}
	if err := integrityCheck(ctx, clone); err != nil {
		clone.Close()
		return BackupInfo{}, err
	}
	if err := clone.Close(); err != nil {
		return BackupInfo{}, err
	}
	if err := syncFileAndParent(pending); err != nil {
		return BackupInfo{}, err
	}
	f, err = openPrivateRead(pending)
	if err != nil {
		return BackupInfo{}, err
	}
	hash := sha256.New()
	size, err := io.Copy(hash, f)
	err = errors.Join(err, f.Close())
	if err != nil {
		return BackupInfo{}, err
	}
	if err := publishNoReplace(pending, final); err != nil {
		return BackupInfo{}, err
	}
	published := false
	defer func() {
		if !published {
			_ = os.Remove(final)
		}
	}()
	if err := syncFileAndParent(final); err != nil {
		return BackupInfo{}, err
	}
	if err := auditStandalone(ctx, s.db, actor, "backup.published", id); err != nil {
		return BackupInfo{}, err
	}
	published = true
	return BackupInfo{ID: id, SHA256: fmt.Sprintf("%x", hash.Sum(nil)), Size: size, CreatedAt: time.Now().UTC()}, nil
}

// Restore is an explicit offline operation. It NEVER overwrites a destination.
// A verified standalone backup is copied to a new database under its own lock;
// every user is disabled and its epoch incremented, and the generation changes
// before that lock is released. No historic access is silently re-enabled.
// A backup of an older known schema version is restored at that version and
// must then be migrated explicitly before the service can open it.
func Restore(ctx context.Context, backupPath, newDBPath string) error {
	return restore(ctx, backupPath, newDBPath, publishNoReplace)
}

// The filesystem publication boundary is explicit so crash/failure tests can
// exercise a real SQLite restore without an activation switch or runtime flag.
func restore(ctx context.Context, backupPath, newDBPath string, publish func(string, string) error) error {
	source, err := privatePath(backupPath, false)
	if err != nil {
		return err
	}
	destination, err := privatePath(newDBPath, true)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(destination); err == nil {
		return ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	sourceLock, err := pathLock(source)
	if err != nil {
		return err
	}
	defer unlock(sourceLock)
	// Restore accepts a coherent standalone snapshot, not a raw live DB copy
	// with potentially missing WAL records or an unrecovered journal.
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(source + suffix); err == nil {
			return ErrIntegrity
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	input, err := openPrivateRead(source)
	if err != nil {
		return err
	}
	defer input.Close()
	verification, err := openDB(ctx, source, true)
	if err != nil {
		return storageError(err)
	}
	version, err := knownSchemaVersion(ctx, verification)
	if err != nil {
		verification.Close()
		return err
	}
	if _, err := infoFrom(ctx, verification, version); err != nil {
		verification.Close()
		return err
	}
	if err := integrityCheck(ctx, verification); err != nil {
		verification.Close()
		return err
	}
	if err := verification.Close(); err != nil {
		return err
	}
	lock, err := pathLock(destination)
	if err != nil {
		return err
	}
	defer unlock(lock)
	if err := requireFreshDatabasePath(destination); err != nil {
		return err
	}
	stagingID, err := newID()
	if err != nil {
		return err
	}
	pending := filepath.Join(filepath.Dir(destination), ".restore-"+stagingID+".sqlite")
	output, err := reserve(pending)
	if err != nil {
		return err
	}
	completed := false
	published := false
	defer func() {
		if !completed {
			removeDatabaseFiles(pending)
			if published {
				removeDatabaseFiles(destination)
			}
		}
	}()
	_, copyErr := io.Copy(output, input)
	if err := errors.Join(copyErr, output.Sync(), output.Close()); err != nil {
		return err
	}
	db, err := openDB(ctx, pending, false)
	if err != nil {
		return storageError(err)
	}
	defer db.Close()
	if err := validateSchemaAt(ctx, db, version); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return storageError(err)
	}
	defer tx.Rollback()
	generation, err := newID()
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE users SET state='DISABLED',auth_epoch=auth_epoch+1,updated_at=?", timestamp()); err != nil {
		return storageError(err)
	}
	if version >= 2 {
		// Historic browser state never survives a restore: sessions and
		// in-flight ceremonies disappear and pending invitations are revoked.
		for _, statement := range []string{
			"DELETE FROM ceremonies",
			"DELETE FROM sessions",
			"UPDATE invitations SET state='REVOKED',updated_at=? WHERE state='PENDING'",
		} {
			var args []any
			if strings.Contains(statement, "?") {
				args = append(args, timestamp())
			}
			if _, err := tx.ExecContext(ctx, statement, args...); err != nil {
				return storageError(err)
			}
		}
	}
	if version >= 5 {
		// Unredeemed native-client grants never survive a restore.
		if _, err := tx.ExecContext(ctx, "DELETE FROM connect_grants"); err != nil {
			return storageError(err)
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE meta SET value=? WHERE key='generation'", generation); err != nil {
		return err
	}
	if err := appendAudit(ctx, tx, Actor{UID: uint32(os.Geteuid())}, "state.restored", generation); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return storageError(err)
	}
	if err := integrityCheck(ctx, db); err != nil {
		return err
	}
	if err := configureWAL(ctx, db); err != nil {
		return err
	}
	if err := db.Close(); err != nil {
		return err
	}
	if err := syncFileAndParent(pending); err != nil {
		return err
	}
	// Publish only after every identity was invalidated and the new generation
	// committed. A process crash before this rename leaves no final database
	// containing historic ACTIVE users for a future service to adopt.
	if err := publish(pending, destination); err != nil {
		return err
	}
	published = true
	if err := syncFileAndParent(destination); err != nil {
		return err
	}
	completed = true
	return nil
}
