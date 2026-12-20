package state

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Backup inventory states. A power loss can interrupt Backup between
// its "prepared" audit event, the filesystem publication and its "published"
// audit event; the inventory reconciles both sources of truth.
const (
	BackupComplete       = "complete"        // published event and valid file
	BackupUnaudited      = "unaudited"       // valid file, published event lost
	BackupInvalid        = "invalid"         // file present but not a verifiable backup
	BackupAborted        = "aborted"         // prepared, never published, no file
	BackupMissing        = "missing"         // published event but the file is gone
	BackupPendingResidue = "pending-residue" // interrupted snapshot temporary file
	BackupUnknown        = "unknown-file"    // file with no audit event at all
	backupPendingPrefix  = ".pending-"
	backupFileSuffix     = ".sqlite"
)

// BackupEntry is one backup as seen by both the audit log and the filesystem.
type BackupEntry struct {
	ID            string     `json:"id"`
	State         string     `json:"state"`
	PreparedAt    *time.Time `json:"prepared_at,omitempty"`
	PublishedAt   *time.Time `json:"published_at,omitempty"`
	SchemaVersion int        `json:"schema_version,omitempty"`
	SHA256        string     `json:"sha256,omitempty"`
	Size          int64      `json:"size,omitempty"`
	File          string     `json:"file,omitempty"`
}

// BackupReconciliation reports what a reconciliation did or would do.
type BackupReconciliation struct {
	Applied bool          `json:"applied"`
	Adopted []string      `json:"adopted"`
	Removed []string      `json:"removed"`
	Entries []BackupEntry `json:"entries"`
}

func (s *Store) backupDirectory() string { return filepath.Join(filepath.Dir(s.path), "backups") }

// verifyBackupFile opens a backup read-only and checks its schema (any known
// version) and integrity; it returns the schema version and content hash.
func verifyBackupFile(ctx context.Context, path string) (int, string, int64, error) {
	db, err := openDB(ctx, path, true)
	if err != nil {
		return 0, "", 0, err
	}
	version, err := knownSchemaVersion(ctx, db)
	if err == nil {
		err = validateSchemaAt(ctx, db, version)
	}
	if err == nil {
		err = integrityCheck(ctx, db)
	}
	err = errors.Join(err, db.Close())
	if err != nil {
		return 0, "", 0, err
	}
	f, err := openPrivateRead(path)
	if err != nil {
		return 0, "", 0, err
	}
	defer f.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, f)
	if err != nil {
		return 0, "", 0, err
	}
	return version, fmt.Sprintf("%x", hash.Sum(nil)), size, nil
}

// BackupInventory reconciles audit events and backup files without changing
// anything. Unaudited files are fully verified before being reported valid.
func (s *Store) BackupInventory(ctx context.Context) ([]BackupEntry, error) {
	if s == nil {
		return nil, ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inventoryLocked(ctx)
}

func (s *Store) inventoryLocked(ctx context.Context) ([]BackupEntry, error) {
	if s.closed || s.db == nil {
		return nil, ErrClosed
	}
	entries := map[string]*BackupEntry{}
	entry := func(id string) *BackupEntry {
		if entries[id] == nil {
			entries[id] = &BackupEntry{ID: id}
		}
		return entries[id]
	}
	rows, err := s.db.QueryContext(ctx, `SELECT action,target_id,created_at FROM audit_events
WHERE action IN ('backup.prepared','backup.published','backup.adopted','backup.removed') ORDER BY sequence`)
	if err != nil {
		return nil, storageError(err)
	}
	removed := map[string]bool{}
	for rows.Next() {
		var action, id, created string
		if err := rows.Scan(&action, &id, &created); err != nil {
			rows.Close()
			return nil, storageError(err)
		}
		if !idPattern.MatchString(id) {
			continue
		}
		at, _ := parseTime(created)
		switch action {
		case "backup.prepared":
			entry(id).PreparedAt = &at
		case "backup.published", "backup.adopted":
			entry(id).PublishedAt = &at
		case "backup.removed":
			removed[id] = true
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, storageError(err)
	}
	directory := s.backupDirectory()
	files, err := os.ReadDir(directory)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	present := map[string]bool{}
	var residues []BackupEntry
	for _, file := range files {
		name := file.Name()
		if !file.Type().IsRegular() || !strings.HasSuffix(name, backupFileSuffix) {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, backupPendingPrefix), backupFileSuffix)
		if !idPattern.MatchString(id) {
			continue
		}
		if strings.HasPrefix(name, backupPendingPrefix) {
			residues = append(residues, BackupEntry{ID: id, State: BackupPendingResidue, File: name})
			continue
		}
		present[id] = true
		e := entry(id)
		e.File = name
		version, sum, size, verr := verifyBackupFile(ctx, filepath.Join(directory, name))
		switch {
		case verr != nil:
			e.State = BackupInvalid
		case e.PublishedAt != nil:
			e.State, e.SchemaVersion, e.SHA256, e.Size = BackupComplete, version, sum, size
		case e.PreparedAt != nil:
			e.State, e.SchemaVersion, e.SHA256, e.Size = BackupUnaudited, version, sum, size
		default:
			e.State, e.SchemaVersion, e.SHA256, e.Size = BackupUnknown, version, sum, size
		}
	}
	result := append([]BackupEntry{}, residues...)
	for id, e := range entries {
		if present[id] {
			result = append(result, *e)
			continue
		}
		if removed[id] {
			continue
		}
		if e.PublishedAt != nil {
			e.State = BackupMissing
		} else {
			e.State = BackupAborted
		}
		result = append(result, *e)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].State != result[j].State {
			return result[i].State < result[j].State
		}
		return result[i].ID < result[j].ID
	})
	return result, nil
}

// ReconcileBackups applies the inventory: pending residues and invalid files
// are removed, valid unaudited backups are adopted (audited). Missing files
// and unknown files are reported, never silently adopted or deleted. Without
// apply it only reports what it would do.
func (s *Store) ReconcileBackups(ctx context.Context, actor Actor, apply bool) (BackupReconciliation, error) {
	if s == nil {
		return BackupReconciliation{}, ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.inventoryLocked(ctx)
	if err != nil {
		return BackupReconciliation{}, err
	}
	report := BackupReconciliation{Applied: apply, Adopted: []string{}, Removed: []string{}}
	directory := s.backupDirectory()
	for _, e := range entries {
		switch e.State {
		case BackupUnaudited:
			if apply {
				if err := auditStandalone(ctx, s.db, actor, "backup.adopted", e.ID); err != nil {
					return report, err
				}
			}
			report.Adopted = append(report.Adopted, e.ID)
		case BackupPendingResidue, BackupInvalid:
			if apply {
				if err := os.Remove(filepath.Join(directory, e.File)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return report, err
				}
				if err := auditStandalone(ctx, s.db, actor, "backup.removed", e.ID); err != nil {
					return report, err
				}
			}
			report.Removed = append(report.Removed, e.File)
		}
	}
	if apply {
		entries, err = s.inventoryLocked(ctx)
		if err != nil {
			return report, err
		}
	}
	report.Entries = entries
	return report, nil
}

// PruneBackups enforces retention on complete backups: the newest keep are
// always kept; older ones are removed once older than maxAge. Every removal
// is audited before the file disappears.
func (s *Store) PruneBackups(ctx context.Context, actor Actor, keep int, maxAge time.Duration, apply bool) ([]string, error) {
	if keep < 1 || keep > 1000 || maxAge < 24*time.Hour {
		return nil, ErrInvalid
	}
	if s == nil {
		return nil, ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.inventoryLocked(ctx)
	if err != nil {
		return nil, err
	}
	var complete []BackupEntry
	for _, e := range entries {
		if e.State == BackupComplete && e.PublishedAt != nil {
			complete = append(complete, e)
		}
	}
	sort.Slice(complete, func(i, j int) bool { return complete[i].PublishedAt.After(*complete[j].PublishedAt) })
	pruned := []string{}
	cutoff := time.Now().UTC().Add(-maxAge)
	for index, e := range complete {
		if index < keep || e.PublishedAt.After(cutoff) {
			continue
		}
		if apply {
			if err := auditStandalone(ctx, s.db, actor, "backup.removed", e.ID); err != nil {
				return pruned, err
			}
			if err := os.Remove(filepath.Join(s.backupDirectory(), e.File)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return pruned, err
			}
		}
		pruned = append(pruned, e.ID)
	}
	return pruned, nil
}

// OpenBackup opens a complete backup for export after re-verifying it.
func (s *Store) OpenBackup(ctx context.Context, id string) (*os.File, BackupEntry, error) {
	if !idPattern.MatchString(id) {
		return nil, BackupEntry{}, ErrNotFound
	}
	entries, err := s.BackupInventory(ctx)
	if err != nil {
		return nil, BackupEntry{}, err
	}
	for _, e := range entries {
		if e.ID == id && (e.State == BackupComplete || e.State == BackupUnaudited) {
			f, err := openPrivateRead(filepath.Join(s.backupDirectory(), e.File))
			if err != nil {
				return nil, BackupEntry{}, err
			}
			return f, e, nil
		}
	}
	return nil, BackupEntry{}, ErrNotFound
}
