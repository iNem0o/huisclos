package state

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func states(entries []BackupEntry) map[string]string {
	result := map[string]string{}
	for _, e := range entries {
		result[e.ID] = e.State
	}
	return result
}

func TestBackupInventoryReconcilesEveryInterruptedState(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	directory := s.backupDirectory()
	complete, err := s.Backup(ctx, testActor)
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(directory, complete.ID+".sqlite")
	id := func() string {
		value, err := newID()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	prepared := func(value string) {
		if err := auditStandalone(ctx, s.db, testActor, "backup.prepared", value); err != nil {
			t.Fatal(err)
		}
	}
	// Power loss after publication, before the final audit: valid but unaudited.
	unaudited := id()
	prepared(unaudited)
	copyFile(t, source, filepath.Join(directory, unaudited+".sqlite"))
	// Interrupted snapshot: pending residue.
	residue := id()
	prepared(residue)
	if err := os.WriteFile(filepath.Join(directory, ".pending-"+residue+".sqlite"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Torn file at the final name.
	invalid := id()
	prepared(invalid)
	if err := os.WriteFile(filepath.Join(directory, invalid+".sqlite"), []byte("not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Prepared then crashed before any file.
	aborted := id()
	prepared(aborted)
	// Published, then deleted outside huisclos.
	gone, err := s.Backup(ctx, testActor)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(directory, gone.ID+".sqlite")); err != nil {
		t.Fatal(err)
	}
	// A file nobody announced.
	unknown := id()
	copyFile(t, source, filepath.Join(directory, unknown+".sqlite"))

	entries, err := s.BackupInventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{complete.ID: BackupComplete, unaudited: BackupUnaudited, residue: BackupPendingResidue,
		invalid: BackupInvalid, aborted: BackupAborted, gone.ID: BackupMissing, unknown: BackupUnknown}
	got := states(entries)
	for key, state := range want {
		if got[key] != state {
			t.Errorf("%s: %s, want %s", key, got[key], state)
		}
	}
	for _, e := range entries {
		if e.ID == complete.ID && (e.SHA256 != complete.SHA256 || e.SchemaVersion != SchemaVersion) {
			t.Fatalf("complete backup not verified: %+v", e)
		}
	}

	dry, err := s.ReconcileBackups(ctx, testActor, false)
	if err != nil || dry.Applied || len(dry.Adopted) != 1 || len(dry.Removed) != 2 {
		t.Fatalf("dry run: %+v %v", dry, err)
	}
	if _, err := os.Stat(filepath.Join(directory, invalid+".sqlite")); err != nil {
		t.Fatal("dry run changed the filesystem")
	}
	applied, err := s.ReconcileBackups(ctx, testActor, true)
	if err != nil {
		t.Fatal(err)
	}
	after := states(applied.Entries)
	if after[unaudited] != BackupComplete || after[gone.ID] != BackupMissing || after[unknown] != BackupUnknown {
		t.Fatalf("after reconciliation: %v", after)
	}
	if _, exists := after[invalid]; exists {
		t.Fatalf("invalid backup still listed: %v", after)
	}
	for _, name := range []string{invalid + ".sqlite", ".pending-" + residue + ".sqlite"} {
		if _, err := os.Stat(filepath.Join(directory, name)); !os.IsNotExist(err) {
			t.Fatalf("%s not removed: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(directory, unknown+".sqlite")); err != nil {
		t.Fatal("an unknown file was deleted")
	}
	// The adopted backup is exportable and verified again on open.
	f, entry, err := s.OpenBackup(ctx, unaudited)
	if err != nil || entry.SHA256 != complete.SHA256 {
		t.Fatalf("export of the adopted backup: %+v %v", entry, err)
	}
	f.Close()
	if _, _, err := s.OpenBackup(ctx, gone.ID); err == nil {
		t.Fatal("a missing backup was exported")
	}
}

func TestBackupRetentionKeepsTheNewestAndRemovesOldOnes(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	var ids []string
	for range 4 {
		b, err := s.Backup(ctx, testActor)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, b.ID)
	}
	// Age the two oldest beyond the retention period.
	old := formatFixed(time.Now().Add(-40 * 24 * time.Hour))
	for _, id := range ids[:2] {
		if _, err := s.db.Exec("UPDATE audit_events SET created_at=? WHERE target_id=? AND action='backup.published'", old, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.PruneBackups(ctx, testActor, 0, 30*24*time.Hour, false); err == nil {
		t.Fatal("keep=0 accepted")
	}
	planned, err := s.PruneBackups(ctx, testActor, 3, 30*24*time.Hour, false)
	if err != nil || len(planned) != 1 {
		t.Fatalf("keep the newest three: %v %v", planned, err)
	}
	pruned, err := s.PruneBackups(ctx, testActor, 1, 30*24*time.Hour, true)
	if err != nil || len(pruned) != 2 {
		t.Fatalf("prune: %v %v", pruned, err)
	}
	remaining := states(mustInventory(t, s))
	for _, id := range ids[:2] {
		if _, listed := remaining[id]; listed {
			t.Fatalf("pruned backup %s still listed", id)
		}
	}
	for _, id := range ids[2:] {
		if remaining[id] != BackupComplete {
			t.Fatalf("recent backup %s: %s", id, remaining[id])
		}
	}
}

func mustInventory(t *testing.T, s *Store) []BackupEntry {
	t.Helper()
	entries, err := s.BackupInventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return entries
}
