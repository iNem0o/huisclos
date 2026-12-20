//go:build linux

package state

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestRestoreCrashBeforePublication(t *testing.T) {
	if os.Getenv("CADDY_STATE_TEST_RESTORE_CHILD") == "1" {
		// This branch exists only in the Go test executable. Production Restore
		// always uses publishNoReplace and reads no test environment flags.
		err := restore(context.Background(), os.Getenv("CADDY_STATE_TEST_BACKUP"), os.Getenv("CADDY_STATE_TEST_DESTINATION"), func(_, _ string) error {
			if err := os.WriteFile(os.Getenv("CADDY_STATE_TEST_READY"), []byte("ready"), 0o600); err != nil {
				return err
			}
			select {} // Parent kills this real process at the publication boundary.
		})
		t.Fatalf("child should have been killed before publication, returned %v", err)
	}
	s, path := fixture(t)
	u := user(t, s, "historic-active")
	seedActive(t, s, u.ID)
	backup, err := s.Backup(context.Background(), testActor)
	if err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(filepath.Dir(path), "backups", backup.ID+".sqlite")
	directory := privateTempDir(t)
	destination := filepath.Join(directory, "state", "restored.sqlite")
	ready := filepath.Join(directory, "ready")
	command := exec.Command(os.Args[0], "-test.run=^TestRestoreCrashBeforePublication$")
	command.Env = append(os.Environ(), "CADDY_STATE_TEST_RESTORE_CHILD=1", "CADDY_STATE_TEST_BACKUP="+backupPath,
		"CADDY_STATE_TEST_DESTINATION="+destination, "CADDY_STATE_TEST_READY="+ready)
	var logs bytes.Buffer
	command.Stdout, command.Stderr = &logs, &logs
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("restore child exited before barrier: %v %s", err, logs.String())
		default:
		}
		if time.Now().After(deadline) {
			command.Process.Kill()
			<-done
			t.Fatalf("restore child did not reach barrier: %s", logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("restore child exited successfully instead of being killed")
	}
	if _, err := os.Stat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a final database became visible before publication: %v", err)
	}
	pending, err := filepath.Glob(filepath.Join(filepath.Dir(destination), ".restore-*.sqlite"))
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected one interrupted staging snapshot: %v %v", pending, err)
	}
	if _, err := Open(pending[0]); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("interrupted staging database was adoptable: %v", err)
	}
	staged, err := openDB(context.Background(), pending[0], true)
	if err != nil {
		t.Fatal(err)
	}
	defer staged.Close()
	var state string
	var epoch uint64
	if err := staged.QueryRow("SELECT state,auth_epoch FROM users WHERE id=?", u.ID).Scan(&state, &epoch); err != nil || state != string(Disabled) || epoch != u.AuthEpoch+1 {
		t.Fatalf("staging was not invalidated before publication: %s %d %v", state, epoch, err)
	}
}

func TestInitializeAndRestoreRejectHistoricDestinationSidecars(t *testing.T) {
	s, path := fixture(t)
	backup, err := s.Backup(context.Background(), testActor)
	if err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(filepath.Dir(path), "backups", backup.ID+".sqlite")
	operations := map[string]func(string) error{
		"initialize": func(path string) error { return Initialize(context.Background(), path) },
		"restore":    func(path string) error { return Restore(context.Background(), backupPath, path) },
	}
	for name, operation := range operations {
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			t.Run(name+suffix, func(t *testing.T) {
				parent := filepath.Join(privateTempDir(t), "state")
				if err := os.Mkdir(parent, 0o700); err != nil {
					t.Fatal(err)
				}
				destination := filepath.Join(parent, "new.sqlite")
				const historic = "historic SQLite sidecar must remain untouched"
				if err := os.WriteFile(destination+suffix, []byte(historic), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := operation(destination); !errors.Is(err, ErrExists) {
					t.Fatalf("historic sidecar accepted: %v", err)
				}
				if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("destination was created beside old sidecar: %v", err)
				}
				contents, err := os.ReadFile(destination + suffix)
				if err != nil || string(contents) != historic {
					t.Fatalf("existing sidecar was modified: %q %v", contents, err)
				}
			})
		}
	}
}

func TestRestoreFailureDuringInvalidationLeavesNoFinalDatabase(t *testing.T) {
	s, path := fixture(t)
	u := user(t, s, "epoch-overflow")
	if _, err := s.db.Exec("UPDATE users SET state='ACTIVE',auth_epoch=? WHERE id=?", int64(math.MaxInt64), u.ID); err != nil {
		t.Fatal(err)
	}
	backup, err := s.Backup(context.Background(), testActor)
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(filepath.Dir(path), "backups", backup.ID+".sqlite")
	destination := filepath.Join(privateTempDir(t), "state", "restored.sqlite")
	if err := Restore(context.Background(), source, destination); err == nil {
		t.Fatal("epoch overflow should abort restoration")
	}
	if _, err := os.Stat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed invalidation left a final database")
	}
	pending, err := filepath.Glob(filepath.Join(filepath.Dir(destination), ".restore-*.sqlite"))
	if err != nil || len(pending) != 0 {
		t.Fatalf("ordinary failure did not clean staging: %v %v", pending, err)
	}
}

func TestRestoreRejectsCorruptAndNonStandaloneBackups(t *testing.T) {
	for _, kind := range []string{"corrupt", "wal"} {
		t.Run(kind, func(t *testing.T) {
			s, path := fixture(t)
			backup, err := s.Backup(context.Background(), testActor)
			if err != nil {
				t.Fatal(err)
			}
			source := filepath.Join(filepath.Dir(path), "backups", backup.ID+".sqlite")
			if kind == "corrupt" {
				if err := os.WriteFile(source, []byte("not a security database"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(source+"-wal", nil, 0o600); err != nil {
				t.Fatal(err)
			}
			destination := filepath.Join(privateTempDir(t), "state", "restored.sqlite")
			if err := Restore(context.Background(), source, destination); err == nil {
				t.Fatal("unsafe backup restored")
			}
			if _, err := os.Stat(destination); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unsafe backup left a final database")
			}
		})
	}
}
