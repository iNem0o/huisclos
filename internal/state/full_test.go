package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"syscall"
	"testing"
)

type codedError int

func (c codedError) Error() string { return fmt.Sprintf("sqlite code %d", int(c)) }
func (c codedError) Code() int     { return int(c) }

func TestFullStorageIsReportedExplicitly(t *testing.T) {
	for name, err := range map[string]error{
		"sqlite full":   codedError(13),
		"extended full": codedError(13 | 0x100),
		"enospc":        fmt.Errorf("write: %w", syscall.ENOSPC),
	} {
		if mapped := storageError(err); !errors.Is(mapped, ErrFull) {
			t.Errorf("%s not reported as full: %v", name, mapped)
		}
	}
	if errors.Is(storageError(codedError(5)), ErrFull) {
		t.Fatal("busy reported as full")
	}
}

func TestEmptyBackupInventoryIsAnEmptyList(t *testing.T) {
	s, _ := fixture(t)
	entries, err := s.BackupInventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(entries)
	if string(encoded) != "[]" {
		t.Fatalf("empty inventory encodes as %s", encoded)
	}
}
