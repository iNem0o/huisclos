package state

import (
	"context"
	"errors"
	"testing"
)

func TestChangesCountsOnlyCommittedWrites(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	start := s.Changes()
	if _, err := s.Info(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ListUsers(ctx, 10, ""); err != nil {
		t.Fatal(err)
	}
	if s.Changes() != start {
		t.Fatal("read-only transactions moved the change counter")
	}
	u := user(t, s, "carol")
	afterCreate := s.Changes()
	if afterCreate == start {
		t.Fatal("a committed write did not move the change counter")
	}
	// A failing write is rolled back and must not count.
	if _, err := s.CreateUser(ctx, testActor, UserInput{Username: u.Username}); err == nil {
		t.Fatal("duplicate user accepted")
	}
	if _, err := s.GetUser(ctx, "00000000-0000-4000-8000-000000000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unexpected lookup result: %v", err)
	}
	if s.Changes() != afterCreate {
		t.Fatal("a rolled-back or read-only transaction moved the change counter")
	}
	var nilStore *Store
	if nilStore.Changes() != 0 {
		t.Fatal("nil store reports changes")
	}
}
