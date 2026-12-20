package state

import (
	"context"
	"errors"
	"testing"
)

func TestRelyingPartyIsBoundOnceAndVerified(t *testing.T) {
	ctx := context.Background()
	s, _ := fixture(t)
	if info, err := s.Info(ctx); err != nil || info.RPID != "" {
		t.Fatalf("fresh state already bound: %+v %v", info, err)
	}
	if err := s.BindRelyingParty(ctx, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty rp id accepted: %v", err)
	}
	if err := s.BindRelyingParty(ctx, "auth.example.test"); err != nil {
		t.Fatal(err)
	}
	if err := s.BindRelyingParty(ctx, "auth.example.test"); err != nil {
		t.Fatalf("same rp id refused: %v", err)
	}
	if err := s.BindRelyingParty(ctx, "other.example.test"); !errors.Is(err, ErrRelyingPartyMismatch) {
		t.Fatalf("changed rp id accepted: %v", err)
	}
	info, err := s.Info(ctx)
	if err != nil || info.RPID != "auth.example.test" {
		t.Fatalf("binding not reported: %+v %v", info, err)
	}
	events, err := s.Audit(ctx, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	bound := 0
	for _, event := range events {
		if event.Action == "relying_party.bound" {
			bound++
		}
	}
	if bound != 1 {
		t.Fatalf("binding audited %d times", bound)
	}
}
