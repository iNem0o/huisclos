package accessguard

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iNem0o/huisclos/internal/state"
)

type fakeChanges struct{ value atomic.Uint64 }

func (f *fakeChanges) Changes() uint64 { return f.value.Load() }

func waitDone(t *testing.T, ctx context.Context, within time.Duration) {
	t.Helper()
	select {
	case <-ctx.Done():
	case <-time.After(within):
		t.Fatal("flow still open")
	}
}

func TestFlowsCloseOnlyWhenTheirCheckFails(t *testing.T) {
	changes := &fakeChanges{}
	registry := newFlowRegistry(changes, 10*time.Millisecond, time.Hour)
	t.Cleanup(registry.shutdown)
	var revoked atomic.Bool
	var checks atomic.Int64
	revocable, releaseRevocable := registry.track(context.Background(), func(context.Context) error {
		checks.Add(1)
		if revoked.Load() {
			return state.ErrNotFound
		}
		return nil
	})
	defer releaseRevocable()
	healthy, releaseHealthy := registry.track(context.Background(), func(context.Context) error { return nil })
	defer releaseHealthy()

	// Without a committed write and before the sweep, nothing is re-checked.
	time.Sleep(50 * time.Millisecond)
	if checks.Load() != 0 {
		t.Fatalf("flows re-checked without any change: %d", checks.Load())
	}
	changes.value.Add(1)
	deadline := time.Now().Add(time.Second)
	for checks.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if revocable.Err() != nil || healthy.Err() != nil {
		t.Fatal("a still-authorized flow was closed")
	}
	revoked.Store(true)
	changes.value.Add(1)
	waitDone(t, revocable, time.Second)
	if !errors.Is(context.Cause(revocable), errFlowRevoked) {
		t.Fatalf("unexpected cause: %v", context.Cause(revocable))
	}
	if healthy.Err() != nil {
		t.Fatal("revoking one credential closed another flow")
	}
	if registry.open() != 1 {
		t.Fatalf("revoked flow still tracked: %d", registry.open())
	}
}

func TestFlowsFailClosedOnCheckErrorsAndPeriodicSweep(t *testing.T) {
	registry := newFlowRegistry(&fakeChanges{}, 10*time.Millisecond, 50*time.Millisecond)
	t.Cleanup(registry.shutdown)
	// No write ever happens: the periodic sweep still runs (time-based expiry),
	// and an unavailable store closes the flow instead of keeping it open.
	unavailable, release := registry.track(context.Background(), func(context.Context) error { return state.ErrClosed })
	defer release()
	waitDone(t, unavailable, time.Second)
	slow, releaseSlow := registry.track(context.Background(), func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	defer releaseSlow()
	waitDone(t, slow, flowCheckTimeout+time.Second)
}

func TestFlowReleaseAndShutdown(t *testing.T) {
	registry := newFlowRegistry(&fakeChanges{}, 10*time.Millisecond, time.Hour)
	finished, release := registry.track(context.Background(), func(context.Context) error { return nil })
	release()
	if finished.Err() == nil || registry.open() != 0 {
		t.Fatal("released flow kept its context or its entry")
	}
	open, releaseOpen := registry.track(context.Background(), func(context.Context) error { return nil })
	defer releaseOpen()
	registry.shutdown()
	waitDone(t, open, time.Second)
	if !errors.Is(context.Cause(open), errFlowRevoked) {
		t.Fatalf("shutdown did not close open flows: %v", context.Cause(open))
	}
	registry.shutdown() // idempotent
	late, releaseLate := registry.track(context.Background(), func(context.Context) error { return nil })
	defer releaseLate()
	if late.Err() == nil {
		t.Fatal("a flow was admitted after shutdown")
	}
}
