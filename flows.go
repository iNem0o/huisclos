package accessguard

import (
	"context"
	"errors"
	"sync"
	"time"
)

// errFlowRevoked is the cancellation cause of a forwarded request whose
// credential no longer grants the route permission.
var errFlowRevoked = errors.New("access revoked while the request was open")

const (
	// flowTick bounds the delay between a committed revocation and the
	// closure of the flows it affects (target: 5 seconds).
	flowTick = time.Second
	// flowSweep re-checks every flow even without writes, for time-based
	// expiry (token, certificate, session absolute and idle limits).
	flowSweep = 30 * time.Second
	// flowCheckTimeout bounds one re-authorization; a timeout closes the flow.
	flowCheckTimeout = 2 * time.Second
)

// flowCheck re-runs the authorization that admitted a request, with the same
// credential and permission. Any error, including storage unavailability,
// closes the flow: an open stream never outlives a check it cannot pass.
type flowCheck func(context.Context) error

type flow struct {
	check  flowCheck
	cancel context.CancelCauseFunc
}

type changeCounter interface{ Changes() uint64 }

// flowRegistry tracks forwarded authenticated requests (WebSocket tunnels,
// SSE and other long responses alike) and cancels the context of those whose
// authorization fails after a security change. Cancelling the request context
// makes reverse_proxy close the upstream connection, which ends the tunnel or
// the streamed response; no ResponseWriter wrapper is involved.
type flowRegistry struct {
	changes changeCounter
	tick    time.Duration
	sweep   time.Duration

	mu    sync.Mutex
	flows map[*flow]struct{}

	stop chan struct{}
	done chan struct{}
}

func newFlowRegistry(changes changeCounter, tick, sweep time.Duration) *flowRegistry {
	r := &flowRegistry{changes: changes, tick: tick, sweep: sweep, flows: make(map[*flow]struct{}),
		stop: make(chan struct{}), done: make(chan struct{})}
	go r.run()
	return r
}

// track derives the context to forward with and returns its release
// function, which the caller defers around the downstream handler.
func (r *flowRegistry) track(parent context.Context, check flowCheck) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	f := &flow{check: check, cancel: cancel}
	r.mu.Lock()
	select {
	case <-r.stop:
		r.mu.Unlock()
		cancel(errFlowRevoked)
		return ctx, func() {}
	default:
	}
	r.flows[f] = struct{}{}
	r.mu.Unlock()
	return ctx, func() {
		r.mu.Lock()
		delete(r.flows, f)
		r.mu.Unlock()
		cancel(context.Canceled)
	}
}

func (r *flowRegistry) open() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.flows)
}

func (r *flowRegistry) run() {
	defer close(r.done)
	ticker := time.NewTicker(r.tick)
	defer ticker.Stop()
	seen, last := r.changes.Changes(), time.Now()
	for {
		select {
		case <-r.stop:
			return
		case now := <-ticker.C:
			current := r.changes.Changes()
			if current == seen && now.Sub(last) < r.sweep {
				continue
			}
			// Read the counter before checking: a write committed during the
			// sweep (including a throttled last-used touch) triggers another.
			seen, last = current, now
			r.recheck()
		}
	}
}

func (r *flowRegistry) recheck() {
	r.mu.Lock()
	snapshot := make([]*flow, 0, len(r.flows))
	for f := range r.flows {
		snapshot = append(snapshot, f)
	}
	r.mu.Unlock()
	for _, f := range snapshot {
		ctx, cancel := context.WithTimeout(context.Background(), flowCheckTimeout)
		err := f.check(ctx)
		cancel()
		if err != nil {
			r.close(f)
		}
	}
}

func (r *flowRegistry) close(f *flow) {
	r.mu.Lock()
	delete(r.flows, f)
	r.mu.Unlock()
	f.cancel(errFlowRevoked)
}

// shutdown stops re-checking and closes every open flow: without the access
// service there is nothing left to authorize them against.
func (r *flowRegistry) shutdown() {
	r.mu.Lock()
	select {
	case <-r.stop:
		r.mu.Unlock()
		<-r.done
		return
	default:
	}
	close(r.stop)
	open := make([]*flow, 0, len(r.flows))
	for f := range r.flows {
		open = append(open, f)
	}
	r.flows = make(map[*flow]struct{})
	r.mu.Unlock()
	<-r.done
	for _, f := range open {
		f.cancel(errFlowRevoked)
	}
}
