package backchannel

import (
	"context"
	"log/slog"
	"sync"
)

const maxPending = 256

// Back-Channel Logout 1.0 §2.3 encourages parallel delivery. Workers start
// on demand and exit when the process-wide queue empties. The lock protects
// admission and worker exit together, so no target can be stranded.
type deliveryQueue struct {
	mu      sync.Mutex
	active  int
	pending chan Target
	done    chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
}

var deliveries = deliveryQueue{pending: make(chan Target, maxPending)}

// Notify only runs after the revoking transaction commits. Never wait for a
// remote RP or retain the caller's whole batch behind a busy worker.
func Notify(targets []Target) {
	for _, t := range targets {
		if reason := deliveries.offer(t); reason != "" {
			// Back-Channel Logout §2.5: delivery is best effort, without retries.
			recordFailure(t.ClientID, reason)
		}
	}
}

func (q *deliveryQueue) offer(t Target) string {
	q.mu.Lock()
	defer q.mu.Unlock()
	// Back-Channel Logout §2.5: reject late work until cancelled workers exit.
	if q.active > 0 && q.ctx.Err() != nil {
		return "shutting down"
	}
	// Back-Channel Logout §2.3: reserve active slots before buffering targets.
	if q.active < maxConcurrent {
		if q.active == 0 {
			q.done = make(chan struct{})
			q.ctx, q.cancel = context.WithCancel(context.Background())
		}
		q.active++
		go q.run(q.ctx, t)
		return ""
	}
	select {
	case q.pending <- t:
		return ""
	default:
		return "queue full"
	}
}

func (q *deliveryQueue) run(ctx context.Context, t Target) {
	for {
		deliver(ctx, t)
		q.mu.Lock()
		select {
		case t = <-q.pending:
			q.mu.Unlock()
		default:
			q.active--
			if q.active == 0 {
				q.cancel()
				close(q.done)
			}
			q.mu.Unlock()
			return
		}
	}
}

// Wait waits for current deliveries to finish without a deadline.
func Wait() { Drain(context.Background()) }

// Drain waits after producers stop. At shutdown, cancel outstanding HTTP
// requests and discard queued targets without signing or sending them.
func Drain(ctx context.Context) {
	q := &deliveries
	q.mu.Lock()
	done := q.done
	q.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
		q.mu.Lock()
		defer q.mu.Unlock()
		// Back-Channel Logout §2.5: never cancel a later group of deliveries.
		if q.done == done && q.active > 0 {
			q.cancel()
			pending := len(q.pending)
			q.pending = make(chan Target, maxPending)
			slog.Warn("backchannel: logout drain deadline reached", "active", q.active, "pending", pending)
		}
	}
}
