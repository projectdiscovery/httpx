package httpx

import (
	"context"
	"sync"
	"time"
)

type requestDeadlineKey struct{}

// requestDeadline is a request context whose deadline can be extended when a
// redirect is followed. A request that never redirects keeps the configured
// Timeout; once a redirect is about to be sent, extend moves the deadline to
// the client timeout so the wait for the redirect's rate-limit slot is not
// charged to the first request's timeout.
type requestDeadline struct {
	parent   context.Context
	timeout  time.Duration
	extended time.Duration

	mu        sync.Mutex
	start     time.Time
	deadline  time.Time
	timer     *time.Timer
	timerGen  uint64
	done      chan struct{}
	err       error
	stopped   bool
	stopOnce  sync.Once
	stopWatch func() bool
}

func newRequestDeadline(parent context.Context, timeout, extended time.Duration) *requestDeadline {
	d := &requestDeadline{
		parent:   parent,
		timeout:  timeout,
		extended: extended,
		done:     make(chan struct{}),
	}
	d.mu.Lock()
	d.startAttemptLocked(time.Now())
	d.mu.Unlock()

	if err := parent.Err(); err != nil {
		d.cancel(err)
		return d
	}
	d.stopWatch = context.AfterFunc(parent, func() {
		d.cancel(parent.Err())
	})
	return d
}

func (d *requestDeadline) Deadline() (time.Time, bool) {
	d.mu.Lock()
	deadline := d.deadline
	d.mu.Unlock()

	parentDeadline, ok := d.parent.Deadline()
	if deadline.IsZero() {
		return parentDeadline, ok
	}
	if ok && parentDeadline.Before(deadline) {
		return parentDeadline, true
	}
	return deadline, true
}

func (d *requestDeadline) Done() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.done
}

func (d *requestDeadline) Err() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err
}

func (d *requestDeadline) Value(key any) any {
	if key == (requestDeadlineKey{}) {
		return d
	}
	return d.parent.Value(key)
}

func (d *requestDeadline) startAttemptLocked(now time.Time) {
	d.start = now
	d.deadline = now.Add(d.timeout)
	d.scheduleLocked(time.Until(d.deadline))
}

// reset starts a fresh Timeout for the next retry attempt, including after
// the previous attempt hit its deadline.
func (d *requestDeadline) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	if d.parent.Err() != nil {
		if d.err == nil {
			d.err = d.parent.Err()
			close(d.done)
		}
		return
	}
	if d.err != nil {
		d.err = nil
		d.done = make(chan struct{})
	}
	d.startAttemptLocked(time.Now())
}

// extend moves the deadline of the current attempt to start + extended.
func (d *requestDeadline) extend(extended time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped || d.err != nil {
		return
	}
	deadline := d.start.Add(extended)
	if !deadline.After(d.deadline) {
		return
	}
	d.deadline = deadline
	d.scheduleLocked(time.Until(deadline))
}

func (d *requestDeadline) scheduleLocked(after time.Duration) {
	d.timerGen++
	gen := d.timerGen
	if d.timer != nil {
		d.timer.Stop()
	}
	if after < 0 {
		after = 0
	}
	d.timer = time.AfterFunc(after, func() {
		d.expire(gen)
	})
}

func (d *requestDeadline) expire(gen uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped || d.err != nil || gen != d.timerGen {
		return
	}
	d.err = context.DeadlineExceeded
	close(d.done)
}

func (d *requestDeadline) cancel(err error) {
	if err == nil {
		err = context.Canceled
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped || d.err != nil {
		return
	}
	if d.timer != nil {
		d.timer.Stop()
	}
	d.err = err
	close(d.done)
}

func (d *requestDeadline) stop() {
	d.stopOnce.Do(func() {
		d.mu.Lock()
		d.stopped = true
		if d.timer != nil {
			d.timer.Stop()
		}
		d.mu.Unlock()
		if d.stopWatch != nil {
			d.stopWatch()
		}
	})
}

func requestDeadlineFrom(ctx context.Context) (*requestDeadline, bool) {
	d, ok := ctx.Value(requestDeadlineKey{}).(*requestDeadline)
	return d, ok
}
