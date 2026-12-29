package jarm

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"
)

// TestRunBacksOffOnDialFailure: a target that refuses every connection must
// not be redialed in a tight loop for the pool's whole lifetime.
func TestRunBacksOffOnDialFailure(t *testing.T) {
	var attempts atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	pool, err := newOneTimePool(ctx, "127.0.0.1:1", 3)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close() }()
	pool.dialFn = func(ctx context.Context) (net.Conn, error) {
		attempts.Add(1)
		return nil, errors.New("connection refused")
	}
	_ = pool.Run()

	// the ctx lived 300ms; a loop with backoff dials a handful of times,
	// a spin dials thousands
	if got := attempts.Load(); got > 50 {
		t.Fatalf("dial spun without backoff: %d attempts in 300ms", got)
	}
}

// TestRunStopsOnCancel: once the pool buffer is full and nobody acquires,
// canceling the pool context must still stop Run.
func TestRunStopsOnCancel(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	pool, err := newOneTimePool(context.Background(), listener.Addr().String(), 1)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- pool.Run() }()

	// wait until the single-slot buffer is filled and Run blocks refilling it
	deadline := time.Now().Add(2 * time.Second)
	for len(pool.idleConnections) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(pool.idleConnections) == 0 {
		t.Fatal("pool never received a connection")
	}
	time.Sleep(50 * time.Millisecond) // let Run dial once more and block on the full buffer

	_ = pool.Close()
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Logf("Run returned: %v", runErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run is stuck on a full pool after cancel: goroutine leaked")
	}
}

// The pool stops after maxConns connections, so it never dials ahead of the
// probes that need them.
func TestRunStopsAfterMaxConns(t *testing.T) {
	var dials atomic.Int64
	pool, err := newOneTimePool(context.Background(), "127.0.0.1:1", 3)
	require.NoError(t, err)
	defer func() { _ = pool.Close() }()
	pool.maxConns = 5
	pool.dialFn = func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		c, s := net.Pipe()
		_ = s.Close()
		return c, nil
	}
	done := make(chan error, 1)
	go func() { done <- pool.Run() }()
	for i := 0; i < 5; i++ {
		conn, err := pool.Acquire(context.Background())
		require.NoError(t, err)
		_ = conn.Close()
	}
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Run kept dialing after maxConns connections")
	}
	require.EqualValues(t, 5, dials.Load())
}

func TestProbes(t *testing.T) {
	require.Equal(t, 0, Probes("http://example.com"))
	require.Equal(t, 10, Probes("https://example.com"))
}

type countingSlotLimiter struct {
	slots atomic.Int64
}

func (l *countingSlotLimiter) take(context.Context) error {
	l.slots.Add(1)
	return nil
}

type blockingSlotLimiter struct {
	calls atomic.Int64
}

func (l *blockingSlotLimiter) take(ctx context.Context) error {
	l.calls.Add(1)
	<-ctx.Done()
	return ctx.Err()
}

func refusedTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return "https://" + addr
}

// A redial after a refused connection is another connection attempt, so it
// takes one more slot before it goes out, and the dials never outnumber the
// slots taken.
func TestJarmRedialTakesASlot(t *testing.T) {
	host := refusedTarget(t)

	var dials atomic.Int64
	dialerOptions := fastdialer.DefaultOptions
	dialerOptions.DialerTimeout = time.Second
	dialerOptions.OnDialResult = func(context.Context, string, string, error) {
		dials.Add(1)
	}
	dialer, err := fastdialer.NewDialer(dialerOptions)
	require.NoError(t, err)
	defer dialer.Close()

	limiter := &countingSlotLimiter{}
	for i := 0; i < Probes(host); i++ {
		require.NoError(t, limiter.take(context.Background()))
	}

	start := time.Now()
	got := Jarm(dialer, host, 1, WithBeforeRedial(limiter.take))
	elapsed := time.Since(start)

	require.Empty(t, got)
	require.Less(t, elapsed, 4*time.Second, "the fingerprint did not return by its deadline")
	require.Greater(t, dials.Load(), int64(Probes(host)), "the refused target was redialed")
	require.LessOrEqual(t, dials.Load(), limiter.slots.Load(), "a redial went out without a slot")
}

// A redial slot wait that blocks until the fingerprint ends must end with the
// pool's context, so the call still returns by its deadline.
func TestJarmRedialSlotWaitEndsWithDeadline(t *testing.T) {
	host := refusedTarget(t)
	limiter := &blockingSlotLimiter{}

	start := time.Now()
	got := Jarm(nil, host, 1, WithBeforeRedial(limiter.take))
	elapsed := time.Since(start)

	require.Empty(t, got)
	require.Positive(t, limiter.calls.Load(), "the redial did not wait for a slot")
	require.Less(t, elapsed, 4*time.Second, "a blocked redial slot outlived the fingerprint deadline")
}
