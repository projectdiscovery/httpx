package jarm

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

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
