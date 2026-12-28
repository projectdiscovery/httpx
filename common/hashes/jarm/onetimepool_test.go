package jarm

import (
	"context"
	"errors"
	"net"
	"sync"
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

// The fingerprint's deadline covers the work it does, not the time it waits to
// be admitted: a scan that allows one request a minute must not lose its whole
// budget to the first wait and report nothing.
func TestJarmAdmissionWaitIsOutsideTheDeadline(t *testing.T) {
	var accepted atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()

	var once sync.Once
	// a wait longer than the whole fingerprint budget
	slow := func() { once.Do(func() { time.Sleep(4 * time.Second) }) }

	done := make(chan struct{})
	go func() {
		Jarm(nil, "https://"+ln.Addr().String(), 1, WithBeforeDial(slow))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the fingerprint did not finish")
	}

	require.Positive(t, accepted.Load(), "the fingerprint opened its connection after waiting for admission")
}
