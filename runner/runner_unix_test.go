//go:build darwin || linux

package runner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRunnerOutputWriteFailure(t *testing.T) {
	if os.Getenv("HTTPX_OUTPUT_WRITE_CHILD") == "1" {
		var results atomic.Int64
		options := &Options{
			InputTargetHost:  []string{os.Getenv("HTTPX_OUTPUT_WRITE_TARGET")},
			Output:           os.Getenv("HTTPX_OUTPUT_WRITE_PATH"),
			JSONOutput:       true,
			Methods:          http.MethodGet,
			Threads:          1,
			RateLimit:        10,
			Timeout:          2,
			Delay:            -1,
			NoFallbackScheme: true,
			Stream:           true,
			SkipDedupe:       true,
			DisableStdout:    true,
			OnResult: func(Result) {
				results.Add(1)
				signal.Ignore(syscall.SIGXFSZ)
				if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
					panic(err)
				}
			},
			OnClose: func() {
				fmt.Printf("onclose results=%d\n", results.Load())
			},
		}
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		r.RunEnumeration()
		r.Close()
		if err := r.Err(); err != nil {
			fmt.Printf("scan error: %s\n", err)
			os.Exit(1)
		}
		return
	}

	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	outputPath := filepath.Join(t.TempDir(), "output.txt")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRunnerOutputWriteFailure$")
	cmd.Env = append(os.Environ(),
		"HTTPX_OUTPUT_WRITE_CHILD=1",
		"HTTPX_OUTPUT_WRITE_TARGET="+server.URL,
		"HTTPX_OUTPUT_WRITE_PATH="+outputPath,
	)
	output, err := cmd.CombinedOutput()
	require.NoError(t, ctx.Err(), "child scan did not finish: %s", output)
	require.EqualValues(t, 1, requests.Load(), "local target was not probed: %s", output)
	var exitErr *exec.ExitError
	require.True(t, errors.As(err, &exitErr), "scan exited successfully after losing output: %s", output)
	require.Equal(t, 1, exitErr.ExitCode(), "unexpected exit code: %s", output)
	require.Contains(t, string(output), "onclose results=1", "OnClose did not run after the write failure: %s", output)
	require.Contains(t, string(output), "scan error: could not write output file '"+outputPath+"'")
	info, err := os.Stat(outputPath)
	require.NoError(t, err)
	require.Zero(t, info.Size())
}

func TestRunnerStreamInterruptWithIdleStdin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()

	stdinR, stdinW, err := os.Pipe()
	require.NoError(t, err)
	defer stdinW.Close() //nolint:errcheck
	defer stdinR.Close() //nolint:errcheck
	stdin := os.Stdin
	os.Stdin = stdinR
	defer func() { os.Stdin = stdin }()
	_, err = fmt.Fprintln(stdinW, srv.URL)
	require.NoError(t, err)

	var r *Runner
	options := &Options{
		Methods:          http.MethodGet,
		Threads:          1,
		RateLimit:        10,
		Timeout:          5,
		Delay:            -1,
		NoFallbackScheme: true,
		Stream:           true,
		DisableStdout:    true,
		OnResult: func(Result) {
			r.Interrupt()
		},
	}
	r, err = New(options)
	require.NoError(t, err)
	defer r.Close()

	done := make(chan struct{})
	go func() {
		r.RunEnumeration()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("RunEnumeration kept waiting for stdin after Interrupt")
	}
}
