package httpx

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestDialStopsWithCanceledRequestContext covers a request built with a
// cancellable context whose dial is detached from it, as net/http does while
// keeping the context values: canceling the request still has to stop the dial.
func TestDialStopsWithCanceledRequestContext(t *testing.T) {
	reqCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := &HTTPX{Options: &Options{}}
	req, err := h.NewRequestWithContext(WithDialCancel(reqCtx), http.MethodGet, "https://example.test/")
	require.NoError(t, err)

	dialDone := make(chan error, 1)
	dial := withDialCancel(func(ctx context.Context, network, addr string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	go func() {
		_, err := dial(context.WithoutCancel(req.Context()), "tcp", "example.test:443")
		dialDone <- err
	}()

	cancel()
	select {
	case err := <-dialDone:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("the dial kept running after the request context was canceled")
	}
}
