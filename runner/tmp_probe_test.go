package runner

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestTmpLimiterCost(t *testing.T) {
	for _, rate := range []int{10, 100} {
		options := &Options{Threads: 1, RateLimit: rate, Retries: 0, Timeout: 2, Methods: http.MethodGet, Delay: -1}
		r, err := New(options)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		for i := 0; i < 5; i++ {
			if err := r.ratelimiter.TakeContext(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("rate=%d five takes took %s", rate, time.Since(start))
		r.Close()
	}
}
