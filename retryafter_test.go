package turnstile

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// retryTestSecret is Cloudflare's documented always-passes test secret key.
const retryTestSecret = "1x0000000000000000000000000000000AA"

// TestRetryAfterIsCappedByTheTotalDeadline checks that a Retry-After longer
// than the time left stops the retries at once, for both header forms.
func TestRetryAfterIsCappedByTheTotalDeadline(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		header string
	}{
		{"delta-seconds", "60"},
		{"http-date", "Fri, 04 Dec 2026 12:05:00 GMT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var attempts atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.Header().Set("Retry-After", tc.header)
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer srv.Close()

			// Two minutes before the HTTP-date, with a total deadline of 300ms.
			now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
			client, err := New(NewSecret(retryTestSecret),
				WithHTTPClient(srv.Client()),
				WithEndpoint(srv.URL),
				WithConnectTimeout(100*time.Millisecond),
				WithTimeout(200*time.Millisecond),
				WithTotalTimeout(300*time.Millisecond),
				WithAttempts(3),
				WithRetryDelay(time.Millisecond),
				withClock(func() time.Time { return now }),
			)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			start := time.Now()
			_, err = client.Verify(context.Background(), DummyToken)
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("error = %v, want ErrUnavailable", err)
			}
			if attempts.Load() != 1 {
				t.Errorf("attempts = %d, want 1: a Retry-After beyond the deadline must not be waited for", attempts.Load())
			}
			if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
				t.Errorf("Verify took %v; it should stop at once", elapsed)
			}
		})
	}
}

// TestRetryAfterWithinTheDeadlineIsHonoured checks that a Retry-After the
// deadline allows is waited for before the retry.
func TestRetryAfterWithinTheDeadlineIsHonoured(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"error-codes":[]}`))
	}))
	defer srv.Close()

	client, err := New(NewSecret(retryTestSecret),
		WithHTTPClient(srv.Client()),
		WithEndpoint(srv.URL),
		WithAttempts(2),
		WithRetryDelay(time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	start := time.Now()
	resp, err := client.Verify(context.Background(), DummyToken)
	if err != nil || !resp.Success() {
		t.Fatalf("resp = %v, err = %v, want success on the second attempt", resp, err)
	}
	if attempts.Load() != 2 {
		t.Errorf("attempts = %d, want 2", attempts.Load())
	}
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Errorf("Verify took %v; the one-second Retry-After must be waited for", elapsed)
	}
}
