package turnstile

import (
	"context"
	"errors"
	"net/http"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// retryTestSecret is Cloudflare's documented always-passes test secret key.
const retryTestSecret = "1x0000000000000000000000000000000AA"

// scriptedTransport answers each request with the next scripted answer and
// counts the calls. Nothing leaves the process, so no handshake or stalled
// handler can use up the deadline a test is reasoning about.
type scriptedTransport struct {
	answers []scriptedAnswer
	calls   atomic.Int32
}

type scriptedAnswer struct {
	status int
	header string // Retry-After, when set
	body   string
}

func (s *scriptedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	n := int(s.calls.Add(1)) - 1
	answer := s.answers[min(n, len(s.answers)-1)]
	header := http.Header{}
	if answer.header != "" {
		header.Set("Retry-After", answer.header)
	}
	return &http.Response{
		StatusCode: answer.status,
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(answer.body)),
		Request:    req,
	}, nil
}

// newScriptedClient returns a client whose requests the transport answers.
func newScriptedClient(t *testing.T, transport *scriptedTransport, opts ...Option) *Client {
	t.Helper()
	client, err := New(NewSecret(retryTestSecret),
		append([]Option{WithHTTPClient(&http.Client{Transport: transport})}, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client
}

// TestRetryAfterIsCappedByTheTotalDeadline checks that a Retry-After longer
// than the time left stops the retries at once, for both header forms. The
// request is answered in memory, so nothing but the wait itself can take time.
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
			transport := &scriptedTransport{answers: []scriptedAnswer{
				{status: http.StatusServiceUnavailable, header: tc.header},
			}}

			// Two minutes before the HTTP-date, with a total deadline of 4s.
			now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
			client := newScriptedClient(t, transport,
				WithConnectTimeout(500*time.Millisecond),
				WithTimeout(time.Second),
				WithTotalTimeout(4*time.Second),
				WithAttempts(3),
				WithRetryDelay(time.Millisecond),
				withClock(func() time.Time { return now }),
			)

			start := time.Now()
			_, err := client.Verify(context.Background(), DummyToken)
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("error = %v, want ErrUnavailable", err)
			}
			if calls := transport.calls.Load(); calls != 1 {
				t.Errorf("attempts = %d, want 1: a Retry-After beyond the deadline must not be waited for", calls)
			}
			// A wait would have run until the total deadline, 4s away.
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Errorf("Verify took %v; it should stop at once", elapsed)
			}
		})
	}
}

// TestRetryAfterWithinTheDeadlineIsHonoured checks that a Retry-After the
// deadline allows is waited for before the retry.
func TestRetryAfterWithinTheDeadlineIsHonoured(t *testing.T) {
	t.Parallel()

	transport := &scriptedTransport{answers: []scriptedAnswer{
		{status: http.StatusServiceUnavailable, header: "1"},
		{status: http.StatusOK, body: `{"success":true,"error-codes":[]}`},
	}}
	client := newScriptedClient(t, transport, WithAttempts(2), WithRetryDelay(time.Millisecond))

	start := time.Now()
	resp, err := client.Verify(context.Background(), DummyToken)
	if err != nil || !resp.Success() {
		t.Fatalf("resp = %v, err = %v, want success on the second attempt", resp, err)
	}
	if calls := transport.calls.Load(); calls != 2 {
		t.Errorf("attempts = %d, want 2", calls)
	}
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Errorf("Verify took %v; the one-second Retry-After must be waited for", elapsed)
	}
}
