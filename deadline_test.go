package turnstile

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"
)

// stallingTransport fails the first call after stalling for a while, and the
// other calls at once. It records the deadline of each request's context.
type stallingTransport struct {
	stall time.Duration

	mu        sync.Mutex
	deadlines []struct {
		at  time.Time
		set bool
	}
}

func (s *stallingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	at, set := req.Context().Deadline()
	s.mu.Lock()
	first := len(s.deadlines) == 0
	s.deadlines = append(s.deadlines, struct {
		at  time.Time
		set bool
	}{at, set})
	s.mu.Unlock()
	if first {
		select {
		case <-time.After(s.stall):
		case <-req.Context().Done():
		}
	}
	return nil, errors.New("connection reset")
}

// deadline returns the deadline recorded for call n, counting from 0.
func (s *stallingTransport) deadline(n int) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.deadlines[n]
	return d.at, d.set
}

func (s *stallingTransport) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.deadlines)
}

// TestTotalDeadlineCapsStalledAttempts checks that the total deadline bounds
// the whole verification: an attempt that starts when less than its own
// timeout is left gets only the time left. The first attempt uses 300ms of
// the 600ms total, so the second would run until 800ms without the cap. Its
// deadline is read from the request, so no clock has to be measured.
func TestTotalDeadlineCapsStalledAttempts(t *testing.T) {
	t.Parallel()

	const (
		attempt = 500 * time.Millisecond
		total   = 600 * time.Millisecond
	)
	transport := &stallingTransport{stall: 300 * time.Millisecond}
	client, err := New(NewSecret(retryTestSecret),
		WithHTTPClient(&http.Client{Transport: transport}),
		WithConnectTimeout(100*time.Millisecond),
		WithTimeout(attempt),
		WithTotalTimeout(total),
		WithAttempts(3),
		WithRetryDelay(time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	start := time.Now()
	_, err = client.Verify(context.Background(), DummyToken)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error = %v, want ErrUnavailable", err)
	}
	if calls := transport.calls(); calls != 3 {
		t.Fatalf("attempts = %d, want 3", calls)
	}

	// The first attempt may run its whole timeout. The second starts with
	// about 300ms left, so its deadline is the total one, not 500ms more.
	for _, tc := range []struct {
		call                     int
		wantEarliest, wantLatest time.Duration
	}{
		{0, total - attempt, total},
		{1, total - 100*time.Millisecond, total + 100*time.Millisecond},
	} {
		at, set := transport.deadline(tc.call)
		if !set {
			t.Fatalf("call %d: its request has no deadline", tc.call)
		}
		if until := at.Sub(start); until < tc.wantEarliest || until > tc.wantLatest {
			t.Errorf("call %d: deadline %v after Verify started, want between %v and %v",
				tc.call, until, tc.wantEarliest, tc.wantLatest)
		}
	}
}
