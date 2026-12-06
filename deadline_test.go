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
// timeout is left gets only the time left. The first attempt uses 800ms of
// the 2.4s total, so the second starts with 1.6s left, less than its 2s
// timeout. The deadlines are read from the requests and compared with each
// other, so no clock is measured.
func TestTotalDeadlineCapsStalledAttempts(t *testing.T) {
	t.Parallel()

	const (
		attempt = 2 * time.Second
		total   = 2400 * time.Millisecond
	)
	transport := &stallingTransport{stall: 800 * time.Millisecond}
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

	_, err = client.Verify(context.Background(), DummyToken)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error = %v, want ErrUnavailable", err)
	}
	if calls := transport.calls(); calls != 3 {
		t.Fatalf("attempts = %d, want 3", calls)
	}
	first, _ := transport.deadline(0)
	second, _ := transport.deadline(1)
	third, _ := transport.deadline(2)

	// The first attempt gets its whole timeout, which ends total minus
	// attempt before the total deadline. Each later attempt starts with
	// less than the timeout left, so its deadline is the total one: the
	// two share it exactly, and it follows the first attempt's deadline
	// by at most total minus attempt, not by the stall and a full timeout.
	if !second.Equal(third) {
		t.Errorf("the second and the third attempt have different deadlines, %v and %v; both should be the total one",
			second, third)
	}
	if gap := second.Sub(first); gap > total-attempt {
		t.Errorf("the second attempt's deadline is %v after the first one's; the cap allows at most %v",
			gap, total-attempt)
	}
}
