package turnstile_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

const testSecret = "1x0000000000000000000000000000000AA"

func TestClientRequestFormatAndSuccess(t *testing.T) {
	t.Parallel()

	var (
		gotMethod      string
		gotContentType string
		gotAccept      string
		gotForm        url.Values
		gotCookies     int
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		gotAccept = r.Header.Get("Accept")
		gotCookies = len(r.Cookies())
		body, _ := io.ReadAll(r.Body)
		gotForm, _ = url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"challenge_ts":"2026-12-04T10:00:00Z","hostname":"Example.COM","action":"login","cdata":"ctx-42","error-codes":[]}`))
	}))
	defer srv.Close()

	// Supply a client with a pre-populated CookieJar to verify WithHTTPClient clears it.
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(srv.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: "secret-cookie"}})
	customHC := srv.Client()
	customHC.Jar = jar

	client, err := turnstile.New(
		turnstile.NewSecret(testSecret),
		turnstile.WithHTTPClient(customHC),
		turnstile.WithEndpoint(srv.URL),
		turnstile.WithHostnames("example.com"),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if client.Dummy() != turnstile.DummyToken {
		t.Errorf("Dummy() = %q, want %q", client.Dummy(), turnstile.DummyToken)
	}

	resp, err := client.Verify(
		context.Background(),
		turnstile.DummyToken,
		turnstile.RemoteIP("::ffff:203.0.113.10"),
		turnstile.ExpectAction("login"),
		turnstile.ExpectCData("ctx-42"),
	)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !resp.Success() || resp.Hostname() != "Example.COM" || resp.Action() != "login" || resp.CData() != "ctx-42" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotContentType != "application/x-www-form-urlencoded" {
		t.Errorf("Content-Type = %q", gotContentType)
	}
	if gotAccept != "application/json" {
		t.Errorf("Accept = %q", gotAccept)
	}
	if gotCookies != 0 {
		t.Errorf("expected Jar to be cleared, server received %d cookies", gotCookies)
	}
	if gotForm.Get("secret") != testSecret {
		t.Errorf("secret = %q, want constructor secret", gotForm.Get("secret"))
	}
	if gotForm.Get("response") != turnstile.DummyToken {
		t.Errorf("response = %q", gotForm.Get("response"))
	}
	if gotForm.Get("remoteip") != "203.0.113.10" {
		t.Errorf("remoteip = %q, want unmapped IPv4 203.0.113.10", gotForm.Get("remoteip"))
	}
	if key := gotForm.Get("idempotency_key"); len(key) != 36 {
		t.Errorf("expected auto-generated 36-char UUID idempotency_key, got %q", key)
	}
}

func TestClientRetryAndIdempotencyKeyReuse(t *testing.T) {
	t.Parallel()

	t.Run("retries transient 5xx and reuses idempotency_key", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		var keys []string
		var mu sync.Mutex

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			body, _ := io.ReadAll(r.Body)
			form, _ := url.ParseQuery(string(body))
			mu.Lock()
			keys = append(keys, form.Get("idempotency_key"))
			mu.Unlock()
			if n < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("try later"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"error-codes":[]}`))
		}))
		defer srv.Close()

		client, err := turnstile.New(
			turnstile.NewSecret(testSecret),
			turnstile.WithHTTPClient(srv.Client()),
			turnstile.WithEndpoint(srv.URL),
			turnstile.WithAttempts(3),
			turnstile.WithRetryDelay(time.Millisecond),
		)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		resp, err := client.Verify(context.Background(), turnstile.DummyToken)
		if err != nil || !resp.Success() {
			t.Fatalf("expected success on 3rd attempt, got resp=%v err=%v", resp, err)
		}
		if attempts.Load() != 3 {
			t.Fatalf("attempts = %d, want 3", attempts.Load())
		}
		if len(keys) != 3 || keys[0] == "" || keys[0] != keys[1] || keys[1] != keys[2] {
			t.Errorf("expected identical non-empty idempotency_key across retries, got %v", keys)
		}
	})

	t.Run("does not retry permanent 4xx", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
			var attempts atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.WriteHeader(status)
			}))
			client, err := turnstile.New(
				turnstile.NewSecret(testSecret),
				turnstile.WithHTTPClient(srv.Client()),
				turnstile.WithEndpoint(srv.URL),
				turnstile.WithAttempts(3),
				turnstile.WithRetryDelay(time.Millisecond),
			)
			if err != nil {
				srv.Close()
				t.Fatalf("New: %v", err)
			}
			resp, err := client.Verify(context.Background(), turnstile.DummyToken)
			srv.Close()
			if !errors.Is(err, turnstile.ErrUnavailable) || resp.Success() {
				t.Errorf("status %d: expected ErrUnavailable, got resp=%v err=%v", status, resp, err)
			}
			if attempts.Load() != 1 {
				t.Errorf("status %d: attempts = %d, want 1 (must not retry permanent 4xx)", status, attempts.Load())
			}
		}
	})

	t.Run("retries 408 and 429", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{http.StatusRequestTimeout, http.StatusTooManyRequests} {
			var attempts atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if attempts.Add(1) == 1 {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(status)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"success":true,"error-codes":[]}`))
			}))
			client, _ := turnstile.New(
				turnstile.NewSecret(testSecret),
				turnstile.WithHTTPClient(srv.Client()),
				turnstile.WithEndpoint(srv.URL),
				turnstile.WithAttempts(2),
				turnstile.WithRetryDelay(time.Millisecond),
			)
			resp, err := client.Verify(context.Background(), turnstile.DummyToken)
			srv.Close()
			if err != nil || !resp.Success() || attempts.Load() != 2 {
				t.Errorf("status %d: expected retry success in 2 attempts, got attempts=%d resp=%v err=%v", status, attempts.Load(), resp, err)
			}
		}
	})

	t.Run("Retry-After exceeding total budget aborts immediately", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Retry-After", "999999999999999999999999999")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()

		client, _ := turnstile.New(
			turnstile.NewSecret(testSecret),
			turnstile.WithHTTPClient(srv.Client()),
			turnstile.WithEndpoint(srv.URL),
			turnstile.WithConnectTimeout(100*time.Millisecond),
			turnstile.WithTimeout(200*time.Millisecond),
			turnstile.WithTotalTimeout(300*time.Millisecond),
			turnstile.WithAttempts(3),
			turnstile.WithRetryDelay(time.Millisecond),
		)

		start := time.Now()
		_, err := client.Verify(context.Background(), turnstile.DummyToken)
		elapsed := time.Since(start)
		if !errors.Is(err, turnstile.ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable, got %v", err)
		}
		if attempts.Load() != 1 {
			t.Errorf("expected 1 attempt when Retry-After exceeds budget, got %d", attempts.Load())
		}
		if elapsed > 250*time.Millisecond {
			t.Errorf("expected immediate abort without waiting, elapsed=%v", elapsed)
		}
	})

	t.Run("does not follow redirects", func(t *testing.T) {
		t.Parallel()
		var targetHits atomic.Int32
		target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			_, _ = w.Write([]byte(`{"success":true,"error-codes":[]}`))
		}))
		defer target.Close()

		var redirAttempts atomic.Int32
		redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirAttempts.Add(1)
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}))
		defer redirector.Close()

		client, _ := turnstile.New(
			turnstile.NewSecret(testSecret),
			turnstile.WithHTTPClient(redirector.Client()),
			turnstile.WithEndpoint(redirector.URL),
			turnstile.WithAttempts(3),
			turnstile.WithRetryDelay(time.Millisecond),
		)
		resp, err := client.Verify(context.Background(), turnstile.DummyToken)
		if !errors.Is(err, turnstile.ErrUnavailable) || resp.Success() {
			t.Fatalf("expected redirect to fail closed, got resp=%v err=%v", resp, err)
		}
		if targetHits.Load() != 0 {
			t.Fatalf("redirect target was contacted %d times", targetHits.Load())
		}
		if redirAttempts.Load() != 1 {
			t.Errorf("redirect should not be retried, attempts=%d", redirAttempts.Load())
		}
	})

	t.Run("HTTP 200 internal-error is terminal (not retried)", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":false,"error-codes":["internal-error"]}`))
		}))
		defer srv.Close()

		client, _ := turnstile.New(
			turnstile.NewSecret(testSecret),
			turnstile.WithHTTPClient(srv.Client()),
			turnstile.WithEndpoint(srv.URL),
			turnstile.WithAttempts(3),
			turnstile.WithRetryDelay(time.Millisecond),
		)
		_, err := client.Verify(context.Background(), turnstile.DummyToken)
		if !errors.Is(err, turnstile.ErrRejected) {
			t.Fatalf("expected ErrRejected, got %v", err)
		}
		if attempts.Load() != 1 {
			t.Errorf("HTTP 200 verdict should be terminal, attempts=%d", attempts.Load())
		}
	})

	t.Run("permanent TLS failure is not retried", func(t *testing.T) {
		t.Parallel()
		// Default client does not trust httptest.NewTLSServer's self-signed cert.
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"success":true,"error-codes":[]}`))
		}))
		defer srv.Close()

		var trips atomic.Int32
		tr := http.DefaultTransport.(*http.Transport).Clone()
		client, _ := turnstile.New(
			turnstile.NewSecret(testSecret),
			turnstile.WithHTTPClient(&http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					trips.Add(1)
					return tr.RoundTrip(r)
				}),
			}),
			turnstile.WithEndpoint(srv.URL),
			turnstile.WithAttempts(3),
			turnstile.WithRetryDelay(time.Millisecond),
		)
		_, err := client.Verify(context.Background(), turnstile.DummyToken)
		if !errors.Is(err, turnstile.ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable, got %v", err)
		}
		if trips.Load() != 1 {
			t.Errorf("permanent TLS error should not retry, attempts=%d", trips.Load())
		}
	})
}

func TestClientTimeoutsBodyCapAndCancellation(t *testing.T) {
	t.Parallel()

	t.Run("stalled body times out under per-attempt deadline", func(t *testing.T) {
		t.Parallel()
		release := make(chan struct{})
		defer close(release)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":`))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer srv.Close()

		client, _ := turnstile.New(
			turnstile.NewSecret(testSecret),
			turnstile.WithHTTPClient(srv.Client()),
			turnstile.WithEndpoint(srv.URL),
			turnstile.WithConnectTimeout(50*time.Millisecond),
			turnstile.WithTimeout(80*time.Millisecond),
			turnstile.WithTotalTimeout(150*time.Millisecond),
			turnstile.WithAttempts(1),
		)
		_, err := client.Verify(context.Background(), turnstile.DummyToken)
		if !errors.Is(err, turnstile.ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable, got %v", err)
		}
	})

	t.Run("64 KiB passes, 64 KiB + 1 fails closed", func(t *testing.T) {
		t.Parallel()
		prefix := `{"success":true,"error-codes":[],"cdata":"`
		suffix := `"}`
		exactBody := prefix + strings.Repeat("a", turnstile.MaxResponseBytes-len(prefix)-len(suffix)) + suffix
		if len(exactBody) != turnstile.MaxResponseBytes {
			t.Fatalf("bad setup len=%d", len(exactBody))
		}
		overBody := prefix + strings.Repeat("a", turnstile.MaxResponseBytes-len(prefix)-len(suffix)+1) + suffix

		var current atomic.Value
		current.Store(exactBody)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(current.Load().(string)))
		}))
		defer srv.Close()

		client, _ := turnstile.New(
			turnstile.NewSecret(testSecret),
			turnstile.WithHTTPClient(srv.Client()),
			turnstile.WithEndpoint(srv.URL),
			turnstile.WithAttempts(1),
		)

		resp, err := client.Verify(context.Background(), turnstile.DummyToken)
		if err != nil || !resp.Success() {
			t.Fatalf("64 KiB body should succeed, got resp=%v err=%v", resp, err)
		}

		current.Store(overBody)
		resp, err = client.Verify(context.Background(), turnstile.DummyToken)
		if !errors.Is(err, turnstile.ErrUnavailable) || resp.Success() {
			t.Fatalf("64 KiB + 1 body must fail closed, got resp=%v err=%v", resp, err)
		}
	})

	t.Run("caller cancellation preserves context.Canceled", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
		}))
		defer srv.Close()

		client, _ := turnstile.New(
			turnstile.NewSecret(testSecret),
			turnstile.WithHTTPClient(srv.Client()),
			turnstile.WithEndpoint(srv.URL),
		)
		_, err := client.Verify(ctx, turnstile.DummyToken)
		if !errors.Is(err, turnstile.ErrUnavailable) || !errors.Is(err, context.Canceled) {
			t.Fatalf("expected ErrUnavailable + context.Canceled, got %v", err)
		}
		if hits.Load() != 0 {
			t.Errorf("cancelled context should not hit network, hits=%d", hits.Load())
		}
	})
}

func TestClientLocalValidationZeroClientAndExpectations(t *testing.T) {
	t.Parallel()

	// Nil and zero Client fail closed without panicking.
	var nilClient *turnstile.Client
	if resp, err := nilClient.Verify(context.Background(), turnstile.DummyToken); !errors.Is(err, turnstile.ErrMissingSecret) || resp.Success() {
		t.Fatalf("nil Client: got resp=%v err=%v", resp, err)
	}
	var zeroClient turnstile.Client
	if resp, err := zeroClient.Verify(context.Background(), turnstile.DummyToken); !errors.Is(err, turnstile.ErrMissingSecret) || resp.Success() {
		t.Fatalf("zero Client: got resp=%v err=%v", resp, err)
	}

	// Constructor validation.
	if _, err := turnstile.New(turnstile.Secret{}); !errors.Is(err, turnstile.ErrMissingSecret) {
		t.Errorf("empty secret: got %v", err)
	}
	if _, err := turnstile.New(turnstile.NewSecret("bad\nsecret")); !errors.Is(err, turnstile.ErrMissingSecret) {
		t.Errorf("control char secret: got %v", err)
	}
	for _, badEndpoint := range []string{
		"http://challenges.cloudflare.com/turnstile/v0/siteverify",
		"https://user:pass@challenges.cloudflare.com/siteverify",
		"https://challenges.cloudflare.com/siteverify#frag",
		"https:///no-host",
		"not-a-url",
	} {
		if _, err := turnstile.New(turnstile.NewSecret(testSecret), turnstile.WithEndpoint(badEndpoint)); !errors.Is(err, turnstile.ErrInvalidEndpoint) {
			t.Errorf("endpoint %q: expected ErrInvalidEndpoint, got %v", badEndpoint, err)
		}
	}
	if _, err := turnstile.New(turnstile.NewSecret(testSecret), turnstile.WithAttempts(0)); !errors.Is(err, turnstile.ErrInvalidOption) {
		t.Errorf("attempts 0: got %v", err)
	}
	if _, err := turnstile.New(turnstile.NewSecret(testSecret), turnstile.WithAttempts(6)); !errors.Is(err, turnstile.ErrInvalidOption) {
		t.Errorf("attempts 6: got %v", err)
	}
	if _, err := turnstile.New(turnstile.NewSecret(testSecret), turnstile.WithTimeout(5*time.Second), turnstile.WithTotalTimeout(2*time.Second)); !errors.Is(err, turnstile.ErrInvalidOption) {
		t.Errorf("timeout > total: got %v", err)
	}

	// Local token & option pre-validation make zero HTTP requests.
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"error-codes":[],"hostname":"other.com","action":"signup","cdata":"wrong"}`))
	}))
	defer srv.Close()

	client, err := turnstile.New(
		turnstile.NewSecret(testSecret),
		turnstile.WithHTTPClient(srv.Client()),
		turnstile.WithEndpoint(srv.URL),
		turnstile.WithAttempts(1),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := client.Verify(context.Background(), ""); !errors.Is(err, turnstile.ErrInvalidToken) || !slices.Equal(turnstile.Codes(err), []turnstile.ErrorCode{turnstile.MissingInputResponse}) {
		t.Errorf("empty token: got %v", err)
	}
	for _, badTok := range []string{
		strings.Repeat("a", turnstile.MaxTokenLen+1),
		" leading-space",
		"tok\nnewline",
		"tok\x00nul",
		"tok\x7fdel",
		"bad\xffutf8",
	} {
		if _, err := client.Verify(context.Background(), badTok); !errors.Is(err, turnstile.ErrInvalidToken) || !slices.Equal(turnstile.Codes(err), []turnstile.ErrorCode{turnstile.InvalidInputResponse}) {
			t.Errorf("bad token %q: got %v", badTok, err)
		}
	}
	for _, badIP := range []string{"not-an-ip", "0.0.0.0", "::", "203.0.113.1:8080"} {
		if _, err := client.Verify(context.Background(), turnstile.DummyToken, turnstile.RemoteIP(badIP)); !errors.Is(err, turnstile.ErrInvalidRemoteIP) {
			t.Errorf("bad remoteIP %q: got %v", badIP, err)
		}
	}
	if _, err := client.Verify(context.Background(), turnstile.DummyToken, turnstile.IdempotencyKey(strings.Repeat("a", 37))); !errors.Is(err, turnstile.ErrInvalidIdempotencyKey) {
		t.Errorf("overlong idempotency key: got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("local pre-validation should not hit network, hits=%d", hits.Load())
	}

	// Expectations fail closed and set Response.Success() == false.
	if resp, err := client.Verify(context.Background(), turnstile.DummyToken, turnstile.ExpectHostnames("example.com")); !errors.Is(err, turnstile.ErrMismatch) || resp.Success() {
		t.Errorf("hostname mismatch: resp=%v err=%v", resp, err)
	}
	if resp, err := client.Verify(context.Background(), turnstile.DummyToken, turnstile.ExpectAction("login")); !errors.Is(err, turnstile.ErrMismatch) || resp.Success() {
		t.Errorf("action mismatch: resp=%v err=%v", resp, err)
	}
	if resp, err := client.Verify(context.Background(), turnstile.DummyToken, turnstile.ExpectCData("expected")); !errors.Is(err, turnstile.ErrMismatch) || resp.Success() {
		t.Errorf("cdata mismatch: resp=%v err=%v", resp, err)
	}
}

func TestClientConcurrentVerify(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"error-codes":[]}`))
	}))
	defer srv.Close()

	client, err := turnstile.New(
		turnstile.NewSecret(testSecret),
		turnstile.WithHTTPClient(srv.Client()),
		turnstile.WithEndpoint(srv.URL),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.Verify(context.Background(), turnstile.DummyToken)
			if err != nil || !resp.Success() {
				t.Errorf("concurrent Verify failed: resp=%v err=%v", resp, err)
			}
		}()
	}
	wg.Wait()
}
