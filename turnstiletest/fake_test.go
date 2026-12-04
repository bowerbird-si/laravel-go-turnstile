package turnstiletest_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/bowerbird-si/laravel-go-turnstile"
	"github.com/bowerbird-si/laravel-go-turnstile/turnstiletest"
)

func TestFakeDefaultAndMutuallyExclusiveTransitions(t *testing.T) {
	t.Parallel()

	// Zero value works and passes valid tokens.
	var zero turnstiletest.Fake
	resp, err := zero.Verify(context.Background(), turnstiletest.DummyToken)
	if err != nil || !resp.Success() {
		t.Fatalf("zero Fake: got resp=%v err=%v", resp, err)
	}
	if zero.Dummy() != turnstile.DummyToken {
		t.Errorf("Dummy() = %q", zero.Dummy())
	}
	if !zero.IsTurnstileTestFake() {
		t.Error("expected IsTurnstileTestFake() == true")
	}

	f := turnstiletest.New()
	if resp, err := f.Verify(context.Background(), turnstiletest.DummyToken); err != nil || !resp.Success() {
		t.Fatalf("default pass: resp=%v err=%v", resp, err)
	}

	// Fail defaults to invalid-input-response.
	f.Fail()
	if resp, err := f.Verify(context.Background(), turnstiletest.DummyToken); !errors.Is(err, turnstile.ErrRejected) || resp.Success() || !slices.Equal(turnstile.Codes(err), []turnstile.ErrorCode{turnstile.InvalidInputResponse}) {
		t.Fatalf("fail: resp=%v err=%v", resp, err)
	}

	// Expire returns timeout-or-duplicate.
	f.Expire()
	if resp, err := f.Verify(context.Background(), turnstiletest.DummyToken); !errors.Is(err, turnstile.ErrRejected) || resp.Success() || !slices.Equal(turnstile.Codes(err), []turnstile.ErrorCode{turnstile.TimeoutOrDuplicate}) {
		t.Fatalf("expire: resp=%v err=%v", resp, err)
	}

	// Expire -> Pass fixes PHP's state-retention bug.
	f.Expire().Pass()
	if resp, err := f.Verify(context.Background(), turnstiletest.DummyToken); err != nil || !resp.Success() {
		t.Fatalf("Expire().Pass(): resp=%v err=%v", resp, err)
	}

	// Expire -> Fail fixes PHP's state-retention bug.
	f.Expire().Fail(turnstile.BadRequest)
	if _, err := f.Verify(context.Background(), turnstiletest.DummyToken); !slices.Equal(turnstile.Codes(err), []turnstile.ErrorCode{turnstile.BadRequest}) {
		t.Fatalf("Expire().Fail(BadRequest): got %v", turnstile.Codes(err))
	}

	// Pass satisfies configured action/cdata/hostname expectations.
	f.Pass()
	resp, err = f.Verify(
		context.Background(),
		turnstiletest.DummyToken,
		turnstile.ExpectHostnames("example.com"),
		turnstile.ExpectAction("login"),
		turnstile.ExpectCData("c1"),
		turnstile.RemoteIP("203.0.113.5"),
	)
	if err != nil || resp.Hostname() != "example.com" || resp.Action() != "login" || resp.CData() != "c1" {
		t.Fatalf("Pass with expectations: resp=%v err=%v", resp, err)
	}

	// Respond lets callers test claim mismatches.
	f.Respond(turnstile.SuccessResponse().WithAction("other"), nil)
	if resp, err := f.Verify(context.Background(), turnstiletest.DummyToken, turnstile.ExpectAction("login")); !errors.Is(err, turnstile.ErrMismatch) || resp.Success() {
		t.Fatalf("Respond mismatch: resp=%v err=%v", resp, err)
	}

	// Local token pre-validation matches real Client.
	f.Pass()
	if _, err := f.Verify(context.Background(), ""); !errors.Is(err, turnstile.ErrInvalidToken) {
		t.Errorf("empty token: got %v", err)
	}
	if _, err := f.Verify(context.Background(), turnstiletest.DummyToken, turnstile.RemoteIP("not-an-ip")); !errors.Is(err, turnstile.ErrInvalidRemoteIP) {
		t.Errorf("invalid remoteIP: got %v", err)
	}

	// Recorded tokens & calls return defensive copies and Reset clears them.
	tokens := f.Tokens()
	if len(tokens) == 0 {
		t.Fatal("expected recorded tokens")
	}
	tokens[0] = "mutated"
	if f.Tokens()[0] == "mutated" {
		t.Error("Tokens() returned an aliased slice")
	}
	f.Reset()
	if len(f.Tokens()) != 0 || len(f.Calls()) != 0 {
		t.Error("Reset() did not clear recorded calls")
	}
}

func TestFakeConcurrentUse(t *testing.T) {
	t.Parallel()

	f := turnstiletest.New()
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, _ = f.Verify(context.Background(), turnstiletest.DummyToken)
			}
		}()
	}
	wg.Wait()
	if got := len(f.Tokens()); got != 320 {
		t.Errorf("recorded tokens = %d, want 320", got)
	}
}
