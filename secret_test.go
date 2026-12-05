package turnstile_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

func TestSecretAndClientNeverLeakCredentials(t *testing.T) {
	t.Parallel()

	const rawSecret = "0x4AAAAAAA_SUPER_SECRET_KEY_987654321"
	const rawToken = "tok_SENSITIVE_TOKEN_VALUE_123456"
	const rawCData = "cdata_PRIVATE_SESSION_MARKER_777"
	const rawUnknownCode = "untrusted-unknown-secret-echo-marker"

	sec := turnstile.NewSecret(rawSecret)
	if sec.IsZero() {
		t.Fatal("expected non-zero secret")
	}
	if !sec.Valid() {
		t.Fatal("expected valid secret")
	}

	var zero turnstile.Secret
	if !zero.IsZero() || zero.Valid() || zero.IsTestKey() {
		t.Fatal("expected zero secret to be zero, invalid, and not a test key")
	}

	// Enclosing struct with both Secret and *Client fields.
	type wrapper struct {
		Secret turnstile.Secret
		Client *turnstile.Client
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":false,"error-codes":["` + rawUnknownCode + `"],"cdata":"` + rawCData + `","metadata":{"ephemeral_id":"x:secret-meta"}}`))
	}))
	defer srv.Close()

	client, err := turnstile.New(
		sec,
		turnstile.WithHTTPClient(srv.Client()),
		turnstile.WithEndpoint(srv.URL),
		turnstile.WithAttempts(1),
	)
	if err != nil {
		t.Fatalf("turnstile.New: %v", err)
	}

	resp, verifyErr := client.Verify(context.Background(), rawToken)
	if verifyErr == nil {
		t.Fatal("expected verify failure")
	}

	// Verify mismatch error never leaks cdata either.
	mismatchSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"error-codes":[],"cdata":"other-value"}`))
	}))
	defer mismatchSrv.Close()

	mismatchClient, err := turnstile.New(
		sec,
		turnstile.WithHTTPClient(mismatchSrv.Client()),
		turnstile.WithEndpoint(mismatchSrv.URL),
		turnstile.WithAttempts(1),
	)
	if err != nil {
		t.Fatalf("mismatch client: %v", err)
	}
	_, mismatchErr := mismatchClient.Verify(context.Background(), rawToken, turnstile.ExpectCData(rawCData))
	if !errors.Is(mismatchErr, turnstile.ErrMismatch) {
		t.Fatalf("expected ErrMismatch, got %v", mismatchErr)
	}

	// Transport error echoing the secret must not leak through VerifyError or its unwrap chain.
	echoClient, err := turnstile.New(
		sec,
		turnstile.WithHTTPClient(&http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return nil, errors.New("transport echoed " + rawSecret + " and " + rawToken)
			}),
		}),
		turnstile.WithAttempts(1),
	)
	if err != nil {
		t.Fatalf("echo client: %v", err)
	}
	_, echoErr := echoClient.Verify(context.Background(), rawToken)
	if !errors.Is(echoErr, turnstile.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable, got %v", echoErr)
	}

	wrap := wrapper{Secret: sec, Client: client}

	var buf bytes.Buffer
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"}
	targets := []any{sec, client, wrap, resp, verifyErr, mismatchErr, echoErr}
	for _, target := range targets {
		for _, verb := range verbs {
			fmt.Fprintf(&buf, verb+"\n", target)
		}
	}

	// Check slog TextHandler and JSONHandler.
	textLogger := slog.New(slog.NewTextHandler(&buf, nil))
	jsonLogger := slog.New(slog.NewJSONHandler(&buf, nil))
	for _, logger := range []*slog.Logger{textLogger, jsonLogger} {
		logger.Info("audit",
			"secret", sec,
			"client", client,
			"wrapper", wrap,
			"resp", resp,
			"verifyErr", verifyErr,
			"mismatchErr", mismatchErr,
			"echoErr", echoErr,
		)
	}

	// Check encoding/json marshaling of Secret and Client: the exact redacted
	// values, not only the absence of the key.
	for _, tc := range []struct {
		val  any
		want string
	}{{sec, `"[REDACTED]"`}, {client, strconv.Quote(client.String())}} {
		raw, err := json.Marshal(tc.val)
		if err != nil {
			t.Fatalf("json.Marshal(%T): %v", tc.val, err)
		}
		if string(raw) != tc.want {
			t.Errorf("json.Marshal(%T) = %s, want %s", tc.val, raw, tc.want)
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}

	// Walk every error's unwrap tree and verify nothing leaks.
	for _, rootErr := range []error{verifyErr, mismatchErr, echoErr} {
		walkErrors(rootErr, func(e error) {
			buf.WriteString(e.Error())
			buf.WriteByte('\n')
		})
	}

	dumped := buf.String()
	for _, forbidden := range []string{rawSecret, rawToken, rawCData, rawUnknownCode, "x:secret-meta"} {
		if strings.Contains(dumped, forbidden) {
			t.Errorf("redaction failure: found forbidden substring %q in formatted/logged output", forbidden)
		}
	}
	// Also check hex-encoded prefix of the secret in case %x leaked bytes.
	hexPrefix := fmt.Sprintf("%x", rawSecret[:8])
	if strings.Contains(strings.ToLower(dumped), hexPrefix) {
		t.Errorf("redaction failure: found hex-encoded secret prefix %q in output", hexPrefix)
	}

	// Ensure intentional API accessors still work on Response.
	if resp.CData() != rawCData {
		t.Errorf("expected CData() == %q, got %q", rawCData, resp.CData())
	}
	if len(resp.Metadata()) == 0 {
		t.Error("expected Metadata() to be populated")
	}
	if codes := turnstile.Codes(verifyErr); len(codes) != 1 || codes[0] != turnstile.ErrorCode(rawUnknownCode) {
		t.Errorf("expected raw unknown code accessible via Codes(err), got %v", codes)
	}
}

func TestCloudflareTestKeyDetection(t *testing.T) {
	t.Parallel()

	for _, key := range []string{
		"1x00000000000000000000AA",
		"2x00000000000000000000AB",
		"1x00000000000000000000BB",
		"2x00000000000000000000BB",
		"3x00000000000000000000FF",
	} {
		if !turnstile.IsTestSiteKey(key) {
			t.Errorf("expected IsTestSiteKey(%q) == true", key)
		}
	}
	if turnstile.IsTestSiteKey("0x4AAAAAAProductionKey") {
		t.Error("unexpected true for production site key")
	}

	for _, key := range []string{
		"1x0000000000000000000000000000000AA",
		"2x0000000000000000000000000000000AA",
		"3x0000000000000000000000000000000AA",
	} {
		if !turnstile.IsTestSecretKey(key) || !turnstile.NewSecret(key).IsTestKey() {
			t.Errorf("expected test secret key %q to be detected", key)
		}
	}
	if turnstile.NewSecret("0x4AAAAAAProductionSecret").IsTestKey() {
		t.Error("unexpected true for production secret key")
	}
}

func walkErrors(err error, fn func(error)) {
	if err == nil {
		return
	}
	fn(err)
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, sub := range multi.Unwrap() {
			walkErrors(sub, fn)
		}
		return
	}
	if single := errors.Unwrap(err); single != nil {
		walkErrors(single, fn)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
