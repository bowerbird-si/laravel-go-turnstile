package turnstile

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Client verifies Cloudflare Turnstile tokens against the siteverify API.
//
// Client is immutable and safe for concurrent use across goroutines. Its zero
// value and nil pointer fail closed with [ErrMissingSecret] and never panic.
// Formatting or logging a Client always redacts its secret key.
//
// PHP equivalent: RyanChandler\LaravelCloudflareTurnstile\Client.
type Client struct {
	secret       Secret
	httpClient   *http.Client
	timeout      time.Duration
	totalTimeout time.Duration
	attempts     int
	retryDelay   time.Duration
	endpoint     string
	hostnames    []string
	now          func() time.Time
}

// New constructs a Client configured with secret and optional settings.
//
// New fails with [ErrMissingSecret] if secret is empty or contains non-printable
// ASCII bytes, [ErrInvalidEndpoint] if WithEndpoint is not an https URL, or
// [ErrInvalidOption] if timeout or retry bounds are invalid.
//
// PHP equivalent: new Client($secret) (honoring the passed secret rather than
// ignoring it).
func New(secret Secret, opts ...Option) (*Client, error) {
	if !secret.Valid() {
		return nil, ErrMissingSecret
	}

	cfg := clientOptions{
		connectTimeout: defaultConnectTimeout,
		timeout:        defaultTimeout,
		totalTimeout:   defaultTotalTimeout,
		attempts:       defaultAttempts,
		retryDelay:     defaultRetryDelay,
		endpoint:       SiteverifyURL,
		now:            time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.err != nil {
		return nil, cfg.err
	}
	if cfg.connectTimeout > cfg.timeout || cfg.timeout > cfg.totalTimeout {
		return nil, ErrInvalidOption
	}

	var hc *http.Client
	if cfg.httpClient != nil {
		copied := *cfg.httpClient
		copied.Jar = nil
		copied.Timeout = 0
		copied.CheckRedirect = forbidRedirect
		hc = &copied
	} else {
		baseTransport, ok := http.DefaultTransport.(*http.Transport)
		var tr *http.Transport
		if ok {
			tr = baseTransport.Clone()
		} else {
			tr = &http.Transport{}
		}
		dialer := &net.Dialer{
			Timeout:   cfg.connectTimeout,
			KeepAlive: 30 * time.Second,
		}
		tr.DialContext = dialer.DialContext
		tr.ForceAttemptHTTP2 = true
		hc = &http.Client{
			Transport:     tr,
			CheckRedirect: forbidRedirect,
		}
	}

	return &Client{
		secret:       secret,
		httpClient:   hc,
		timeout:      cfg.timeout,
		totalTimeout: cfg.totalTimeout,
		attempts:     cfg.attempts,
		retryDelay:   cfg.retryDelay,
		endpoint:     cfg.endpoint,
		hostnames:    slices.Clone(cfg.hostnames),
		now:          cfg.now,
	}, nil
}

func forbidRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// KeyState says which kind of secret key a Client holds, so an application can
// check a client without reading its key.
type KeyState int

const (
	// NoKey is the state of a client without a usable key: the zero value, a
	// nil client, or a client whose key is empty.
	NoKey KeyState = iota
	// TestKey is the state of a client built with one of Cloudflare's test
	// secret keys, which accept the dummy token.
	TestKey
	// RegularKey is the state of a client built with any other key.
	RegularKey
)

// KeyState reports which kind of secret key c was built with.
func (c *Client) KeyState() KeyState {
	switch {
	case c == nil || c.secret.IsZero():
		return NoKey
	case c.secret.IsTestKey():
		return TestKey
	default:
		return RegularKey
	}
}

// SecretEqual reports whether the secret key c was built with is the one in
// other. It lets an application refuse a site key that was pasted into the
// secret's place, without reading the key back.
func (c *Client) SecretEqual(other Secret) bool {
	return c != nil && c.secret.Equal(other)
}

// Dummy returns Cloudflare's documented dummy Turnstile token.
//
// PHP equivalent: Client::dummy().
func (*Client) Dummy() string {
	return DummyToken
}

// Verify sends token to Cloudflare's siteverify endpoint and validates the
// response and any configured expectations.
//
// Verify fails closed: err == nil if and only if Cloudflare answered HTTP 200
// with strict boolean "success": true and all configured hostname, action, and
// cdata expectations matched. Whenever err != nil, resp.Success() is false and
// [Codes](err) is non-empty.
//
// PHP equivalent: Client::siteverify(string $response).
func (c *Client) Verify(ctx context.Context, token string, opts ...VerifyOption) (Response, error) {
	if c == nil || !c.secret.Valid() || c.httpClient == nil {
		return FailureResponse(MissingInputSecret), newVerifyError(ErrMissingSecret, nil, "", MissingInputSecret)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	params, err := Prepare(token, opts...)
	if err != nil {
		return FailureResponse(Codes(err)...), err
	}

	if ctx.Err() != nil {
		return FailureResponse(InternalError), newVerifyError(ErrUnavailable, ctx.Err(), "", InternalError)
	}

	expect := params.Expectations
	if !params.HasHostnames {
		expect.Hostnames = c.hostnames
	}

	idempotencyKey := params.IdempotencyKey
	if idempotencyKey == "" && c.attempts > 1 {
		key, err := newUUIDv4()
		if err != nil {
			return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, "", InternalError)
		}
		idempotencyKey = key
	}

	form := url.Values{
		"secret":   {c.secret.value()},
		"response": {token},
	}
	if params.RemoteIP != "" {
		form.Set("remoteip", params.RemoteIP)
	}
	if idempotencyKey != "" {
		form.Set("idempotency_key", idempotencyKey)
	}
	formBytes := []byte(form.Encode())

	totalCtx, totalCancel := context.WithTimeout(ctx, c.totalTimeout)
	defer totalCancel()
	deadline, hasDeadline := totalCtx.Deadline()

	for attempt := 1; attempt <= c.attempts; attempt++ {
		if ctx.Err() != nil {
			return FailureResponse(InternalError), newVerifyError(ErrUnavailable, ctx.Err(), "", InternalError)
		}
		if totalCtx.Err() != nil {
			return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, "", InternalError)
		}

		attemptTimeout := c.timeout
		if hasDeadline {
			rem := time.Until(deadline)
			if rem <= 0 {
				return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, "", InternalError)
			}
			if rem < attemptTimeout {
				attemptTimeout = rem
			}
		}

		attemptCtx, attemptCancel := context.WithTimeout(totalCtx, attemptTimeout)
		req, reqErr := http.NewRequestWithContext(attemptCtx, http.MethodPost, c.endpoint, bytes.NewReader(formBytes))
		if reqErr != nil {
			attemptCancel()
			return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, "", InternalError)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")

		httpResp, doErr := c.httpClient.Do(req)
		if doErr != nil {
			attemptCancel()
			if ctx.Err() != nil {
				return FailureResponse(InternalError), newVerifyError(ErrUnavailable, ctx.Err(), "", InternalError)
			}
			if totalCtx.Err() != nil || isPermanentTransportError(doErr) || attempt == c.attempts {
				return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, "", InternalError)
			}
			if !waitRetry(totalCtx, c.retryDelay, deadline, hasDeadline) {
				return FailureResponse(InternalError), newVerifyError(ErrUnavailable, ctx.Err(), "", InternalError)
			}
			continue
		}

		// Classify HTTP status before reading the response body.
		if httpResp.StatusCode != http.StatusOK {
			retryAfterHeader := httpResp.Header.Get("Retry-After")
			_, _ = io.Copy(io.Discard, io.LimitReader(httpResp.Body, 4<<10))
			_ = httpResp.Body.Close()
			attemptCancel()

			if ctx.Err() != nil {
				return FailureResponse(InternalError), newVerifyError(ErrUnavailable, ctx.Err(), "", InternalError)
			}
			if !isRetryableStatus(httpResp.StatusCode) || attempt == c.attempts || totalCtx.Err() != nil {
				return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, "", InternalError)
			}

			wait := c.retryDelay
			if ra, ok := parseRetryAfter(retryAfterHeader, c.now()); ok && ra > wait {
				wait = ra
			}
			if !waitRetry(totalCtx, wait, deadline, hasDeadline) {
				return FailureResponse(InternalError), newVerifyError(ErrUnavailable, ctx.Err(), "", InternalError)
			}
			continue
		}

		body, readErr := io.ReadAll(io.LimitReader(httpResp.Body, MaxResponseBytes+1))
		_ = httpResp.Body.Close()
		attemptCancel()

		if readErr != nil {
			if ctx.Err() != nil {
				return FailureResponse(InternalError), newVerifyError(ErrUnavailable, ctx.Err(), "", InternalError)
			}
			if totalCtx.Err() != nil || attempt == c.attempts {
				return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, "", InternalError)
			}
			if !waitRetry(totalCtx, c.retryDelay, deadline, hasDeadline) {
				return FailureResponse(InternalError), newVerifyError(ErrUnavailable, ctx.Err(), "", InternalError)
			}
			continue
		}

		if len(body) > MaxResponseBytes {
			return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, "", InternalError)
		}

		parsed, parseErr := ParseResponse(http.StatusOK, body)
		if parseErr != nil {
			return parsed, parseErr
		}

		if checkErr := CheckExpectations(parsed, expect); checkErr != nil {
			return FailureResponse(ResponseMismatch), checkErr
		}

		return parsed, nil
	}

	return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, "", InternalError)
}

// String implements fmt.Stringer and redacts the secret key.
func (c *Client) String() string {
	if c == nil {
		return "turnstile.Client(<nil>)"
	}
	return fmt.Sprintf("turnstile.Client{endpoint:%q, secret:%s}", c.endpoint, redactedText)
}

// GoString implements fmt.GoStringer and redacts the secret key.
func (c *Client) GoString() string {
	return c.String()
}

// Format implements fmt.Formatter so %v, %+v, %#v, %x, and %d cannot expose the secret.
func (c *Client) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(c.String()))
}

// LogValue implements slog.LogValuer and redacts the secret key.
func (c *Client) LogValue() slog.Value {
	if c == nil {
		return slog.StringValue("turnstile.Client(<nil>)")
	}
	return slog.GroupValue(
		slog.String("endpoint", c.endpoint),
		slog.String("secret", redactedText),
	)
}

// MarshalText implements encoding.TextMarshaler with redacted output.
func (c *Client) MarshalText() ([]byte, error) {
	return []byte(c.String()), nil
}

// MarshalJSON implements json.Marshaler with redacted output.
func (c *Client) MarshalJSON() ([]byte, error) {
	return []byte(strconv.Quote(c.String())), nil
}

func waitRetry(ctx context.Context, wait time.Duration, deadline time.Time, hasDeadline bool) bool {
	if wait <= 0 {
		return ctx.Err() == nil
	}
	if hasDeadline {
		rem := time.Until(deadline)
		if rem <= 0 || wait >= rem {
			return false
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func isRetryableStatus(status int) bool {
	return status == http.StatusRequestTimeout ||
		status == http.StatusTooManyRequests ||
		(status >= 500 && status <= 599)
}

func isPermanentTransportError(err error) bool {
	if errors.Is(err, http.ErrUseLastResponse) ||
		errors.Is(err, context.Canceled) {
		return true
	}
	var (
		unknownAuth  x509.UnknownAuthorityError
		hostnameErr  x509.HostnameError
		certInvalid  x509.CertificateInvalidError
		sysRootsErr  x509.SystemRootsError
		recordHeader tls.RecordHeaderError
		certVerify   *tls.CertificateVerificationError
	)
	return errors.As(err, &unknownAuth) ||
		errors.As(err, &hostnameErr) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &sysRootsErr) ||
		errors.As(err, &recordHeader) ||
		errors.As(err, &certVerify)
}

// parseRetryAfter parses an HTTP Retry-After header (integer delta-seconds or
// HTTP-date) relative to now. Overflowing integer values clamp to math.MaxInt64
// rather than falling back to immediate retry.
func parseRetryAfter(header string, now time.Time) (time.Duration, bool) {
	s := strings.TrimSpace(header)
	if s == "" {
		return 0, false
	}
	if isAllDigits(s) {
		secs, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				return time.Duration(math.MaxInt64), true
			}
			return 0, false
		}
		if secs > uint64(math.MaxInt64/time.Second) {
			return time.Duration(math.MaxInt64), true
		}
		return time.Duration(secs) * time.Second, true
	}
	t, err := http.ParseTime(s)
	if err != nil {
		return 0, false
	}
	delta := t.Sub(now)
	if delta < 0 {
		return 0, true
	}
	return delta, true
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
