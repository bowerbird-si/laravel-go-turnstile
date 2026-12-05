package turnstile

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	defaultConnectTimeout = 3 * time.Second
	defaultTimeout        = 5 * time.Second
	defaultTotalTimeout   = 10 * time.Second
	defaultAttempts       = 3
	maxAttempts           = 5
	defaultRetryDelay     = 100 * time.Millisecond
)

type clientOptions struct {
	httpClient     *http.Client
	connectTimeout time.Duration
	timeout        time.Duration
	totalTimeout   time.Duration
	attempts       int
	retryDelay     time.Duration
	endpoint       string
	hostnames      []string
	now            func() time.Time
	err            error
}

// Option configures a [*Client] passed to [New].
type Option func(*clientOptions)

// WithHTTPClient supplies a custom [*http.Client] for siteverify requests.
//
// New shallow-copies c, clears Jar so cookies are never stored or forwarded,
// sets CheckRedirect to forbid redirects, and enforces deadlines via request
// contexts (Timeout is cleared on the copy). The underlying Transport remains
// shared with c and must honor request context cancellation.
func WithHTTPClient(c *http.Client) Option {
	return func(o *clientOptions) {
		if c == nil {
			if o.err == nil {
				o.err = ErrInvalidOption
			}
			return
		}
		o.httpClient = c
	}
}

// WithConnectTimeout sets the TCP dial timeout for the default transport.
// Defaults to 3 seconds. Must be > 0 and <= per-attempt timeout.
func WithConnectTimeout(d time.Duration) Option {
	return func(o *clientOptions) {
		if d <= 0 {
			if o.err == nil {
				o.err = ErrInvalidOption
			}
			return
		}
		o.connectTimeout = d
	}
}

// WithTimeout sets the per-attempt timeout covering headers and full response
// body reads. Defaults to 5 seconds. Must be > 0 and <= total timeout.
func WithTimeout(perAttempt time.Duration) Option {
	return func(o *clientOptions) {
		if perAttempt <= 0 {
			if o.err == nil {
				o.err = ErrInvalidOption
			}
			return
		}
		o.timeout = perAttempt
	}
}

// WithTotalTimeout sets the outer monotonic deadline across all retry attempts,
// body reads, and backoff waits. Defaults to 10 seconds. Must be > 0 and >=
// per-attempt timeout.
func WithTotalTimeout(total time.Duration) Option {
	return func(o *clientOptions) {
		if total <= 0 {
			if o.err == nil {
				o.err = ErrInvalidOption
			}
			return
		}
		o.totalTimeout = total
	}
}

// WithAttempts sets the total number of HTTP attempts (initial request plus
// retries) for transient failures. Defaults to 3 (matching PHP's 3 attempts).
// Must be in the range 1..5.
func WithAttempts(n int) Option {
	return func(o *clientOptions) {
		if n < 1 || n > maxAttempts {
			if o.err == nil {
				o.err = ErrInvalidOption
			}
			return
		}
		o.attempts = n
	}
}

// WithRetryDelay sets the base delay between transient retry attempts. Defaults
// to 100ms (matching PHP's Http::retry(3, 100)). Must be >= 0.
func WithRetryDelay(d time.Duration) Option {
	return func(o *clientOptions) {
		if d < 0 {
			if o.err == nil {
				o.err = ErrInvalidOption
			}
			return
		}
		o.retryDelay = d
	}
}

// WithEndpoint overrides the siteverify endpoint URL. The URL must use the
// https scheme, have a non-empty host, and carry no userinfo or fragment.
// For local tests, use httptest.NewTLSServer together with WithHTTPClient.
func WithEndpoint(rawURL string) Option {
	return func(o *clientOptions) {
		u, err := url.Parse(rawURL)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
			if o.err == nil {
				o.err = ErrInvalidEndpoint
			}
			return
		}
		o.endpoint = rawURL
	}
}

// WithHostnames restricts successful verifications to responses whose hostname
// matches one of hosts, ASCII case-insensitively. Each entry is trimmed and
// must then be non-empty printable ASCII, or New fails with [ErrInvalidOption].
func WithHostnames(hosts ...string) Option {
	return func(o *clientOptions) {
		cleaned, err := NormalizeHostnames(hosts)
		if err != nil {
			if o.err == nil {
				o.err = err
			}
			return
		}
		o.hostnames = cleaned
	}
}

// NormalizeHostnames trims each hostname and checks that it is non-empty
// printable ASCII, as every hostname list the package takes is checked. The
// adapter and the rule use it too, so a list is normalized once and the same
// result is compared everywhere.
func NormalizeHostnames(hosts []string) ([]string, error) {
	cleaned := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if !isPrintableASCII(h) {
			return nil, fmt.Errorf("%w: a hostname is empty or not printable ASCII", ErrInvalidOption)
		}
		cleaned = append(cleaned, h)
	}
	return cleaned, nil
}

// withClock injects a clock for deterministic Retry-After tests.
func withClock(now func() time.Time) Option {
	return func(o *clientOptions) {
		if now != nil {
			o.now = now
		}
	}
}

// VerifyOption configures per-call parameters and claim expectations for
// [Client.Verify] and custom verifiers.
type VerifyOption func(*verifyConfig)

type verifyConfig struct {
	remoteIP       string
	idempotencyKey string
	action         string
	cdata          string
	hostnames      []string
	hasHostnames   bool
	err            error
}

// VerifyParams holds the validated parameters of one call's [VerifyOption]s,
// as [ResolveVerifyOptions] reads them. A custom Verifier can read them to
// honour the same options as [*Client].
type VerifyParams struct {
	// RemoteIP is the visitor's address to send as remoteip, or "" for none.
	RemoteIP string
	// IdempotencyKey is the caller's idempotency key, or "" when the client
	// generates one.
	IdempotencyKey string
	// Expectations are the claims a successful response must carry.
	Expectations Expectations
	// HasHostnames reports whether the options replaced the client's hostname
	// allowlist for this call; Expectations.Hostnames is then the list, possibly
	// empty.
	HasHostnames bool
}

// ResolveVerifyOptions evaluates and validates opts with the rules
// [Client.Verify] applies. A custom Verifier normally calls [Prepare] instead,
// which also checks the token and returns a [*VerifyError].
func ResolveVerifyOptions(opts ...VerifyOption) (VerifyParams, error) {
	var cfg verifyConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.err != nil {
		return VerifyParams{}, cfg.err
	}
	return VerifyParams{
		RemoteIP:       cfg.remoteIP,
		IdempotencyKey: cfg.idempotencyKey,
		HasHostnames:   cfg.hasHostnames,
		Expectations: Expectations{
			Hostnames: slices.Clone(cfg.hostnames),
			Action:    cfg.action,
			CData:     cfg.cdata,
		},
	}, nil
}

// Prepare checks token and opts as [Client.Verify] does before any request,
// so a Verifier of your own answers the same way. The error it returns is a
// [*VerifyError] to pass on unchanged: [ErrInvalidToken] for a token that is
// not one, or an option's own sentinel for an invalid option.
func Prepare(token string, opts ...VerifyOption) (VerifyParams, error) {
	if err := ValidateToken(token); err != nil {
		return VerifyParams{}, err
	}
	params, err := ResolveVerifyOptions(opts...)
	if err != nil {
		return VerifyParams{}, newVerifyError(optionSentinel(err), nil, "", optionCode(err))
	}
	return params, nil
}

// optionSentinel is the package error an invalid option wraps.
func optionSentinel(err error) error {
	switch {
	case errors.Is(err, ErrInvalidRemoteIP):
		return ErrInvalidRemoteIP
	case errors.Is(err, ErrInvalidIdempotencyKey):
		return ErrInvalidIdempotencyKey
	default:
		return ErrInvalidOption
	}
}

// optionCode is the Cloudflare error code an invalid option maps to: a
// parameter that is not an address or not a key is a bad request; anything
// else is reported as an internal error.
func optionCode(err error) ErrorCode {
	if errors.Is(err, ErrInvalidRemoteIP) || errors.Is(err, ErrInvalidIdempotencyKey) {
		return BadRequest
	}
	return InternalError
}

// RemoteIP sets the optional remoteip parameter sent to Cloudflare siteverify.
//
// Passing "" omits remoteip. Any other value must parse with [netip.ParseAddr]
// and be a specified IP address: IPv4-mapped IPv6 addresses are unmapped and
// IPv6 zones are stripped before sending. An address that does not parse or is
// unspecified (0.0.0.0, ::) fails closed with [ErrInvalidRemoteIP] before any
// request is made.
func RemoteIP(ip string) VerifyOption {
	return func(c *verifyConfig) {
		if ip == "" {
			c.remoteIP = ""
			return
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			if c.err == nil {
				c.err = ErrInvalidRemoteIP
			}
			return
		}
		addr = addr.Unmap().WithZone("")
		if !addr.IsValid() || addr.IsUnspecified() {
			if c.err == nil {
				c.err = ErrInvalidRemoteIP
			}
			return
		}
		c.remoteIP = addr.String()
	}
}

// IdempotencyKey supplies an explicit siteverify idempotency_key (1..36
// printable ASCII bytes, such as a UUID). When omitted and retries are enabled,
// Client.Verify generates a fresh UUIDv4 automatically and reuses it across
// retry attempts.
func IdempotencyKey(key string) VerifyOption {
	return func(c *verifyConfig) {
		if err := ValidateIdempotencyKey(key); err != nil {
			if c.err == nil {
				c.err = err
			}
			return
		}
		c.idempotencyKey = key
	}
}

// ExpectAction requires a successful response to carry the exact action string.
func ExpectAction(action string) VerifyOption {
	return func(c *verifyConfig) {
		c.action = action
	}
}

// ExpectCData requires a successful response to carry the exact cdata string.
func ExpectCData(cdata string) VerifyOption {
	return func(c *verifyConfig) {
		c.cdata = cdata
	}
}

// ExpectHostnames replaces the client's hostname allowlist for one
// verification call (ASCII case-insensitive). Passing no arguments turns the
// hostname check off for that call. An entry that is not printable ASCII after
// trimming makes the call fail with [ErrInvalidOption].
func ExpectHostnames(hosts ...string) VerifyOption {
	return func(c *verifyConfig) {
		cleaned, err := NormalizeHostnames(hosts)
		if err != nil {
			if c.err == nil {
				c.err = err
			}
			return
		}
		c.hostnames = cleaned
		c.hasHostnames = true
	}
}
