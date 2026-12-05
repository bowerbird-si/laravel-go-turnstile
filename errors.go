package turnstile

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"unicode/utf8"
)

// ErrorCode identifies a Cloudflare Turnstile siteverify error code or a local
// validation/policy failure code.
//
// PHP equivalent: string error codes in SiteverifyResponse::$errorCodes and
// resources/lang/*/errors.php.
type ErrorCode string

const (
	// MissingInputSecret indicates the secret parameter was not passed.
	MissingInputSecret ErrorCode = "missing-input-secret"
	// InvalidInputSecret indicates the secret parameter was invalid or did not exist.
	InvalidInputSecret ErrorCode = "invalid-input-secret"
	// MissingInputResponse indicates the response token parameter was not passed.
	MissingInputResponse ErrorCode = "missing-input-response"
	// InvalidInputResponse indicates the response token is invalid, malformed, or expired.
	InvalidInputResponse ErrorCode = "invalid-input-response"
	// BadRequest indicates the siteverify request was rejected as malformed.
	BadRequest ErrorCode = "bad-request"
	// TimeoutOrDuplicate indicates the response token has expired or was already validated.
	TimeoutOrDuplicate ErrorCode = "timeout-or-duplicate"
	// InternalError indicates an internal error occurred while validating the response.
	InternalError ErrorCode = "internal-error"
	// ResponseMismatch indicates verification succeeded at Cloudflare, but a configured
	// hostname, action, or cdata expectation did not match.
	ResponseMismatch ErrorCode = "response-mismatch"
	// Unexpected is the message key used for unknown error codes or failed responses
	// without error codes.
	Unexpected ErrorCode = "unexpected"
)

// IsConfigurationError reports whether c indicates a server-side secret key
// configuration problem rather than a visitor submission error.
func (c ErrorCode) IsConfigurationError() bool {
	return c == MissingInputSecret || c == InvalidInputSecret
}

// isKnownCode reports whether c is one of Cloudflare's documented codes or a
// local package code.
func (c ErrorCode) isKnownCode() bool {
	switch c {
	case MissingInputSecret,
		InvalidInputSecret,
		MissingInputResponse,
		InvalidInputResponse,
		BadRequest,
		TimeoutOrDuplicate,
		InternalError,
		ResponseMismatch,
		Unexpected:
		return true
	default:
		return false
	}
}

// Sentinel errors returned directly by constructors/renderers or wrapped inside
// [*VerifyError] so callers can classify failures with [errors.Is].
var (
	// ErrMissingSecret reports an empty or invalid secret key.
	ErrMissingSecret = errors.New("turnstile: secret key is missing or invalid")
	// ErrInvalidEndpoint reports a siteverify endpoint URL that is not an absolute
	// https URL without userinfo or fragment.
	ErrInvalidEndpoint = errors.New("turnstile: endpoint must be an https URL without userinfo or fragment")
	// ErrInvalidOption reports an invalid client configuration option (for example,
	// non-positive timeout, connect > attempt > total, or attempts outside 1..5).
	ErrInvalidOption = errors.New("turnstile: invalid client option")
	// ErrMissingSiteKey reports an empty site key passed to Widget.
	ErrMissingSiteKey = errors.New("turnstile: site key is empty")
	// ErrInvalidAttr reports a disallowed, reserved, duplicate, or invalid HTML attribute.
	ErrInvalidAttr = errors.New("turnstile: attribute is not allowed")
	// ErrInvalidRemoteIP reports an invalid or unspecified explicit remote IP address.
	ErrInvalidRemoteIP = errors.New("turnstile: remote IP is not a valid IP address")
	// ErrInvalidIdempotencyKey reports an invalid explicit idempotency key.
	ErrInvalidIdempotencyKey = errors.New("turnstile: idempotency key is invalid")
	// ErrInvalidToken reports a token rejected locally before contacting Cloudflare.
	ErrInvalidToken = errors.New("turnstile: token is missing or malformed")
	// ErrRejected reports that Cloudflare rejected the token (success: false).
	ErrRejected = errors.New("turnstile: token rejected")
	// ErrUnavailable reports a transport failure, timeout, redirect, non-200 status,
	// oversized body, or malformed siteverify response.
	ErrUnavailable = errors.New("turnstile: verification unavailable")
	// ErrMismatch reports that Cloudflare returned success: true, but a configured
	// hostname, action, or cdata expectation failed.
	ErrMismatch = errors.New("turnstile: response claim did not match")
)

// VerifyError describes a failed token verification. Its Codes slice is never
// empty and its unwrap chain contains only sanitized package sentinels (plus
// context cancellation errors when applicable) — never raw URLs, transport
// errors, response bodies, secrets, tokens, or cdata values.
//
// PHP equivalent: SiteverifyResponse::failure($errorCodes).
type VerifyError struct {
	kind   error
	ctxErr error
	codes  []ErrorCode
	detail string
}

// NewVerifyError builds the failure a custom Verifier returns. kind must be
// one of the package's error values; nil or any other error becomes
// [ErrUnavailable], so an error's text and unwrap chain never carry text from
// outside the package. An empty codes list gives [Unexpected].
//
// PHP equivalent: SiteverifyResponse::failure($errorCodes).
func NewVerifyError(kind error, codes ...ErrorCode) *VerifyError {
	if !isSentinel(kind) {
		kind = ErrUnavailable
	}
	copied := slices.Clone(codes)
	if len(copied) == 0 {
		copied = []ErrorCode{Unexpected}
	}
	return &VerifyError{
		kind:  kind,
		codes: copied,
	}
}

// sentinels are the error values a VerifyError wraps.
var sentinels = []error{
	ErrMissingSecret, ErrInvalidEndpoint, ErrInvalidOption, ErrMissingSiteKey,
	ErrInvalidAttr, ErrInvalidRemoteIP, ErrInvalidIdempotencyKey, ErrInvalidToken,
	ErrRejected, ErrUnavailable, ErrMismatch,
}

func isSentinel(err error) bool {
	return slices.Contains(sentinels, err)
}

func newVerifyError(kind, ctxErr error, detail string, codes ...ErrorCode) *VerifyError {
	ve := NewVerifyError(kind, codes...)
	ve.ctxErr = ctxErr
	ve.detail = detail
	return ve
}

// Codes returns a defensive copy of the verification error codes. The returned
// slice is guaranteed to be non-empty on any non-nil VerifyError.
func (e *VerifyError) Codes() []ErrorCode {
	if e == nil || len(e.codes) == 0 {
		return []ErrorCode{InternalError}
	}
	return slices.Clone(e.codes)
}

// Error implements error without exposing secrets, tokens, raw cdata, or
// untrusted unknown error strings from the network.
func (e *VerifyError) Error() string {
	if e == nil {
		return ErrUnavailable.Error()
	}
	base := ErrUnavailable.Error()
	if e.kind != nil {
		base = e.kind.Error()
	}
	var parts []string
	for _, code := range e.codes {
		if code.isKnownCode() {
			parts = append(parts, string(code))
		} else {
			parts = append(parts, string(Unexpected))
		}
	}
	if len(parts) == 0 {
		parts = []string{string(InternalError)}
	}
	if e.detail != "" {
		return base + " (" + e.detail + "): " + strings.Join(parts, ", ")
	}
	return base + ": " + strings.Join(parts, ", ")
}

// Unwrap returns the sanitized sentinel error and, when verification aborted due
// to caller cancellation or deadline, the corresponding context error.
func (e *VerifyError) Unwrap() []error {
	if e == nil {
		return nil
	}
	if e.ctxErr != nil {
		return []error{e.kind, e.ctxErr}
	}
	if e.kind != nil {
		return []error{e.kind}
	}
	return nil
}

// String implements fmt.Stringer using the sanitized Error representation.
func (e *VerifyError) String() string {
	return e.Error()
}

// GoString implements fmt.GoStringer using the sanitized Error representation.
func (e *VerifyError) GoString() string {
	return fmt.Sprintf("turnstile.VerifyError(%q)", e.Error())
}

// Format implements fmt.Formatter so %+v and %#v cannot dump unexported error
// strings from untrusted responses.
func (e *VerifyError) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = f.Write([]byte(e.GoString()))
		return
	}
	_, _ = f.Write([]byte(e.Error()))
}

// LogValue implements slog.LogValuer with sanitized code names only.
func (e *VerifyError) LogValue() slog.Value {
	return slog.StringValue(e.Error())
}

// Codes extracts the error codes from err: nil for nil, a defensive copy of
// VerifyError.Codes() when err wraps [*VerifyError], or [InternalError] for any
// other non-nil error.
func Codes(err error) []ErrorCode {
	if err == nil {
		return nil
	}
	var ve *VerifyError
	if errors.As(err, &ve) {
		return ve.Codes()
	}
	return []ErrorCode{InternalError}
}

// ValidateToken checks token locally before any network request.
//
// Empty tokens return a [*VerifyError] wrapping [ErrInvalidToken] with
// [MissingInputResponse]. Tokens longer than [MaxTokenLen] bytes, containing
// invalid UTF-8, or containing ASCII control bytes (< 0x20 or >= 0x7F) return a
// [*VerifyError] wrapping [ErrInvalidToken] with [InvalidInputResponse].
// Tokens are never trimmed.
func ValidateToken(token string) error {
	if len(token) == 0 {
		return newVerifyError(ErrInvalidToken, nil, "", MissingInputResponse)
	}
	if len(token) > MaxTokenLen || !utf8.ValidString(token) {
		return newVerifyError(ErrInvalidToken, nil, "", InvalidInputResponse)
	}
	for i := range len(token) {
		b := token[i]
		if b < 0x21 || b > 0x7E {
			return newVerifyError(ErrInvalidToken, nil, "", InvalidInputResponse)
		}
	}
	return nil
}

// ValidateIdempotencyKey checks that key is 1..MaxIdempotencyKeyLen printable
// non-whitespace ASCII bytes (such as a UUID).
func ValidateIdempotencyKey(key string) error {
	if len(key) == 0 || len(key) > MaxIdempotencyKeyLen || !isPrintableASCII(key) {
		return ErrInvalidIdempotencyKey
	}
	return nil
}
