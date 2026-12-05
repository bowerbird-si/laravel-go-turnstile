package turnstile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"
)

// Response holds the immutable result of a Cloudflare Turnstile siteverify call.
//
// All fields are unexported and exposed through read-only accessors that return
// defensive copies so concurrent callers and test fakes cannot alias internal
// buffers. Its zero value represents a failed response (Success() == false).
//
// PHP equivalent: RyanChandler\LaravelCloudflareTurnstile\Responses\SiteverifyResponse.
type Response struct {
	success     bool
	errorCodes  []ErrorCode
	challengeTS time.Time
	hostname    string
	action      string
	cdata       string
	metadata    json.RawMessage
}

// NewResponse constructs a Response with the given success flag and error codes.
// To preserve fail-closed semantics, passing success=true with non-empty error
// codes yields a failed Response.
//
// PHP equivalent: new SiteverifyResponse($success, $errorCodes).
func NewResponse(success bool, errorCodes ...ErrorCode) Response {
	copied := slices.Clone(errorCodes)
	if success && len(copied) > 0 {
		success = false
	}
	return Response{
		success:    success,
		errorCodes: copied,
	}
}

// SuccessResponse returns a passing Response with no error codes.
//
// PHP equivalent: SiteverifyResponse::success().
func SuccessResponse() Response {
	return Response{success: true}
}

// FailureResponse returns a failed Response carrying errorCodes.
//
// PHP equivalent: SiteverifyResponse::failure($errorCodes).
func FailureResponse(errorCodes ...ErrorCode) Response {
	return Response{
		success:    false,
		errorCodes: slices.Clone(errorCodes),
	}
}

// WithChallengeTS returns a copy of r with challenge_ts set to ts.
func (r Response) WithChallengeTS(ts time.Time) Response {
	r.challengeTS = ts.UTC()
	return r
}

// WithHostname returns a copy of r with hostname set.
func (r Response) WithHostname(hostname string) Response {
	r.hostname = hostname
	return r
}

// WithAction returns a copy of r with action set.
func (r Response) WithAction(action string) Response {
	r.action = action
	return r
}

// WithCData returns a copy of r with cdata set.
func (r Response) WithCData(cdata string) Response {
	r.cdata = cdata
	return r
}

// WithMetadata returns a copy of r with a defensive clone of metadata.
func (r Response) WithMetadata(metadata json.RawMessage) Response {
	r.metadata = bytes.Clone(metadata)
	return r
}

// Success reports whether Cloudflare verified the token.
//
// PHP equivalent: SiteverifyResponse::$success.
func (r Response) Success() bool {
	return r.success
}

// ErrorCodes returns a defensive copy of the error codes reported for the response.
//
// PHP equivalent: SiteverifyResponse::$errorCodes.
func (r Response) ErrorCodes() []ErrorCode {
	if len(r.errorCodes) == 0 {
		return []ErrorCode{}
	}
	return slices.Clone(r.errorCodes)
}

// ChallengeTS returns the UTC timestamp when the Turnstile challenge was solved,
// or the zero time if Cloudflare did not return challenge_ts.
func (r Response) ChallengeTS() time.Time {
	return r.challengeTS
}

// Hostname returns the hostname where the challenge was served, if returned.
func (r Response) Hostname() string {
	return r.hostname
}

// Action returns the custom action identifier returned by Cloudflare, if any.
func (r Response) Action() string {
	return r.action
}

// CData returns the custom data payload returned by Cloudflare, if any.
func (r Response) CData() string {
	return r.cdata
}

// Metadata returns a defensive copy of the raw JSON metadata object returned by
// Cloudflare (for example Enterprise ephemeral_id), or nil if absent.
func (r Response) Metadata() json.RawMessage {
	if len(r.metadata) == 0 {
		return nil
	}
	return bytes.Clone(r.metadata)
}

// ToMap returns the wire-compatible map representation matching PHP's
// SiteverifyResponse::toArray(): {"success": bool, "error-codes": []string}.
//
// PHP equivalent: SiteverifyResponse::toArray().
func (r Response) ToMap() map[string]any {
	codes := make([]string, len(r.errorCodes))
	for i, c := range r.errorCodes {
		codes[i] = string(c)
	}
	return map[string]any{
		"success":     r.success,
		"error-codes": codes,
	}
}

type wireResponseJSON struct {
	Success     bool            `json:"success"`
	ErrorCodes  []string        `json:"error-codes"`
	ChallengeTS string          `json:"challenge_ts,omitempty"`
	Hostname    string          `json:"hostname,omitempty"`
	Action      string          `json:"action,omitempty"`
	CData       string          `json:"cdata,omitempty"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
}

// MarshalJSON encodes r in Cloudflare's siteverify JSON format. When optional
// metadata fields are unset, the output matches PHP's SiteverifyResponse::toArray()
// (`{"success":...,"error-codes":[...]}`).
func (r Response) MarshalJSON() ([]byte, error) {
	codes := make([]string, len(r.errorCodes))
	for i, c := range r.errorCodes {
		codes[i] = string(c)
	}
	out := wireResponseJSON{
		Success:    r.success,
		ErrorCodes: codes,
		Hostname:   r.hostname,
		Action:     r.action,
		CData:      r.cdata,
		Metadata:   bytes.Clone(r.metadata),
	}
	if !r.challengeTS.IsZero() {
		out.ChallengeTS = r.challengeTS.UTC().Format(time.RFC3339Nano)
	}
	return json.Marshal(out)
}

// String implements fmt.Stringer without exposing raw cdata, metadata, or
// unknown error code strings.
func (r Response) String() string {
	return fmt.Sprintf("turnstile.Response{success:%t, error_codes:%d}", r.success, len(r.errorCodes))
}

// GoString implements fmt.GoStringer without exposing raw cdata or metadata.
func (r Response) GoString() string {
	return r.String()
}

// Format implements fmt.Formatter so %+v and %#v cannot dump raw cdata or
// metadata into logs.
func (r Response) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(r.String()))
}

// LogValue implements slog.LogValuer without logging raw cdata or metadata.
func (r Response) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Bool("success", r.success),
		slog.Int("error_codes", len(r.errorCodes)),
	)
}

// Expectations configures post-verification claim checks enforced against a
// successful Cloudflare Turnstile response. Every field is optional: an empty
// list or string checks nothing.
type Expectations struct {
	// Hostnames is an ASCII case-insensitive allowlist of expected response
	// hostnames. When non-empty, Response.Hostname() must be non-empty and match
	// one entry. Normalize entries with [NormalizeHostnames].
	Hostnames []string
	// Action is an exact expected response action. When non-empty,
	// Response.Action() must equal Action.
	Action string
	// CData is an exact expected response cdata payload. When non-empty,
	// Response.CData() must equal CData.
	CData string
}

// CheckExpectations verifies that resp succeeded and satisfies every configured
// expectation in expect.
//
// If resp.Success() is false, CheckExpectations fails closed with [*VerifyError]
// wrapping [ErrRejected]. If any configured hostname, action, or cdata check
// fails (including when the claim is missing from resp), it returns a
// [*VerifyError] wrapping [ErrMismatch] with [ResponseMismatch], omitting raw
// cdata values from the error message.
func CheckExpectations(resp Response, expect Expectations) error {
	if !resp.Success() {
		codes := resp.ErrorCodes()
		if len(codes) == 0 {
			codes = []ErrorCode{Unexpected}
		}
		return newVerifyError(ErrRejected, nil, "", codes...)
	}

	if len(expect.Hostnames) > 0 {
		if resp.hostname == "" || !matchesHostname(resp.hostname, expect.Hostnames) {
			return newVerifyError(ErrMismatch, nil, "hostname", ResponseMismatch)
		}
	}
	if expect.Action != "" && resp.action != expect.Action {
		return newVerifyError(ErrMismatch, nil, "action", ResponseMismatch)
	}
	if expect.CData != "" && resp.cdata != expect.CData {
		return newVerifyError(ErrMismatch, nil, "cdata", ResponseMismatch)
	}
	return nil
}

// matchesHostname reports whether actual equals one of allowed, comparing
// ASCII letters case-insensitively and every other byte exactly, so a look-alike
// character outside ASCII never matches.
func matchesHostname(actual string, allowed []string) bool {
	for _, h := range allowed {
		if h != "" && asciiEqualFold(actual, h) {
			return true
		}
	}
	return false
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
