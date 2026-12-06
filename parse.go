package turnstile

import (
	"bytes"
	"encoding/json/jsontext"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// rfc3339Timestamp is the shape of an RFC 3339 date-time: a date, T, a time,
// an optional fraction of digits behind a dot, and Z or an hour and minute
// offset.
var rfc3339Timestamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)

// validTimestampOffset reports whether s ends with Z, or with an offset whose
// hour is at most 23 and whose minute at most 59, as RFC 3339 requires. Go's
// parser accepts wider offsets.
func validTimestampOffset(s string) bool {
	if strings.HasSuffix(s, "Z") {
		return true
	}
	// rfc3339Timestamp has checked the shape: two digits, a colon, two digits.
	offset := s[len(s)-6:]
	hour, err := strconv.Atoi(offset[1:3])
	if err != nil || hour > 23 {
		return false
	}
	minute, err := strconv.Atoi(offset[4:6])
	return err == nil && minute <= 59
}

// ParseResponse strictly decodes a Cloudflare Turnstile siteverify HTTP response.
//
// It enforces:
//   - HTTP status 200 OK only (non-200 fails closed with ErrUnavailable / [InternalError]);
//   - body size at most MaxResponseBytes (64 KiB) and valid UTF-8;
//   - a single top-level RFC 7493 JSON object with no trailing tokens or garbage;
//   - rejection of duplicate JSON keys at all nesting levels (including escaped names);
//   - exact lowercase "success" boolean field (true or false);
//   - "error-codes", when present, a JSON array of non-empty strings (a success
//     with error codes fails closed; the field may be left out);
//   - optional fields that are absent, null, or of their type: challenge_ts an
//     RFC 3339 string whose offset is within ±23:59 (an empty string counts as
//     absent), hostname, action and cdata strings, and metadata a JSON object.
//
// On success:true, err is nil and Response.Success() is true. On success:false,
// Response.Success() is false and err wraps [ErrRejected] with non-empty codes
// (falling back to [Unexpected] when error-codes is empty or omitted).
//
// PHP equivalent: response decoding in Client::siteverify().
func ParseResponse(status int, body []byte) (Response, error) {
	failUnavailable := func() (Response, error) {
		return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, "", InternalError)
	}

	if status != http.StatusOK {
		return failUnavailable()
	}
	if len(body) == 0 || len(body) > MaxResponseBytes || !utf8.Valid(body) {
		return failUnavailable()
	}

	dec := jsontext.NewDecoder(bytes.NewReader(body))

	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return failUnavailable()
	}

	var (
		hasSuccess  bool
		successVal  bool
		errorCodes  []ErrorCode
		challengeTS time.Time
		hostname    string
		action      string
		cdata       string
		metadata    []byte
	)

	for {
		tok, err = dec.ReadToken()
		if err != nil {
			return failUnavailable()
		}
		if tok.Kind() == '}' {
			break
		}
		if tok.Kind() != '"' {
			return failUnavailable()
		}
		key := tok.String()

		switch key {
		case "success":
			valTok, err := dec.ReadToken()
			if err != nil {
				return failUnavailable()
			}
			switch valTok.Kind() {
			case 't':
				hasSuccess = true
				successVal = true
			case 'f':
				hasSuccess = true
				successVal = false
			default:
				return failUnavailable()
			}

		case "error-codes":
			codes, ok := readErrorCodesArray(dec)
			if !ok {
				return failUnavailable()
			}
			errorCodes = codes

		case "challenge_ts":
			s, isNull, ok := readOptionalString(dec)
			if !ok {
				return failUnavailable()
			}
			if !isNull && s != "" {
				// RFC 3339 only: any other spelling Go's parser accepts, such
				// as a comma before the fraction, is not trusted.
				if !rfc3339Timestamp.MatchString(s) {
					return failUnavailable()
				}
				if !validTimestampOffset(s) {
					return failUnavailable()
				}
				parsed, err := time.Parse(time.RFC3339Nano, s)
				if err != nil {
					return failUnavailable()
				}
				challengeTS = parsed.UTC()
			}

		case "hostname":
			s, _, ok := readOptionalString(dec)
			if !ok {
				return failUnavailable()
			}
			hostname = s

		case "action":
			s, _, ok := readOptionalString(dec)
			if !ok {
				return failUnavailable()
			}
			action = s

		case "cdata":
			s, _, ok := readOptionalString(dec)
			if !ok {
				return failUnavailable()
			}
			cdata = s

		case "metadata":
			kind := dec.PeekKind()
			if kind == 'n' {
				if _, err := dec.ReadToken(); err != nil {
					return failUnavailable()
				}
				continue
			}
			if kind != '{' {
				return failUnavailable()
			}
			raw, err := dec.ReadValue()
			if err != nil {
				return failUnavailable()
			}
			// Clone immediately because ReadValue's buffer aliases Decoder state.
			metadata = bytes.Clone(raw)

		default:
			// SkipValue still validates RFC 7493 syntax and nested duplicate keys.
			if err := dec.SkipValue(); err != nil {
				return failUnavailable()
			}
		}
	}

	// Enforce strict EOF with no trailing JSON value or garbage bytes.
	if _, err := dec.ReadToken(); err != io.EOF {
		return failUnavailable()
	}

	if !hasSuccess {
		return failUnavailable()
	}

	if successVal {
		if len(errorCodes) > 0 {
			return failUnavailable()
		}
		return Response{
			success:     true,
			challengeTS: challengeTS,
			hostname:    hostname,
			action:      action,
			cdata:       cdata,
			metadata:    metadata,
		}, nil
	}

	codesForErr := errorCodes
	if len(codesForErr) == 0 {
		codesForErr = []ErrorCode{Unexpected}
	}
	resp := Response{
		success:     false,
		errorCodes:  errorCodes,
		challengeTS: challengeTS,
		hostname:    hostname,
		action:      action,
		cdata:       cdata,
		metadata:    metadata,
	}
	return resp, newVerifyError(ErrRejected, nil, "", codesForErr...)
}

func readErrorCodesArray(dec *jsontext.Decoder) ([]ErrorCode, bool) {
	openTok, err := dec.ReadToken()
	if err != nil || openTok.Kind() != '[' {
		return nil, false
	}
	var codes []ErrorCode
	for {
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, false
		}
		if tok.Kind() == ']' {
			return codes, true
		}
		if tok.Kind() != '"' {
			return nil, false
		}
		s := tok.String()
		if s == "" {
			return nil, false
		}
		codes = append(codes, ErrorCode(s))
	}
}

func readOptionalString(dec *jsontext.Decoder) (string, bool, bool) {
	tok, err := dec.ReadToken()
	if err != nil {
		return "", false, false
	}
	if tok.Kind() == 'n' {
		return "", true, true
	}
	if tok.Kind() != '"' {
		return "", false, false
	}
	return tok.String(), false, true
}
