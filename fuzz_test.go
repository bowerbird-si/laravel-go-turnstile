package turnstile

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"html"
	"io"
	"math"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func FuzzParseResponse(f *testing.F) {
	f.Add(http.StatusOK, []byte(`{"success":true,"error-codes":[]}`))
	f.Add(http.StatusOK, []byte(`{"success":true,"challenge_ts":"2026-12-04T00:00:00Z","hostname":"example.com","action":"login","cdata":"c","metadata":{"ephemeral_id":"x:1"}}`))
	f.Add(http.StatusOK, []byte(`{"success":false,"error-codes":["invalid-input-response"]}`))
	f.Add(http.StatusOK, []byte(`{"success":false,"error-codes":[]}`))
	f.Add(http.StatusOK, []byte(`{"success":false,"success":true}`))
	f.Add(http.StatusOK, []byte(`{"\u0073uccess":false,"success":true}`))
	f.Add(http.StatusOK, []byte(`{"Success":true,"error-codes":[]}`))
	f.Add(http.StatusOK, []byte(`{"success":true,"error-codes":["bad-request"]}`))
	f.Add(http.StatusOK, []byte(`{"success":true}{"extra":1}`))
	f.Add(http.StatusInternalServerError, []byte(`{"success":true,"error-codes":[]}`))

	f.Fuzz(func(t *testing.T, status int, body []byte) {
		resp, err := ParseResponse(status, body)
		if err == nil {
			if status != http.StatusOK {
				t.Fatalf("succeeded on non-200 status %d", status)
			}
			if !resp.Success() {
				t.Fatal("err == nil but resp.Success() == false")
			}
			if len(resp.ErrorCodes()) != 0 {
				t.Fatalf("err == nil with non-empty error codes: %v", resp.ErrorCodes())
			}
			if len(body) == 0 || len(body) > MaxResponseBytes || !utf8.Valid(body) {
				t.Fatalf("succeeded on invalid/oversized body len=%d", len(body))
			}
			// Independent oracle: RFC 7493 single JSON object with no trailing data.
			dec := jsontext.NewDecoder(bytes.NewReader(body))
			val, decErr := dec.ReadValue()
			if decErr != nil || val.Kind() != '{' {
				t.Fatalf("independent jsontext rejected accepted body: %v", decErr)
			}
			if _, tailErr := dec.ReadToken(); tailErr != io.EOF {
				t.Fatalf("accepted body with trailing data: %v", tailErr)
			}
		} else {
			if resp.Success() {
				t.Fatalf("err != nil (%v) but resp.Success() == true", err)
			}
			if len(Codes(err)) == 0 {
				t.Fatalf("err != nil (%v) produced empty Codes", err)
			}
		}
	})
}

func FuzzValidateToken(f *testing.F) {
	f.Add("")
	f.Add(DummyToken)
	f.Add(" " + DummyToken)
	f.Add(DummyToken + "\n")
	f.Add(strings.Repeat("a", MaxTokenLen))
	f.Add(strings.Repeat("a", MaxTokenLen+1))
	f.Add("bad\xffutf8")

	f.Fuzz(func(t *testing.T, token string) {
		err := ValidateToken(token)
		if err == nil {
			if len(token) == 0 || len(token) > MaxTokenLen || !utf8.ValidString(token) {
				t.Fatalf("accepted invalid token len=%d", len(token))
			}
			for i := range len(token) {
				if token[i] < 0x21 || token[i] > 0x7E {
					t.Fatalf("accepted non-printable/whitespace byte 0x%02x", token[i])
				}
			}
		} else {
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("expected ErrInvalidToken, got %v", err)
			}
			if len(Codes(err)) == 0 {
				t.Fatal("expected non-empty error codes")
			}
		}
	})
}

func FuzzParseRetryAfter(f *testing.F) {
	f.Add("")
	f.Add("0")
	f.Add("120")
	f.Add("999999999999999999999999999999")
	f.Add("-5")
	f.Add("Fri, 04 Dec 2026 12:00:30 GMT")
	f.Add("Fri, 04 Dec 2026 11:59:00 GMT")
	f.Add("garbage")

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, header string) {
		d, ok := parseRetryAfter(header, now)
		if !ok {
			return
		}
		if d < 0 {
			t.Fatalf("parseRetryAfter(%q) returned negative duration %v", header, d)
		}
		// Independent oracle with math/big: delta-seconds either fit in a
		// duration or clamp to MaxInt64; an HTTP-date is measured from now.
		trimmed := strings.TrimSpace(header)
		switch {
		case isAllDigits(trimmed):
			want := time.Duration(math.MaxInt64)
			if n, valid := new(big.Int).SetString(trimmed, 10); valid && n.IsInt64() &&
				n.Int64() <= int64(math.MaxInt64/time.Second) {
				want = time.Duration(n.Int64()) * time.Second
			}
			if d != want {
				t.Fatalf("parseRetryAfter(%q) = %v, want %v", header, d, want)
			}
		case strings.Contains(trimmed, ","):
			if ts, err := http.ParseTime(trimmed); err == nil && d != max(ts.Sub(now), 0) {
				t.Fatalf("parseRetryAfter(%q) = %v, want %v", header, d, max(ts.Sub(now), 0))
			}
		}
	})
}

func FuzzWidget(f *testing.F) {
	f.Add("1x00000000000000000000AA", "data-theme", "dark", "class", "mt-4")
	f.Add("key\"<>&'", "data-cdata", `a"b<c&d'e`, "id", "widget_1")
	f.Add("1x00000000000000000000AA", "onclick", "alert(1)", "data-callback", "cb\n")

	f.Fuzz(func(t *testing.T, siteKey, n1, v1, n2, v2 string) {
		out, err := Widget(siteKey, Attr{Name: n1, Value: v1}, Attr{Name: n2, Value: v2})
		if err != nil {
			return
		}
		verifySingleHTMLTag(t, string(out), "div")
	})
}

func FuzzScript(f *testing.F) {
	f.Add(false, "", "nonce", "abc123", "crossorigin", "anonymous")
	f.Add(true, "onLoadCb", "data-cfasync", "false", "id", "ts_script")
	f.Add(false, "bad\n", "src", "https://evil.example", "onload", "alert(1)")

	f.Fuzz(func(t *testing.T, explicit bool, onload, n1, v1, n2, v2 string) {
		out, err := ScriptWithOptions(ScriptOptions{ExplicitRender: explicit, Onload: onload},
			Attr{Name: n1, Value: v1}, Attr{Name: n2, Value: v2})
		if err != nil {
			return
		}
		verifySingleHTMLTag(t, string(out), "script")
	})
}

// verifySingleHTMLTag is an independent stdlib tag/attribute scanner that
// validates balanced tags, unique valid attribute names, proper quoting, and
// disallowing unescaped '<', '>', or '"' inside attribute values.
func verifySingleHTMLTag(t *testing.T, raw, tag string) {
	t.Helper()
	openPrefix := "<" + tag + " "
	closeSuffix := "></" + tag + ">"
	if !strings.HasPrefix(raw, openPrefix) || !strings.HasSuffix(raw, closeSuffix) {
		t.Fatalf("unexpected tag envelope: %q", raw)
	}
	inner := raw[len(openPrefix) : len(raw)-len(closeSuffix)]
	seen := map[string]bool{}
	i := 0
	for i < len(inner) {
		for i < len(inner) && inner[i] == ' ' {
			i++
		}
		if i >= len(inner) {
			break
		}
		nameStart := i
		for i < len(inner) && inner[i] != '=' && inner[i] != ' ' {
			b := inner[i]
			if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-') {
				t.Fatalf("invalid char %q in rendered attr name in %q", b, raw)
			}
			i++
		}
		name := inner[nameStart:i]
		if name == "" || seen[name] {
			t.Fatalf("empty or duplicate attr %q in %q", name, raw)
		}
		if strings.HasPrefix(name, "on") {
			t.Fatalf("disallowed event handler attr %q in %q", name, raw)
		}
		seen[name] = true
		if i < len(inner) && inner[i] == '=' {
			i++
			if i >= len(inner) || inner[i] != '"' {
				t.Fatalf("unquoted attr %q in %q", name, raw)
			}
			i++
			valStart := i
			for i < len(inner) && inner[i] != '"' {
				if inner[i] == '<' || inner[i] == '>' {
					t.Fatalf("unescaped %q inside attr %q in %q", inner[i], name, raw)
				}
				i++
			}
			if i >= len(inner) || inner[i] != '"' {
				t.Fatalf("unterminated attr %q in %q", name, raw)
			}
			_ = html.UnescapeString(inner[valStart:i])
			i++
		} else if name != "async" && name != "defer" {
			t.Fatalf("unexpected boolean attr %q in %q", name, raw)
		}
	}
}
