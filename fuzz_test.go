package turnstile

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"math/big"
	"net/http"
	"strconv"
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
			assertAcceptedReply(t, body)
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
		// A token is acceptable exactly when it is 1 to 2048 bytes of printable
		// ASCII without spaces.
		printable := len(token) > 0 && len(token) <= MaxTokenLen
		for i := range len(token) {
			if token[i] < 0x21 || token[i] > 0x7E {
				printable = false
			}
		}
		if (err == nil) != printable {
			t.Fatalf("ValidateToken(%q) error = %v, acceptable = %t", token, err, printable)
		}
		if err != nil && (!errors.Is(err, ErrInvalidToken) || len(Codes(err)) == 0) {
			t.Fatalf("ValidateToken(%q) error = %v, want ErrInvalidToken with codes", token, err)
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
		trimmed := strings.TrimSpace(header)
		if !ok {
			// A clean delta-seconds value or HTTP-date is never rejected.
			_, dateErr := http.ParseTime(trimmed)
			if allDigits(trimmed) || dateErr == nil {
				t.Fatalf("parseRetryAfter(%q) rejected", header)
			}
			return
		}
		if d < 0 {
			t.Fatalf("parseRetryAfter(%q) returned negative duration %v", header, d)
		}
		// Independent oracle with math/big: delta-seconds either fit in a
		// duration or clamp to MaxInt64; an HTTP-date is measured from now.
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
		verifySingleHTMLTag(t, string(out), "div", siteKey)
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
		verifySingleHTMLTag(t, string(out), "script", "")
	})
}

// assertAcceptedReply checks a reply the port accepted with a second JSON
// implementation, encoding/json: the types ParseResponse requires must be
// there for any reader to see.
func assertAcceptedReply(t *testing.T, body []byte) {
	t.Helper()
	var reply map[string]json.RawMessage
	if err := json.Unmarshal(body, &reply); err != nil {
		t.Fatalf("encoding/json rejected an accepted body: %v", err)
	}
	var success bool
	if err := json.Unmarshal(reply["success"], &success); err != nil || !success {
		t.Fatalf("accepted a body whose success is not the boolean true: %s", reply["success"])
	}
	if raw, ok := reply["error-codes"]; ok {
		// Left out is fine; null is not, and neither is any code on a success.
		var codes []string
		if string(raw) == "null" || json.Unmarshal(raw, &codes) != nil || len(codes) != 0 {
			t.Fatalf("accepted a body with error-codes %s", raw)
		}
	}
	for _, field := range []string{"challenge_ts", "hostname", "action", "cdata"} {
		raw, ok := reply[field]
		if !ok || string(raw) == "null" {
			continue
		}
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			t.Fatalf("accepted a body with %s %s", field, raw)
		}
		if field == "challenge_ts" && text != "" {
			if _, err := time.Parse(time.RFC3339Nano, text); err != nil || !offsetWithinRFC3339(text) {
				t.Fatalf("accepted a body with challenge_ts %s", raw)
			}
		}
	}
	if raw, ok := reply["metadata"]; ok && string(raw) != "null" && raw[0] != '{' {
		t.Fatalf("accepted a body with metadata %s", raw)
	}
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		letter := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
		if !letter && (i == 0 || b < '0' || b > '9') {
			return false
		}
	}
	return true
}

// isDataName reports whether name is data- followed by lowercase letters,
// digits and hyphens.
func isDataName(name string) bool {
	rest, ok := strings.CutPrefix(name, "data-")
	if !ok || rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		b := rest[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-') {
			return false
		}
	}
	return true
}

// isAriaName reports whether name is aria- followed by lowercase letters and
// hyphens, with at least one letter.
func isAriaName(name string) bool {
	rest, ok := strings.CutPrefix(name, "aria-")
	if !ok || rest == "" {
		return false
	}
	letters := false
	for i := 0; i < len(rest); i++ {
		b := rest[i]
		if b >= 'a' && b <= 'z' {
			letters = true
		} else if b != '-' {
			return false
		}
	}
	return letters
}

// offsetWithinRFC3339 reports whether an RFC 3339 date-time ends with Z, or
// with an offset of at most 23 hours and 59 minutes.
func offsetWithinRFC3339(s string) bool {
	if strings.HasSuffix(s, "Z") {
		return true
	}
	if len(s) < 6 {
		return false
	}
	offset := s[len(s)-6:]
	if (offset[0] != '+' && offset[0] != '-') || offset[3] != ':' {
		return false
	}
	hour, err := strconv.Atoi(offset[1:3])
	if err != nil || hour > 23 {
		return false
	}
	minute, err := strconv.Atoi(offset[4:6])
	return err == nil && minute <= 59
}

// scanSingleHTMLTag is an independent scanner for the one element a renderer
// emits. It checks the tag envelope, the quoting and escaping of every value,
// that names are unique and lowercase, that only a script's async and defer
// come without a value, that nothing outside the allowlist is rendered, and
// what each element fixes: the script origin, or the site key and the
// cf-turnstile class.
func scanSingleHTMLTag(raw, tag, siteKey string) error {
	openPrefix := "<" + tag + " "
	closeSuffix := "></" + tag + ">"
	if !strings.HasPrefix(raw, openPrefix) || !strings.HasSuffix(raw, closeSuffix) {
		return fmt.Errorf("unexpected tag envelope: %q", raw)
	}
	inner := raw[len(openPrefix) : len(raw)-len(closeSuffix)]
	attrs := map[string]string{}
	bare := map[string]bool{}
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
				return fmt.Errorf("invalid char %q in rendered attr name in %q", b, raw)
			}
			i++
		}
		name := inner[nameStart:i]
		if name == "" {
			return fmt.Errorf("empty attr in %q", raw)
		}
		if _, dup := attrs[name]; dup {
			return fmt.Errorf("duplicate attr %q in %q", name, raw)
		}
		if strings.HasPrefix(name, "on") {
			return fmt.Errorf("event handler attr %q in %q", name, raw)
		}
		if i < len(inner) && inner[i] == '=' {
			i++
			if i >= len(inner) || inner[i] != '"' {
				return fmt.Errorf("unquoted attr %q in %q", name, raw)
			}
			i++
			valStart := i
			for i < len(inner) && inner[i] != '"' {
				if inner[i] == '<' || inner[i] == '>' {
					return fmt.Errorf("unescaped %q inside attr %q in %q", inner[i], name, raw)
				}
				i++
			}
			if i >= len(inner) || inner[i] != '"' {
				return fmt.Errorf("unterminated attr %q in %q", name, raw)
			}
			value := inner[valStart:i]
			i++
			// Every special character is escaped, and nothing else changes.
			if html.EscapeString(html.UnescapeString(value)) != value {
				return fmt.Errorf("attr %q is not escaped the same way twice: %q in %q", name, value, raw)
			}
			attrs[name] = html.UnescapeString(value)
		} else {
			bare[name] = true
			attrs[name] = ""
		}
	}

	fixed := map[string]bool{"id": true, "data-sitekey": true, "class": true, "dir": true, "lang": true, "title": true, "role": true, "tabindex": true}
	if tag == "script" {
		fixed = map[string]bool{"id": true, "src": true, "nonce": true, "crossorigin": true, "integrity": true, "referrerpolicy": true}
	}
	for name, value := range attrs {
		// Only a script's async and defer are rendered without a value.
		if bare[name] {
			if tag != "script" || (name != "async" && name != "defer") {
				return fmt.Errorf("attribute %q without a value in %q", name, raw)
			}
			continue
		}
		switch {
		case fixed[name]:
		case isDataName(name):
		case tag == "div" && isAriaName(name):
		default:
			return fmt.Errorf("attribute %q is not allowed on a %s: %q", name, tag, raw)
		}
		if name == "id" && !isIdentifier(value) {
			return fmt.Errorf("id %q is not an identifier in %q", value, raw)
		}
	}
	const turnstileScript = "https://challenges.cloudflare.com/turnstile/v0/api.js"
	if tag == "script" {
		src := attrs["src"]
		if !bare["async"] || !bare["defer"] || bare["src"] ||
			!strings.HasPrefix(src, turnstileScript) || (len(src) > len(turnstileScript) && src[len(turnstileScript)] != '?') {
			return fmt.Errorf("not the Turnstile script with bare async and defer: %q", raw)
		}
	} else if attrs["data-sitekey"] != siteKey || !strings.Contains(attrs["class"], "cf-turnstile") {
		return fmt.Errorf("widget without its site key or its class: %q", raw)
	}
	return nil
}

// verifySingleHTMLTag fails the test when scanSingleHTMLTag refuses raw.
func verifySingleHTMLTag(t *testing.T, raw, tag, siteKey string) {
	t.Helper()
	if err := scanSingleHTMLTag(raw, tag, siteKey); err != nil {
		t.Fatal(err)
	}
}

// TestHTMLFuzzOracle checks the scanner the HTML fuzz targets rely on against
// markup it must refuse. The renderers cannot produce any of it, so the fuzz
// targets themselves never come across it.
func TestHTMLFuzzOracle(t *testing.T) {
	t.Parallel()

	script := `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer nonce="n"></script>`
	widget := `<div data-sitekey="k" class="cf-turnstile"></div>`
	if err := scanSingleHTMLTag(script, "script", ""); err != nil {
		t.Fatalf("the scanner refuses a well-formed script tag: %v", err)
	}
	annotated := strings.Replace(widget, `></div>`, ` aria-label="x" data-theme="dark"></div>`, 1)
	if err := scanSingleHTMLTag(annotated, "div", "k"); err != nil {
		t.Fatalf("the scanner refuses an aria and a data attribute: %v", err)
	}
	if err := scanSingleHTMLTag(widget, "div", "k"); err != nil {
		t.Fatalf("the scanner refuses a well-formed widget: %v", err)
	}

	with := func(base, old, new string) string { return strings.Replace(base, old, new, 1) }
	for _, tc := range []struct{ name, tag, raw string }{
		{"bare title on a script", "script", with(script, ` nonce="n"`, " title")},
		{"bare defer on a widget", "div", with(widget, ` class="cf-turnstile"`, " defer")},
		{"event handler", "div", with(widget, `></div>`, ` onclick="x"></div>`)},
		{"attribute outside the allowlist", "div", with(widget, `></div>`, ` style="x"></div>`)},
		{"widget attribute on a script", "script", with(script, ` nonce="n"`, ` class="x"`)},
		{"script attribute on a widget", "div", with(widget, `></div>`, ` crossorigin="a"></div>`)},
		{"another script origin", "script", with(script, "challenges.cloudflare.com", "evil.example")},
		{"origin followed by a path", "script", with(script, "api.js", "api.js/evil")},
		{"origin with a longer host", "script", with(script, "api.js", "api.js.evil")},
		{"duplicate attribute", "div", with(widget, `></div>`, ` id="a" id="b"></div>`)},
		{"id that is not an identifier", "div", with(widget, `></div>`, ` id="a b"></div>`)},
		{"value with a raw quote", "div", with(widget, `></div>`, ` title="a"b"></div>`)},
		{"value that escapes differently", "div", with(widget, `></div>`, ` title="&amp;"&#34;></div>`)},
		{"uppercase attribute name", "div", with(widget, `></div>`, ` TITLE="a"></div>`)},
		{"another site key", "div", with(widget, `data-sitekey="k"`, `data-sitekey="other"`)},
		{"widget without its class", "div", with(widget, ` class="cf-turnstile"`, "")},
		{"script with a valued async", "script", with(script, " async ", ` async="async" `)},
		{"script without defer", "script", with(script, " defer", "")},
		{"aria attribute with a digit", "div", with(widget, `></div>`, ` aria-1="x"></div>`)},
		{"aria attribute without a name", "div", with(widget, `></div>`, ` aria-="x"></div>`)},
		{"data attribute without a name", "div", with(widget, `></div>`, ` data-="x"></div>`)},
		{"data attribute with an uppercase letter", "div", with(widget, `></div>`, ` data-A="x"></div>`)},
		{"text after the element", "div", widget + "x"},
	} {
		if err := scanSingleHTMLTag(tc.raw, tc.tag, "k"); err == nil {
			t.Errorf("%s: the scanner accepts %q", tc.name, tc.raw)
		}
	}
}
