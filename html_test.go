package turnstile_test

import (
	"errors"
	"testing"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

const testSiteKey = "1x00000000000000000000AA"

func TestWidgetRenderingAndAllowlist(t *testing.T) {
	t.Parallel()

	html, err := turnstile.Widget(testSiteKey)
	if err != nil {
		t.Fatalf("Widget: %v", err)
	}
	want := `<div data-sitekey="1x00000000000000000000AA" class="cf-turnstile"></div>`
	if string(html) != want {
		t.Errorf("Widget() = %q, want %q", html, want)
	}

	// Class merging and documented Turnstile data-* attributes.
	html, err = turnstile.Widget(
		testSiteKey,
		turnstile.Attr{Name: "class", Value: "mt-4 mb-2"},
		turnstile.Attr{Name: "data-action", Value: "login"},
		turnstile.Attr{Name: "data-cdata", Value: `a"b<c&d'e`},
		turnstile.Attr{Name: "data-theme", Value: "dark"},
		turnstile.Attr{Name: "data-callback", Value: "onTurnstileSuccess"},
		turnstile.Attr{Name: "data-expired-callback", Value: "_expired1"},
		turnstile.Attr{Name: "data-error-callback", Value: "onError"},
		turnstile.Attr{Name: "data-tabindex", Value: "1"},
		turnstile.Attr{Name: "id", Value: "login_widget"},
		turnstile.Attr{Name: "aria-label", Value: "Human verification"},
	)
	if err != nil {
		t.Fatalf("Widget with attrs: %v", err)
	}
	wantRich := `<div data-sitekey="1x00000000000000000000AA" class="cf-turnstile mt-4 mb-2" data-action="login" data-cdata="a&#34;b&lt;c&amp;d&#39;e" data-theme="dark" data-callback="onTurnstileSuccess" data-expired-callback="_expired1" data-error-callback="onError" data-tabindex="1" id="login_widget" aria-label="Human verification"></div>`
	if string(html) != wantRich {
		t.Errorf("Widget rich =\n%s\nwant:\n%s", html, wantRich)
	}

	// Empty site key fails loudly.
	if _, err := turnstile.Widget(""); !errors.Is(err, turnstile.ErrMissingSiteKey) {
		t.Errorf("empty site key: got %v, want ErrMissingSiteKey", err)
	}

	// Disallowed, reserved, duplicate, and invalid callback attributes are rejected.
	rejected := [][]turnstile.Attr{
		{{Name: "data-sitekey", Value: "evil"}},
		{{Name: "DATA-SITEKEY", Value: "evil"}},
		{{Name: "onclick", Value: "alert(1)"}},
		{{Name: "ONLOAD", Value: "alert(1)"}},
		{{Name: "style", Value: "color:red"}},
		{{Name: "wire:model", Value: "token"}},
		{{Name: "src", Value: "https://evil.example"}},
		{{Name: "href", Value: "javascript:alert(1)"}},
		{{Name: "data-theme", Value: "dark"}, {Name: "DATA-THEME", Value: "light"}},
		{{Name: "data-callback", Value: "bad-hyphen"}},
		{{Name: "data-callback", Value: "1startsWithDigit"}},
		{{Name: "data-callback", Value: "trailing\n"}},
		{{Name: "data-expired-callback", Value: "bad space"}},
		{{Name: "data-error-callback", Value: ""}},
		{{Name: "aria-", Value: "empty"}},
		{{Name: "data-", Value: "empty"}},
		{{Name: "data-é", Value: "non-ascii"}},
		{{Name: "class", Value: "a"}, {Name: "CLASS", Value: "b"}},
		{{Name: "id", Value: "invalid id"}},
		{{Name: "id", Value: "invalid-id"}},
		{{Name: "id", Value: "1abc"}},
		{{Name: "id", Value: ""}},
		{{Name: "id", Value: "custom_id\n"}},
		{{Name: "nonce", Value: "only-scripts"}},
		{{Name: "data-response-field-name", Value: "challenge"}, {Name: "onclick", Value: "alert(1)"}},
		{{Name: "data-response-field-name", Value: "challenge"}, {Name: "DATA-RESPONSE-FIELD-NAME", Value: "other"}},
	}
	for _, attrs := range rejected {
		if got, err := turnstile.Widget(testSiteKey, attrs...); !errors.Is(err, turnstile.ErrInvalidAttr) {
			t.Errorf("Widget(%v) = %q, %v; want ErrInvalidAttr", attrs, got, err)
		}
	}
}

func TestWidgetResponseFieldNameEscapesValue(t *testing.T) {
	t.Parallel()

	got, err := turnstile.Widget(testSiteKey, turnstile.Attr{
		Name: "data-response-field-name", Value: `challenge" onclick="alert(1)<&`,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `<div data-sitekey="1x00000000000000000000AA" class="cf-turnstile" data-response-field-name="challenge&#34; onclick=&#34;alert(1)&lt;&amp;"></div>`
	if string(got) != want {
		t.Errorf("Widget() = %q, want %q", got, want)
	}
}

// TestWidgetIDValidation checks the id prop: it must be a JavaScript identifier
// (PHP's rule, without the final newline PCRE's $ lets through) and is rendered
// as the id attribute.
func TestWidgetIDValidation(t *testing.T) {
	t.Parallel()

	for _, id := range []string{"custom_id", "_", "_x1", "A", "a1_B2"} {
		html, err := turnstile.Widget(testSiteKey, turnstile.Attr{Name: "id", Value: id})
		if err != nil {
			t.Fatalf("Widget id=%q: %v", id, err)
		}
		want := `<div data-sitekey="1x00000000000000000000AA" class="cf-turnstile" id="` + id + `"></div>`
		if string(html) != want {
			t.Errorf("Widget id=%q = %q, want %q", id, html, want)
		}
	}
	for _, id := range []string{"invalid id", "invalid-id", "1abc", "", "custom_id\n", "a.b", "é", "a b"} {
		if _, err := turnstile.Widget(testSiteKey, turnstile.Attr{Name: "id", Value: id}); !errors.Is(err, turnstile.ErrInvalidAttr) {
			t.Errorf("Widget id=%q: error = %v, want ErrInvalidAttr", id, err)
		}
	}
}

func TestScriptRenderingAndAllowlist(t *testing.T) {
	t.Parallel()

	html, err := turnstile.Script()
	if err != nil {
		t.Fatalf("Script: %v", err)
	}
	want := `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>`
	if string(html) != want {
		t.Errorf("Script() = %q, want %q", html, want)
	}

	html, err = turnstile.Script(
		turnstile.Attr{Name: "nonce", Value: `n"1<2`},
		turnstile.Attr{Name: "crossorigin", Value: "anonymous"},
		turnstile.Attr{Name: "data-cfasync", Value: "false"},
	)
	if err != nil {
		t.Fatalf("Script with attrs: %v", err)
	}
	wantAttrs := `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer nonce="n&#34;1&lt;2" crossorigin="anonymous" data-cfasync="false"></script>`
	if string(html) != wantAttrs {
		t.Errorf("Script attrs = %q, want %q", html, wantAttrs)
	}

	html, err = turnstile.Script(turnstile.Attr{Name: "ID", Value: "ts_script"})
	if err != nil {
		t.Fatalf("Script with an id: %v", err)
	}
	wantID := `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer id="ts_script"></script>`
	if string(html) != wantID {
		t.Errorf("Script id = %q, want %q", html, wantID)
	}

	html, err = turnstile.ScriptWithOptions(turnstile.ScriptOptions{
		ExplicitRender: true,
		Onload:         "onloadTurnstileCallback",
	}, turnstile.Attr{Name: "nonce", Value: "abc"})
	if err != nil {
		t.Fatalf("ScriptWithOptions: %v", err)
	}
	wantOpts := `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=onloadTurnstileCallback&amp;render=explicit" async defer nonce="abc"></script>`
	if string(html) != wantOpts {
		t.Errorf("ScriptWithOptions = %q, want %q", html, wantOpts)
	}

	if _, err := turnstile.ScriptWithOptions(turnstile.ScriptOptions{Onload: "bad\n"}); !errors.Is(err, turnstile.ErrInvalidAttr) {
		t.Errorf("invalid onload: got %v", err)
	}

	rejected := [][]turnstile.Attr{
		{{Name: "src", Value: "https://evil.example/api.js"}},
		{{Name: "SRC", Value: "https://evil.example/api.js"}},
		{{Name: "async", Value: "async"}},
		{{Name: "DEFER", Value: "defer"}},
		{{Name: "onload", Value: "alert(1)"}},
		{{Name: "onerror", Value: "alert(1)"}},
		{{Name: "style", Value: "display:none"}},
		{{Name: "nonce", Value: "a"}, {Name: "NONCE", Value: "b"}},
		{{Name: "id", Value: "bad id"}},
		{{Name: "id", Value: "1abc"}},
	}
	for _, attrs := range rejected {
		if got, err := turnstile.Script(attrs...); !errors.Is(err, turnstile.ErrInvalidAttr) {
			t.Errorf("Script(%v) = %q, %v; want ErrInvalidAttr", attrs, got, err)
		}
	}
}
