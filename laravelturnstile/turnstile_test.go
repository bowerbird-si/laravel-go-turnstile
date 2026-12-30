package laravelturnstile_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/vite"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	"github.com/bowerbird-si/laravel-go-turnstile"
	"github.com/bowerbird-si/laravel-go-turnstile/laravelturnstile"
	"github.com/bowerbird-si/laravel-go-turnstile/turnstiletest"
)

const (
	testSiteKey   = "1x00000000000000000000AA"
	testSecret    = "1x0000000000000000000000000000000AA"
	tokenField    = "cf-turnstile-response"
	msgMissing    = "The response parameter was not passed."
	msgInvalid    = "The response parameter is invalid or has expired."
	msgDuplicate  = "The response parameter has already been validated before."
	msgMalformed  = "The request was rejected because it was malformed."
	msgInternal   = "An internal error happened while validating the response."
	msgUnexpected = "An unexpected error occurred."
	msgSecretGone = "The secret parameter was not passed."
)

// ContactForm is a contact form with a Turnstile token.
type ContactForm struct {
	Message   string `json:"message"`
	Turnstile string `json:"cf-turnstile-response"`
}

func (f *ContactForm) Rules() validation.Rules {
	return validation.For(f, f.fieldsWith(laravelturnstile.Rule())...)
}

// fieldsWith validates the form with tokenRule on the token field.
func (f *ContactForm) fieldsWith(tokenRule laravelturnstile.ValidationRule) []validation.FieldRules {
	return []validation.FieldRules{
		rule.Field(&f.Message, rule.Required),
		rule.Field(&f.Turnstile, tokenRule),
	}
}

// AnyForm accepts any JSON type for the token, so the rule sees non-strings.
type AnyForm struct {
	Turnstile any `json:"cf-turnstile-response"`
}

func (f *AnyForm) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.Turnstile, laravelturnstile.Rule()))
}

const contactView = `<form method="post" action="/contact">
<input name="message" value="{{old "message"}}">
{{ turnstileWidget "data-action" "contact" "class" "mt-4" }}
{{ turnstileScripts }}
{{ turnstileScripts "Nonce" "given-nonce" }}
site key: {{ turnstileSiteKey }}
</form>`

// appOptions configures newApp.
type appOptions struct {
	pkg laravel.Package
	env map[string]string
	// nonce is the CSP nonce middleware attaches to every request.
	nonce string
	// rule replaces the default rule on the API form when set.
	rule *laravelturnstile.ValidationRule
}

func newApp(t *testing.T, opts appOptions) *laraveltest.Client {
	t.Helper()
	options := laravel.Options{
		Packages: []laravel.Package{opts.pkg},
		Views:    fstest.MapFS{"contact.html": &fstest.MapFile{Data: []byte(contactView)}},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/contact", func(r *web.Request) *web.Response {
					return web.View("contact", nil)
				})
				route.Post("/contact", func(r *web.Request) *web.Response {
					if _, err := r.Validate[ContactForm](); err != nil {
						return web.Fail(err)
					}
					return web.Text("sent")
				})
			},
			API: func(route *routing.Router, _ *config.Config) {
				route.Post("/contact", func(r *web.Request) *web.Response {
					var (
						f   ContactForm
						err error
					)
					if opts.rule != nil {
						err = r.ValidateInto(&f, f.fieldsWith(*opts.rule)...)
					} else {
						_, err = r.Validate[ContactForm]()
					}
					if err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				})
				route.Post("/any", func(r *web.Request) *web.Response {
					if _, err := r.Validate[AnyForm](); err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				})
			},
		},
	}
	if opts.nonce != "" {
		nonce := opts.nonce
		options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
			m.Global.Append(web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
				return next(r.WithContext(vite.WithCSPNonce(r.Context(), nonce)))
			}))
		}
	}
	env := map[string]string{"TURNSTILE_SITE_KEY": testSiteKey}
	for k, v := range opts.env {
		env[k] = v
	}
	return laraveltest.New(t, options, laraveltest.Env(env))
}

// withFake returns a package that verifies with fake.
func withFake(fake *turnstiletest.Fake, configure ...func(cfg *laravelturnstile.Config)) *laravelturnstile.Package {
	return laravelturnstile.New(append([]func(cfg *laravelturnstile.Config){
		func(cfg *laravelturnstile.Config) { cfg.Verifier = fake },
	}, configure...)...)
}

// withServer returns a package whose client talks to srv.
func withServer(srv *httptest.Server, configure ...func(cfg *laravelturnstile.Config)) *laravelturnstile.Package {
	return laravelturnstile.New(append([]func(cfg *laravelturnstile.Config){
		func(cfg *laravelturnstile.Config) {
			cfg.SecretKey = turnstile.NewSecret(testSecret)
			cfg.Endpoint = srv.URL
			cfg.HTTPClient = srv.Client()
		},
	}, configure...)...)
}

func form(message, token string) url.Values {
	return url.Values{"message": {message}, tokenField: {token}}
}

func jsonForm(token any) map[string]any {
	return map[string]any{"message": "hello", tokenField: token}
}

// errorMessages returns the validation messages of the token field in a 422 body.
func errorMessages(t *testing.T, res *webtest.Response, field string) []string {
	t.Helper()
	var body struct {
		Errors map[string][]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(res.Body), &body); err != nil {
		t.Fatalf("decode response %q: %v", res.Body, err)
	}
	return body.Errors[field]
}

func TestFormFlowWithFake(t *testing.T) {
	t.Parallel()

	fake := turnstiletest.New()
	client := newApp(t, appOptions{pkg: withFake(fake)})

	// The page carries the widget and the script tag.
	client.Get("/contact").AssertOK().
		AssertSee(`<div data-sitekey="1x00000000000000000000AA" class="cf-turnstile mt-4" data-action="contact" data-language="en"></div>`).
		AssertSee(`<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>`).
		AssertSee(`site key: 1x00000000000000000000AA`)

	// A solved challenge passes.
	client.From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).
		AssertOK().AssertSee("sent")
	if got := fake.Tokens(); len(got) != 1 || got[0] != turnstile.DummyToken {
		t.Fatalf("fake saw tokens %q, want [%q]", got, turnstile.DummyToken)
	}
	if laravelturnstile.Dummy() != turnstile.DummyToken {
		t.Errorf("Dummy() = %q", laravelturnstile.Dummy())
	}

	// An expired token fails with its message; the token is never flashed back.
	fake.Expire()
	client.From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).
		AssertRedirect("/contact").
		AssertInvalidMessage(tokenField, msgDuplicate).
		AssertSessionHasInput("message", "hello").
		AssertSessionMissingInput(tokenField)

	// A rejected token fails too.
	fake.Fail()
	client.From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).
		AssertInvalidMessage(tokenField, msgInvalid)

	// A missing token fails without asking the verifier.
	before := len(fake.Tokens())
	client.From("/contact").Post("/contact", url.Values{"message": {"hello"}}).
		AssertInvalidMessage(tokenField, msgMissing)
	if len(fake.Tokens()) != before {
		t.Error("a missing token reached the verifier")
	}

	// Another field failing keeps the token out of the flashed input even though
	// the Turnstile rule did not run.
	fake.Pass()
	client.From("/contact").Post("/contact", form("", turnstiletest.DummyToken)).
		AssertInvalid("message").AssertValid(tokenField).AssertSessionMissingInput(tokenField)
}

func TestOneMessagePerErrorCode(t *testing.T) {
	t.Parallel()

	fake := turnstiletest.New().Fail(turnstile.BadRequest, turnstile.InternalError, "future-code")
	client := newApp(t, appOptions{pkg: withFake(fake)})

	res := client.PostJSON("/api/contact", jsonForm(turnstiletest.DummyToken))
	res.AssertStatus(http.StatusUnprocessableEntity)
	want := []string{msgMalformed, msgInternal, msgUnexpected}
	if got := errorMessages(t, res, tokenField); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("messages = %q, want %q", got, want)
	}
}

func TestArabicAndCustomMessages(t *testing.T) {
	t.Parallel()

	const arabicDuplicate = "تم استخدام رد Captcha هذا مسبقًا."
	client := newApp(t, appOptions{pkg: withFake(turnstiletest.New().Expire(), func(cfg *laravelturnstile.Config) {
		cfg.Messages = turnstile.MessagesForLocale("ar")
	})})
	client.From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).
		AssertInvalidMessage(tokenField, arabicDuplicate)

	client = newApp(t, appOptions{pkg: withFake(turnstiletest.New().Expire()), env: map[string]string{"APP_LOCALE": "ar_EG"}})
	client.From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).AssertInvalidMessage(tokenField, arabicDuplicate)
	client.Get("/contact").AssertSee(`data-language="ar"`)

	// TURNSTILE_LOCALE selects the language; a configure function can replace entries.
	client = newApp(t, appOptions{
		pkg: withFake(turnstiletest.New().Expire()),
		env: map[string]string{"TURNSTILE_LOCALE": "ar-EG"},
	})
	client.From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).
		AssertInvalidMessage(tokenField, arabicDuplicate)

	custom := turnstile.ArabicMessages()
	custom[turnstile.TimeoutOrDuplicate] = "Please prove you are human again."
	client = newApp(t, appOptions{pkg: withFake(turnstiletest.New().Expire(), func(cfg *laravelturnstile.Config) {
		cfg.Messages = custom
	})})
	client.From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).
		AssertInvalidMessage(tokenField, "Please prove you are human again.")
}

func TestInputIsCheckedBeforeCloudflare(t *testing.T) {
	t.Parallel()

	fake := turnstiletest.New()
	client := newApp(t, appOptions{pkg: withFake(fake)})
	long := strings.Repeat("a", turnstile.MaxTokenLen)

	cases := []struct {
		name  string
		token string
		want  string
	}{
		{"empty", "", msgMissing},
		{"whitespace only", "   ", msgMissing},
		{"embedded newline", "tok\nen", msgInvalid},
		{"non-ascii", "tøkén", msgInvalid},
		{"2049 bytes", long + "a", msgInvalid},
	}
	for _, tc := range cases {
		client.From("/contact").Post("/contact", form("hello", tc.token)).
			AssertInvalidMessage(tokenField, tc.want)
	}
	if len(fake.Tokens()) != 0 {
		t.Fatalf("invalid tokens reached the verifier: %d calls", len(fake.Tokens()))
	}

	// The documented maximum length is accepted.
	client.From("/contact").Post("/contact", form("hello", long)).AssertOK().AssertSee("sent")
	// Laravel trims request input before validation, so a padded token is verified
	// in its trimmed form.
	client.From("/contact").Post("/contact", form("hello", " "+turnstiletest.DummyToken+" ")).AssertOK().AssertSee("sent")
	if got := fake.Tokens(); len(got) != 2 || got[0] != long || got[1] != turnstiletest.DummyToken {
		t.Fatalf("fake saw %d tokens %q, want the 2048-byte token and the trimmed dummy token", len(got), got[1:])
	}

	// A JSON array for a string field fails the framework's type check.
	client.PostJSON("/api/contact", jsonForm([]string{"a", "b"})).
		AssertStatus(http.StatusUnprocessableEntity).AssertInvalid(tokenField)

	// A non-string that reaches the rule fails with the Turnstile message.
	client.PostJSON("/api/any", jsonForm(12345)).
		AssertStatus(http.StatusUnprocessableEntity).AssertInvalidMessage(tokenField, msgInvalid)
	client.PostJSON("/api/any", jsonForm(nil)).
		AssertStatus(http.StatusUnprocessableEntity).AssertInvalidMessage(tokenField, msgMissing)
	if len(fake.Tokens()) != 2 {
		t.Fatalf("non-string tokens reached the verifier: %d calls", len(fake.Tokens()))
	}
}

func TestSendRemoteIP(t *testing.T) {
	t.Parallel()

	// The application setting sends the visitor's address.
	fake := turnstiletest.New()
	client := newApp(t, appOptions{pkg: withFake(fake, func(cfg *laravelturnstile.Config) {
		cfg.SendRemoteIP = true
	})})
	client.WithIP("203.0.113.9").From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).
		AssertOK().AssertSee("sent")
	calls := fake.Calls()
	if len(calls) != 1 || calls[0].Params.RemoteIP != "203.0.113.9" {
		t.Fatalf("remoteip = %q, want 203.0.113.9", calls[0].Params.RemoteIP)
	}

	// TURNSTILE_SEND_REMOTE_IP does the same.
	fake = turnstiletest.New()
	client = newApp(t, appOptions{pkg: withFake(fake), env: map[string]string{"TURNSTILE_SEND_REMOTE_IP": "true"}})
	client.WithIP("2001:db8::1").PostJSON("/api/contact", jsonForm(turnstiletest.DummyToken)).AssertOK()
	if calls = fake.Calls(); calls[len(calls)-1].Params.RemoteIP != "2001:db8::1" {
		t.Fatalf("remoteip = %q, want 2001:db8::1", calls[len(calls)-1].Params.RemoteIP)
	}

	// An address on the rule wins over the application setting.
	fake = turnstiletest.New()
	explicit := laravelturnstile.Rule().RemoteIP("198.51.100.7")
	client = newApp(t, appOptions{pkg: withFake(fake), rule: &explicit})
	client.WithIP("203.0.113.9").PostJSON("/api/contact", jsonForm(turnstiletest.DummyToken)).AssertOK()
	if calls = fake.Calls(); calls[len(calls)-1].Params.RemoteIP != "198.51.100.7" {
		t.Fatalf("explicit remoteip = %q", calls[len(calls)-1].Params.RemoteIP)
	}

	// Off for the application: a per-rule switch sends it.
	fake = turnstiletest.New()
	on := laravelturnstile.Rule().SendRemoteIP(true)
	client = newApp(t, appOptions{pkg: withFake(fake), rule: &on})
	client.WithIP("203.0.113.9").PostJSON("/api/contact", jsonForm(turnstiletest.DummyToken)).AssertOK()
	if calls = fake.Calls(); calls[len(calls)-1].Params.RemoteIP != "203.0.113.9" {
		t.Fatalf("remoteip = %q, want 203.0.113.9", calls[len(calls)-1].Params.RemoteIP)
	}

	// A derived address that is missing is left out, and off on the rule omits it.
	fake = turnstiletest.New()
	off := laravelturnstile.Rule().SendRemoteIP(false)
	client = newApp(t, appOptions{pkg: withFake(fake), rule: &off, env: map[string]string{"TURNSTILE_SEND_REMOTE_IP": "true"}})
	client.WithIP("203.0.113.9").PostJSON("/api/contact", jsonForm(turnstiletest.DummyToken)).AssertOK()
	if calls = fake.Calls(); calls[len(calls)-1].Params.RemoteIP != "" {
		t.Fatalf("remoteip = %q, want none", calls[len(calls)-1].Params.RemoteIP)
	}

	// A derived address is normalised before it is judged, as the client
	// normalises it: a zone does not make the unspecified address usable, and
	// neither does the unspecified address behind IPv4-mapped IPv6.
	fake = turnstiletest.New()
	client = newApp(t, appOptions{pkg: withFake(fake, func(cfg *laravelturnstile.Config) {
		cfg.SendRemoteIP = true
	})})
	for _, ip := range []string{"::%eth0", "::ffff:0.0.0.0", "0.0.0.0", "::"} {
		client.WithIP(ip).PostJSON("/api/contact", jsonForm(turnstiletest.DummyToken)).AssertOK()
	}
	if calls = fake.Calls(); len(calls) != 4 {
		t.Fatalf("calls = %d, want 4", len(calls))
	}
	for i, call := range calls {
		if call.Params.RemoteIP != "" {
			t.Errorf("call %d: remoteip = %q, want none", i, call.Params.RemoteIP)
		}
	}
}

func TestExpectations(t *testing.T) {
	t.Parallel()

	// A passing fake answers the expectations it was given.
	fake := turnstiletest.New()
	client := newApp(t, appOptions{pkg: withFake(fake, func(cfg *laravelturnstile.Config) {
		cfg.Hostnames = []string{"Example.COM"}
	})})
	client.From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).AssertOK()
	if calls := fake.Calls(); calls[0].Params.Expectations.Hostnames[0] != "Example.COM" {
		t.Fatalf("hostnames = %v", calls[0].Params.Expectations.Hostnames)
	}

	// A scripted response with another action fails, in Arabic when so configured.
	fake = turnstiletest.New().Respond(turnstile.SuccessResponse().WithAction("signup"), nil)
	login := laravelturnstile.Rule().Action("login")
	client = newApp(t, appOptions{pkg: withFake(fake), rule: &login})
	client.PostJSON("/api/contact", jsonForm(turnstiletest.DummyToken)).
		AssertStatus(http.StatusUnprocessableEntity)
	if got := errorMessages(t, client.PostJSON("/api/contact", jsonForm(turnstiletest.DummyToken)), tokenField); len(got) != 1 || got[0] != msgUnexpected {
		t.Fatalf("messages = %q, want [%q]", got, msgUnexpected)
	}

	// A custom verifier that ignores its options still cannot skip the claims.
	ignoring := ignoringVerifier{}
	expecting := laravelturnstile.Rule().Action("login")
	client = newApp(t, appOptions{pkg: laravelturnstile.New(func(cfg *laravelturnstile.Config) {
		cfg.Verifier = ignoring
	}), rule: &expecting})
	client.PostJSON("/api/contact", jsonForm(turnstiletest.DummyToken)).
		AssertStatus(http.StatusUnprocessableEntity).AssertInvalid(tokenField)

	// An invalid option on the rule fails the field before any verifier runs,
	// whatever the verifier would do with it.
	badIP := laravelturnstile.Rule().RemoteIP("not-an-ip")
	client = newApp(t, appOptions{pkg: laravelturnstile.New(func(cfg *laravelturnstile.Config) {
		cfg.Verifier = ignoring
	}), rule: &badIP})
	client.PostJSON("/api/contact", jsonForm(turnstiletest.DummyToken)).
		AssertStatus(http.StatusUnprocessableEntity).AssertInvalidMessage(tokenField, msgMalformed)

	// The real client against a server that answers for another hostname.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"error-codes":[],"hostname":"other.example"}`))
	}))
	defer srv.Close()
	client = newApp(t, appOptions{pkg: withServer(srv, func(cfg *laravelturnstile.Config) {
		cfg.Hostnames = []string{"example.com"}
	})})
	client.From("/contact").Post("/contact", form("hello", "a.real.token")).
		AssertInvalidMessage(tokenField, msgUnexpected)

	// A field's own list replaces the application's; an empty one accepts any hostname.
	anyHost := laravelturnstile.Rule().Hostnames()
	client = newApp(t, appOptions{pkg: withServer(srv, func(cfg *laravelturnstile.Config) {
		cfg.Hostnames = []string{"example.com"}
	}), rule: &anyHost})
	client.PostJSON("/api/contact", jsonForm(turnstiletest.DummyToken)).AssertOK()
}

// ignoringVerifier passes every token without looking at its options.
type ignoringVerifier struct{}

func (ignoringVerifier) Verify(context.Context, string, ...turnstile.VerifyOption) (turnstile.Response, error) {
	return turnstile.SuccessResponse(), nil
}

func TestRealClientEndToEnd(t *testing.T) {
	t.Parallel()

	var (
		mu     sync.Mutex
		bodies []url.Values
	)
	status, answer := http.StatusOK, `{"success":true,"error-codes":[]}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		values, _ := url.ParseQuery(string(body))
		mu.Lock()
		bodies = append(bodies, values)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()

	client := newApp(t, appOptions{pkg: withServer(srv)})

	// The real client sends the configured secret and token, and no remoteip.
	client.From("/contact").Post("/contact", form("hello", "a.real.token")).AssertOK().AssertSee("sent")
	if sent := bodies[0]; sent.Get("secret") != testSecret || sent.Get("response") != "a.real.token" || sent.Get("remoteip") != "" {
		t.Fatalf("siteverify form = %v", sent)
	}
	if key := bodies[0].Get("idempotency_key"); len(key) != 36 {
		t.Errorf("idempotency_key = %q", key)
	}

	// A rejected token shows its message.
	status, answer = http.StatusOK, `{"success":false,"error-codes":["invalid-input-response"]}`
	client.From("/contact").Post("/contact", form("hello", "bad.token")).
		AssertInvalidMessage(tokenField, msgInvalid)

	// Cloudflare being unavailable shows the internal-error message.
	status, answer = http.StatusServiceUnavailable, `unavailable`
	client.From("/contact").Post("/contact", form("hello", "any.token")).
		AssertInvalidMessage(tokenField, msgInternal)
}

func TestMissingSecretFailsClosed(t *testing.T) {
	t.Parallel()

	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
	}))
	defer srv.Close()

	// Outside production an application without a secret starts, and every form
	// fails with the missing-secret message without a network call.
	client := newApp(t, appOptions{pkg: laravelturnstile.New()})
	client.From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).
		AssertInvalidMessage(tokenField, msgSecretGone)
	if hits != 0 {
		t.Fatalf("siteverify was contacted %d times without a secret", hits)
	}

	// An invalid setting stops the application from starting.
	_, err := buildApp(t, withServer(srv, func(cfg *laravelturnstile.Config) {
		cfg.Endpoint = "http://insecure.example/siteverify"
	}), nil)
	if err == nil {
		t.Fatal("an http endpoint must stop the application from starting")
	}
}

func TestProductionStartsOnlyWithRealKeys(t *testing.T) {
	t.Parallel()

	const realKey = "0x4AAAAAAA-real-site-key"
	const realSecret = "0x4AAAAAAA-real-secret-key"
	real := func(cfg *laravelturnstile.Config) {
		cfg.SiteKey, cfg.SecretKey = realKey, turnstile.NewSecret(realSecret)
	}

	// Each case changes one setting of an otherwise valid production
	// configuration, and must fail for that setting's own reason.
	clientWith := func(secret turnstile.Secret) *turnstile.Client {
		t.Helper()
		client, err := turnstile.New(secret)
		if err != nil {
			t.Fatalf("turnstile.New: %v", err)
		}
		return client
	}
	cases := []struct {
		name    string
		change  func(cfg *laravelturnstile.Config)
		wantErr string
	}{
		{"test secret key", func(cfg *laravelturnstile.Config) {
			cfg.SecretKey = turnstile.NewSecret(testSecret)
		}, "test secret key"},
		{"test site key", func(cfg *laravelturnstile.Config) {
			cfg.SiteKey = testSiteKey
		}, "test site key"},
		{"missing site key", func(cfg *laravelturnstile.Config) {
			cfg.SiteKey = ""
		}, "TURNSTILE_SITE_KEY is not set"},
		{"missing secret key", func(cfg *laravelturnstile.Config) {
			cfg.SecretKey = turnstile.Secret{}
		}, "TURNSTILE_SECRET_KEY is not set"},
		{"test fake", func(cfg *laravelturnstile.Config) {
			cfg.Verifier = turnstiletest.New()
		}, "turnstiletest.Fake"},
		{"client with the test secret", func(cfg *laravelturnstile.Config) {
			cfg.Verifier = clientWith(turnstile.NewSecret(testSecret))
		}, "Config.Verifier client holds one of Cloudflare's test secret keys"},
		{"client without a key", func(cfg *laravelturnstile.Config) {
			cfg.Verifier = &turnstile.Client{}
		}, "Config.Verifier client has no secret key"},
		{"nil client", func(cfg *laravelturnstile.Config) {
			cfg.Verifier = (*turnstile.Client)(nil)
		}, "Config.Verifier client has no secret key"},
	}
	for _, tc := range cases {
		_, err := buildApp(t, laravelturnstile.New(real, tc.change), map[string]string{"APP_ENV": "production"})
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error = %v, want one that says %q", tc.name, err, tc.wantErr)
		}
	}

	// Real keys start it, with or without a widget, and so does a client built
	// with a real key.
	for name, pkg := range map[string]laravel.Package{
		"keys from the environment": laravelturnstile.New(real),
		"no widget": laravelturnstile.New(real, func(cfg *laravelturnstile.Config) {
			cfg.SiteKey, cfg.APIOnly = "", true
		}),
		"prebuilt client": laravelturnstile.New(real, func(cfg *laravelturnstile.Config) {
			cfg.Verifier = clientWith(turnstile.NewSecret(realSecret))
		}),
	} {
		if _, err := buildApp(t, pkg, map[string]string{"APP_ENV": "production"}); err != nil {
			t.Errorf("%s: a valid production application did not start: %v", name, err)
		}
	}
}

// TestConfigNeverRevealsTheSecret checks that the key cannot leave a Config
// through formatting, logging or encoding, also when another struct holds
// the Config in an exported or an unexported field.
func TestConfigNeverRevealsTheSecret(t *testing.T) {
	t.Parallel()

	const marker = "0x4AAAAAAA-marker-secret-9f3a"
	cfg := laravelturnstile.Config{
		SiteKey:    "0x4AAAAAAA-site-key",
		SecretKey:  turnstile.NewSecret(marker),
		Hostnames:  []string{"example.com"},
		Attempts:   3,
		HTTPClient: &http.Client{},
	}
	type exported struct{ Config laravelturnstile.Config }
	type unexported struct{ config laravelturnstile.Config }
	targets := []any{cfg, exported{cfg}, unexported{cfg}}

	var buf bytes.Buffer
	for _, target := range targets {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%+q"} {
			fmt.Fprintf(&buf, verb+"\n", target)
		}
	}
	for _, handler := range []slog.Handler{
		slog.NewTextHandler(&buf, nil),
		slog.NewJSONHandler(&buf, nil),
	} {
		logger := slog.New(handler)
		logger.Info("settings", "config", cfg, "exported", exported{cfg}, "unexported", unexported{cfg})
		logger.Error("settings", "value", slog.AnyValue(cfg))
	}

	// A Config with an http.Client cannot be encoded at all; one without it
	// can, and the key encodes as [REDACTED].
	plain := cfg
	plain.HTTPClient = nil
	for _, target := range []any{plain, exported{plain}, unexported{plain}} {
		raw, err := json.Marshal(target)
		if err != nil {
			t.Fatalf("Marshal(%T): %v", target, err)
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}

	// An http.Client cannot be encoded. Behind an interface, no static check
	// looks at the field and complains about a marshal that is meant to fail.
	if _, err := json.Marshal(asAny(cfg)); err == nil {
		t.Fatal("a Config with an HTTPClient should not be encodable")
	}
	if strings.Contains(buf.String(), marker) {
		t.Fatalf("the secret key appeared in formatted, logged or encoded output:\n%s", buf.String())
	}

	// The key itself is still there for the client.
	if cfg.SecretKey.IsZero() || cfg.SecretKey.String() != "[REDACTED]" {
		t.Fatalf("SecretKey = %q", cfg.SecretKey.String())
	}
}

func asAny(v laravelturnstile.Config) any { return v }

// TestHostnamesAreNormalizedOnce checks that a hostname with spaces around it
// is trimmed before both the verifier and the rule compare it, and that only
// ASCII letters match case-insensitively.
func TestHostnamesAreNormalizedOnce(t *testing.T) {
	t.Parallel()

	hostname := "example.com"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":true,"error-codes":[],"hostname":"` + hostname + `"}`))
	}))
	defer srv.Close()

	// The application's list.
	client := newApp(t, appOptions{pkg: withServer(srv, func(cfg *laravelturnstile.Config) {
		cfg.Hostnames = []string{" Example.COM "}
	})})
	client.From("/contact").Post("/contact", form("hello", "a.real.token")).AssertOK().AssertSee("sent")

	// The field's own list, in place of the application's.
	field := laravelturnstile.Rule().Hostnames("\tOther.Example\n")
	client = newApp(t, appOptions{pkg: withServer(srv, func(cfg *laravelturnstile.Config) {
		cfg.Hostnames = []string{"elsewhere.example"}
	}), rule: &field})
	hostname = "other.example"
	client.PostJSON("/api/contact", jsonForm("a.real.token")).AssertOK()

	// U+017F (LATIN SMALL LETTER LONG S) equals "s" under Unicode case folding.
	// It is not that letter here.
	hostname = "long\u017F.example"
	client = newApp(t, appOptions{pkg: withServer(srv, func(cfg *laravelturnstile.Config) {
		cfg.Hostnames = []string{"longs.example"}
	})})
	client.From("/contact").Post("/contact", form("hello", "a.real.token")).
		AssertInvalidMessage(tokenField, msgUnexpected)

	// A hostname that is not printable ASCII stops the application.
	_, err := buildApp(t, laravelturnstile.New(func(cfg *laravelturnstile.Config) {
		cfg.SecretKey = turnstile.NewSecret(testSecret)
		cfg.Hostnames = []string{"exámple.com"}
	}), nil)
	if err == nil || !strings.Contains(err.Error(), "TURNSTILE_HOSTNAMES") {
		t.Fatalf("error = %v, want a TURNSTILE_HOSTNAMES error", err)
	}
}

// buildApp builds an application the way laravel.New does and returns its error.
func buildApp(t *testing.T, pkg laravel.Package, env map[string]string) (*laravel.App, error) {
	t.Helper()
	vars := map[string]string{
		"APP_KEY":              "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"APP_URL":              "https://example.com",
		"SESSION_DRIVER":       "memory",
		"CACHE_STORE":          "memory",
		"QUEUE_CONNECTION":     "sync",
		"TURNSTILE_SITE_KEY":   testSiteKey,
		"TURNSTILE_SECRET_KEY": testSecret,
	}
	for k, v := range env {
		vars[k] = v
	}
	return laravel.New(laravel.Options{
		Env:      config.NewEnv(vars),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{pkg},
	})
}

func TestApplicationsAreIsolated(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"error-codes":[]}`))
	}))
	defer srv.Close()

	// One Package value serves two applications that differ only in their
	// environment: each reads it when it registers, so the one with a secret
	// verifies with Cloudflare and the other fails closed.
	shared := laravelturnstile.New(func(cfg *laravelturnstile.Config) {
		cfg.Endpoint, cfg.HTTPClient = srv.URL, srv.Client()
	})
	key := map[string]string{"TURNSTILE_SECRET_KEY": testSecret}

	// Two further applications each install their own fake.
	passing, failing := turnstiletest.New(), turnstiletest.New().Fail()

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		newApp(t, appOptions{pkg: shared, env: key}).
			From("/contact").Post("/contact", form("hello", "a.real.token")).AssertOK().AssertSee("sent")
	}()
	go func() {
		defer wg.Done()
		newApp(t, appOptions{pkg: shared}).
			From("/contact").Post("/contact", form("hello", "a.real.token")).
			AssertInvalidMessage(tokenField, msgSecretGone)
	}()
	go func() {
		defer wg.Done()
		newApp(t, appOptions{pkg: withFake(passing)}).
			From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).AssertOK().AssertSee("sent")
		if len(passing.Tokens()) != 1 {
			t.Errorf("passing fake saw %d tokens, want 1", len(passing.Tokens()))
		}
	}()
	go func() {
		defer wg.Done()
		newApp(t, appOptions{pkg: withFake(failing)}).
			From("/contact").Post("/contact", form("hello", turnstiletest.DummyToken)).
			AssertInvalidMessage(tokenField, msgInvalid)
		if len(failing.Tokens()) != 1 {
			t.Errorf("failing fake saw %d tokens, want 1", len(failing.Tokens()))
		}
	}()
	wg.Wait()
}

func TestViewFunctionsAndNonce(t *testing.T) {
	t.Parallel()

	client := newApp(t, appOptions{pkg: withFake(turnstiletest.New()), nonce: "n0nce-42"})
	res := client.Get("/contact").AssertOK()
	if !strings.Contains(res.Body, `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer nonce="n0nce-42"></script>`) {
		t.Errorf("script tag lacks the CSP nonce:\n%s", res.Body)
	}
	// An explicit nonce pair wins over the CSP nonce, whatever its case.
	if strings.Count(res.Body, "nonce=") != 2 || strings.Count(res.Body, "n0nce-42") != 1 ||
		!strings.Contains(res.Body, `async defer nonce="given-nonce"></script>`) {
		t.Errorf("want the CSP nonce on the first tag and the given nonce, once, on the second:\n%s", res.Body)
	}

	// Without a site key the widget cannot render, so the page is a server error.
	client = newApp(t, appOptions{pkg: withFake(turnstiletest.New()), env: map[string]string{"TURNSTILE_SITE_KEY": ""}})
	client.Get("/contact").AssertStatus(http.StatusInternalServerError)
}
