# Cookbook

Seven recipes for protecting forms with Turnstile in Laravel for Go and in plain `net/http`, with the Turnstile paths backed by tests that run in CI.

The tested code for these recipes lives in [`cookbook_test.go`](https://github.com/bowerbird-si/laravel-go-turnstile/blob/main/cookbook_test.go) and [`laravelturnstile/cookbook_test.go`](https://github.com/bowerbird-si/laravel-go-turnstile/blob/main/laravelturnstile/cookbook_test.go), with the assertions that show what each one does. The snippets here omit test setup (and show `{{ csrfField }}` as you would in a production web form).

## 1. A Laravel for Go contact form {#contact-form}

Render the widget with a `data-action`, and give the rule the same action. A token solved for another form is then refused. The view:

```html
<form method="post" action="/contact">
  {{ csrfField }}
  <textarea name="message">{{ old "message" }}</textarea>
  {{ turnstileWidget "data-action" "contact" }}
  {{ turnstileScripts }}
  <button>Send</button>
</form>
```

The request type, the route and the package, as in [Laravel for Go](laravel.md):

```go
type ContactRequest struct {
	Message   string `json:"message"`
	Turnstile string `json:"cf-turnstile-response"`
}

func (f *ContactRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Message, rule.Required),
		rule.Field(&f.Turnstile, laravelturnstile.Rule().Action("contact")),
	)
}
```

Test the form with the fake, so no test calls Cloudflare:

```go
fake := turnstiletest.New()
client := laraveltest.New(t, laravel.Options{
	Packages: []laravel.Package{laravelturnstile.New(func(cfg *laravelturnstile.Config) {
		cfg.Verifier = fake
	})},
	// Views and Routes: the form above and POST /contact.
}, laraveltest.Env(map[string]string{"TURNSTILE_SITE_KEY": "1x00000000000000000000AA"}))

fake.Expire()
client.From("/contact").Post("/contact", url.Values{
	"message":               {"hello"},
	"cf-turnstile-response": {turnstiletest.DummyToken},
}).
	AssertRedirect("/contact").
	AssertInvalidMessage("cf-turnstile-response", "The response parameter has already been validated before.").
	AssertSessionHasInput("message", "hello").
	AssertSessionMissingInput("cf-turnstile-response")
```

The failed submission redirects back with the message on the token field and the `message` input flashed to the session, and the token is never sent back to the browser: `cf-turnstile-response` is always kept out of the old input. The test also checks that a solved challenge passes and that `fake.Calls()` shows the verifier was asked to expect the action `contact`, that a response for the action `signup` fails with the `unexpected` message, and that a form which fails on another field keeps the token out of the old input too.

If your form puts the token in a nested field, such as `contact.cf-turnstile-response`, add that path to `Config.DontFlashFields`.

## 2. A standard-library handler {#stdlib-handler}

Without Laravel for Go, build one `*turnstile.Client` when the process starts and give it to every handler. The client is immutable and safe for concurrent use. A handler sorts a failure with `errors.Is`, so a Cloudflare outage never looks like a rejected token:

```go
type verifier interface {
	Verify(ctx context.Context, token string, opts ...turnstile.VerifyOption) (turnstile.Response, error)
}

func contactHandler(client verifier) http.HandlerFunc {
	messages := turnstile.EnglishMessages()
	return func(w http.ResponseWriter, r *http.Request) {
		_, err := client.Verify(r.Context(),
			r.PostFormValue(turnstile.ResponseField),
			turnstile.ExpectAction("contact"),
		)
		switch {
		case err == nil:
			io.WriteString(w, "Thanks for your message.")
		case errors.Is(err, turnstile.ErrUnavailable):
			http.Error(w, "The check is unavailable. Please try again shortly.", http.StatusServiceUnavailable)
		case errors.Is(err, turnstile.ErrMismatch):
			http.Error(w, "The check does not belong to this form.", http.StatusForbidden)
		case errors.Is(err, turnstile.ErrRejected), errors.Is(err, turnstile.ErrInvalidToken):
			http.Error(w, messages.For(turnstile.Codes(err)[0]), http.StatusUnprocessableEntity)
		default:
			http.Error(w, "The form cannot be checked right now.", http.StatusInternalServerError)
		}
	}
}
```

| Error | Meaning | Answer |
| --- | --- | --- |
| `nil` | Cloudflare answered HTTP 200 with `success: true`, and every expectation matched | Accept |
| `ErrUnavailable` | A transport failure, a timeout, a status other than 200, an oversized or malformed reply | Ask the visitor to try again |
| `ErrMismatch` | Cloudflare accepted the token, but its action, cdata or hostname isn't the one expected | Refuse; the token was solved elsewhere |
| `ErrRejected` | Cloudflare refused the token, or it expired or was already used | Show the message of the first error code |
| `ErrInvalidToken` | The token is missing or malformed, found before any request | Show the message of the first error code |
| Anything else | A missing secret or an invalid option: a setup problem | Log it and answer `500` |

Build the client once:

```go
client, err := turnstile.New(
	turnstile.NewSecret(os.Getenv("TURNSTILE_SECRET_KEY")),
	turnstile.WithHostnames("example.com"),
)
```

The test runs this handler against a TLS server standing in for Cloudflare, and checks the status and body for a solved token, an expired one, a token solved for another action, an outage and a missing or malformed token.

## 3. An explicit widget with a CSP nonce {#explicit-rendering}

By default Cloudflare's script finds every `.cf-turnstile` element when the page loads. With explicit rendering, your own code decides when a widget appears, which suits single-page screens and dialogs. `ScriptWithOptions` adds `render=explicit` and the name of the function Cloudflare calls when the script is ready, and the `nonce` attribute lets the script pass a Content Security Policy that requires one:

```go
script, err := turnstile.ScriptWithOptions(
	turnstile.ScriptOptions{ExplicitRender: true, Onload: "onloadTurnstile"},
	turnstile.Attr{Name: "nonce", Value: nonce},
)
widget, err := turnstile.Widget("1x00000000000000000000AA",
	turnstile.Attr{Name: "id", Value: "login_widget"},
	turnstile.Attr{Name: "data-action", Value: "login"},
	turnstile.Attr{Name: "data-callback", Value: "onSolved"},
)
```

Both functions return `template.HTML`, so `html/template` writes them as they are. The page holds:

```html
<form method="post" action="/login"><div data-sitekey="1x00000000000000000000AA" class="cf-turnstile" id="login_widget" data-action="login" data-callback="onSolved"></div><button>Log in</button></form><script src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=onloadTurnstile&amp;render=explicit" async defer nonce="r4nd0m"></script>
```

`nonce` is the value your CSP middleware made for this response: a new one for every response. Define `onloadTurnstile` in your own script, which also carries that nonce, and render the widget there with Cloudflare's `turnstile.render`. The name of the onload function, an `id` and a callback attribute must be JavaScript identifiers; the test shows that `on-load` and `login-widget` are refused with `ErrInvalidAttr`.

In Laravel for Go, `turnstileScripts` adds the CSP nonce of the render by itself, but has no explicit-render option. Build the tag with `ScriptWithOptions` in a handler and pass it to the view as `template.HTML`, or replace the function with [your own markup](laravel.md#replace-the-markup).

## 4. Testing every failure with the fake {#testing-failures}

`turnstiletest.New()` returns a verifier that makes no network call. Each setter replaces the outcome, and the last one wins:

```go
fake := turnstiletest.New()
handler := contactHandler(fake)

fake.Fail()                                                    // 422: invalid-input-response
fake.Expire()                                                  // 422: timeout-or-duplicate
fake.Respond(turnstile.SuccessResponse().WithAction("signup"), nil) // 403: a claim mismatch
fake.Respond(turnstile.Response{},
	turnstile.NewVerifyError(turnstile.ErrUnavailable, turnstile.InternalError)) // 503: an outage
```

The same handler from recipe 2 takes the fake, because `*turnstile.Client` and `*turnstiletest.Fake` have the same `Verify` method. Give a handler an interface with that method and you can test every branch above without a server.

A missing or malformed token fails before the fake records anything, as the real client does: `fake.Calls()` is empty, so a test can assert that the verifier wasn't asked. After a call that passed, `fake.Calls()` holds the token and the `Params`, with the expected action, cdata and hostnames:

```go
calls := fake.Calls()
calls[0].Params.Expectations.Action // "contact"
```

`Reset()` clears the calls and keeps the outcome. Use one fake per test that changes its outcome: the fake is safe for concurrent use, but its outcome is shared.

## 5. The real transport against a TLS server {#real-transport}

To test what the client sends and how it retries, point it at a local server. The endpoint must be `https`, so use `httptest.NewTLSServer`. A plain `httptest.NewServer` is refused with `ErrInvalidEndpoint` when the client is built:

```go
srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	// Answer 503 the first time, then {"success":true,"error-codes":[],"hostname":"example.com","action":"contact"}.
}))
defer srv.Close()

client, err := turnstile.New(turnstile.NewSecret("test-secret"),
	turnstile.WithHTTPClient(srv.Client()), // trusts the server's certificate
	turnstile.WithEndpoint(srv.URL),
	turnstile.WithAttempts(3),
	turnstile.WithRetryDelay(time.Millisecond),
)

resp, err := client.Verify(ctx, "good.token",
	turnstile.ExpectAction("contact"),
	turnstile.ExpectHostnames("example.com"),
	turnstile.RemoteIP("203.0.113.9"),
)
```

The test reads the two requests the server received. Each is a form post with `secret`, `response` and `remoteip`, and both carry the same 36-character `idempotency_key`, so Cloudflare can tell a retry from a second use of the token. A status of 408, 429 or 5xx is retried; a reply that is not a trusted JSON object is not.

In Laravel for Go, set `cfg.Endpoint = srv.URL` and `cfg.HTTPClient = srv.Client()` instead.

## 6. An API-only deployment with a verifier of your own {#api-only}

An application that validates tokens issued elsewhere, such as a JSON API behind a separate front end, renders no widget and has no site key. Set `APIOnly` so production doesn't ask for one:

```go
laravelturnstile.New(func(cfg *laravelturnstile.Config) {
	cfg.APIOnly = true
	cfg.Verifier = gateway{} // your own Verifier value
})
```

`Config.Verifier` replaces the client that calls Cloudflare. It needs only the `Verify` method, and the secret key is then not required, in production too. The question is who enforces the claims:

- **Through the rule**, a claim that doesn't match always fails. The rule passes the action, cdata and hostnames to the verifier, then checks the response again, so a verifier that ignores its options still can't pass a token solved for another action. The test shows a verifier that does nothing with the options and a form that still fails with the `unexpected` message.
- **Through `laravelturnstile.Verify`**, there is no rule behind the call. The verifier gets the options and returns its answer as it is, so a verifier that skips the claims accepts a token for any action.

A verifier that checks for itself uses `turnstile.Prepare` and `turnstile.CheckExpectations`, the two functions the real client is built on:

```go
func (g gateway) Verify(ctx context.Context, token string, opts ...turnstile.VerifyOption) (turnstile.Response, error) {
	// The same token and option checks as the real client, and what the caller asked for.
	params, err := turnstile.Prepare(token, opts...)
	if err != nil {
		return turnstile.Response{}, err
	}
	resp, err := g.lookup(ctx, token)
	if err != nil {
		return turnstile.Response{}, turnstile.NewVerifyError(turnstile.ErrUnavailable, turnstile.InternalError)
	}
	// Fails when the response did not succeed, or when its hostname, action or cdata doesn't match.
	if err := turnstile.CheckExpectations(resp, params.Expectations); err != nil {
		return resp, err
	}
	return resp, nil
}
```

`NewVerifyError` keeps the text of a failure behind your verifier out of the visitor's error, because it keeps only the package's own error values. The second test of the recipe starts the application with `APP_ENV=production`, no keys, `APIOnly` and this verifier, and it starts. Without `APIOnly` it stops with `TURNSTILE_SITE_KEY is not set`.

## 7. Switch bot-protection providers without changing the form {#shared-challenge}

Your application can switch between Turnstile and session CAPTCHA without a bridge module.
Use a server-side setting such as `CHALLENGE_DRIVER` with values `turnstile` and `captcha`.
Validate the choice at startup and keep it fixed for the process. Do not select the
driver from form input or fall back to another provider when verification fails.
For the CAPTCHA branch, use a version of [laravel-go-captcha](https://oss.bowerbird.si/laravel-go-captcha/)
that provides `Session().FailClosedWhenDisabled()`. Turnstile does not depend on it.

### 1. Agree on one field name

Use the same name for the widget's response field or the CAPTCHA input, the form's
JSON tag, and its error display. When you configure Turnstile, add that name to
`DontFlashFields` so Laravel won't flash the token back on a failed submission:

```go
laravelturnstile.New(func(cfg *laravelturnstile.Config) {
	cfg.DontFlashFields = []string{"challenge"}
})
```

### 2. Select the rule in the application

Read and validate the setting before serving requests. Here `challengeDriver` is the
validated startup value, and `captcha` is the application import of
`github.com/bowerbird-si/laravel-go-captcha`.

```go
type ContactRequest struct {
	Message   string `json:"message"`
	Challenge string `json:"challenge"`
	driver    string
}

func challengeRule(driver string) validation.Rule {
	switch driver {
	case "turnstile":
		return laravelturnstile.Rule()
	case "captcha":
		return captcha.Session().FailClosedWhenDisabled()
	default:
		panic("unsupported challenge driver: " + driver)
	}
}

func (f *ContactRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Message, rule.Required),
		rule.Field(&f.Challenge, challengeRule(f.driver)),
	)
}
```

Set the driver on the form from server configuration before binding the request:

```go
route.Post("/contact", func(r *web.Request) *web.Response {
	form := ContactRequest{driver: challengeDriver}
	if err := r.ValidateInto(&form); err != nil {
		return web.Fail(err)
	}
	return web.Text("Thanks for your message.")
})
```

Both rules are implicit and get their dependencies from the validation context, so
`Rules()` needs no request argument. Keep the route in the web middleware group so
`captcha.Session()` can use the session. A missing or invalid answer fails validation.
`FailClosedWhenDisabled()` also rejects submissions when `CAPTCHA_DISABLE` is set
to true, instead of bypassing the check.

### 3. Use the same setting for the partial and the test fake

Register and configure both packages so Laravel knows both sets of template functions
when it parses the partial. Pass the startup value to your form view as
`ChallengeDriver`, then include `{{ template "challenge" . }}` inside the form.
In `challenge.html`:

```html
{{ if eq .ChallengeDriver "turnstile" }}
  {{ turnstileWidget "data-response-field-name" "challenge" }}
  {{ turnstileScripts }}
{{ else if eq .ChallengeDriver "captcha" }}
  <img src="{{ captchaSrc "default" }}" alt="Security code">
  <label>Security code <input name="challenge"></label>
{{ end }}
{{ with error "challenge" }}<p>{{ . }}</p>{{ end }}
```

Run the same form tests with the configured provider and its test setup. For the
Turnstile branch, set `Config.Verifier` to a `*turnstiletest.Fake` as in the
[contact form recipe](#contact-form), and submit `turnstiletest.DummyToken` as
`challenge`. For the CAPTCHA branch, attach `captchatest.Record(pkg)` to the
installed CAPTCHA package, request `/captcha/default` with the same test client,
and submit `rec.Answer(t, "default")` as `challenge`. Don't use
`captchatest.Disable()` for the passing case because the rule rejects disabled
CAPTCHA. In both branches, check that the form rejects an unsolved challenge and
that a failed submission doesn't flash its value.

## See also

[Testing](testing.md) lists the fake's methods and Cloudflare's test keys, [Laravel for Go](laravel.md) the rule and the views, and [Troubleshooting](troubleshooting.md) every error and startup check.
