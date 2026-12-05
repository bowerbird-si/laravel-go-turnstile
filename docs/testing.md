# Testing

Test forms that have a Turnstile widget without calling Cloudflare, with the `turnstiletest` fake or with Cloudflare's test keys.

## The fake

`turnstiletest.New()` returns a fake verifier that keeps everything in memory and never makes a network
call. It is safe for concurrent use, but its outcome is shared: tests that change the outcome need a
fake of their own.

```go
import "github.com/bowerbird-si/laravel-go-turnstile/turnstiletest"

fake := turnstiletest.New()
```

The fake checks the token and the per-call options with the same rules as the real client. A token
that is empty, longer than 2048 bytes or not printable ASCII fails as it would with the real client, and
so does an invalid option; the fake then records nothing.

For a well-formed token, the outcome is the last one you set:

| Method | Outcome |
| --- | --- |
| none (a fresh fake) | Passes, as with `Pass()`. |
| `Pass()` | Passes. The response carries the action, cdata and first hostname the call expected, so expectations match. |
| `Fail(codes...)` | Fails with these codes, or `invalid-input-response` when there are none. |
| `Expire()` | Fails with `timeout-or-duplicate`. |
| `Respond(resp, err)` | Returns this response and error. With an error, a successful `resp` is replaced by a failure. With a nil error, `resp` is checked as the client checks a reply: a failed response, or an expectation it does not meet, returns an error. |

`Pass`, `Fail`, `Expire` and `Respond` each replace the previous outcome, and each returns the fake, so
they chain: `turnstiletest.New().Fail(turnstile.BadRequest)`.

To check what the code under test sent:

| Method | What |
| --- | --- |
| `Tokens()` | The tokens passed to `Verify`, in order. |
| `Calls()` | Each call's token and `Params`: `RemoteIP`, `IdempotencyKey` and `Expectations` (hostnames, action, cdata). |
| `Reset()` | Clears the recorded calls and keeps the outcome. |
| `Dummy()` | `turnstiletest.DummyToken`. |

`turnstiletest.DummyToken` is `XXXX.DUMMY.TOKEN.XXXX`, the token Cloudflare's test site keys produce. It
is the same as `turnstile.DummyToken` and `laravelturnstile.Dummy()`.

## In a Laravel for Go app

Install the fake with `Config.Verifier`. The keys are then not required:

```go
fake := turnstiletest.New()
client := laraveltest.New(t, laravel.Options{
	Packages: []laravel.Package{laravelturnstile.New(func(cfg *laravelturnstile.Config) {
		cfg.Verifier = fake
	})},
	// Routes, Views, …
}, laraveltest.Env(map[string]string{"TURNSTILE_SITE_KEY": "1x00000000000000000000AA"}))

client.From("/contact").Post("/contact", url.Values{
	"message":               {"hello"},
	"cf-turnstile-response": {turnstiletest.DummyToken},
}).AssertOK()

fake.Expire()
client.From("/contact").Post("/contact", url.Values{
	"message":               {"hello"},
	"cf-turnstile-response": {turnstiletest.DummyToken},
}).AssertRedirect("/contact").
	AssertInvalidMessage("cf-turnstile-response", "The response parameter has already been validated before.").
	AssertSessionMissingInput("cf-turnstile-response")
```

The site key is only needed when the page renders `turnstileWidget`.

**A production application refuses the fake.** When `APP_ENV` is `production`, an application with a
`turnstiletest.Fake` as its verifier does not start. Nor does it start with a `*turnstile.Client` that was
built with a test secret key or without a key.

## Without Laravel

`*turnstile.Client` and `*turnstiletest.Fake` have the same `Verify` method. Let your code take an
interface, and pass the fake in tests:

```go
type Verifier interface {
	Verify(ctx context.Context, token string, opts ...turnstile.VerifyOption) (turnstile.Response, error)
}
```

`laravelturnstile.Verifier` is this interface.

To test the real client's handling of Cloudflare's replies, point it at a local TLS server:

```go
srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte(`{"success":true,"error-codes":[],"hostname":"example.com"}`))
}))
defer srv.Close()

client, err := turnstile.New(turnstile.NewSecret("test-secret"),
	turnstile.WithHTTPClient(srv.Client()),
	turnstile.WithEndpoint(srv.URL),
)
```

In Laravel for Go, set `cfg.Endpoint = srv.URL` and `cfg.HTTPClient = srv.Client()` instead. The endpoint
must be `https`, so use `httptest.NewTLSServer`, not `httptest.NewServer`.

## Cloudflare's test keys

Cloudflare publishes keys that give a fixed result, for local work and end-to-end tests. The test site
keys make the widget produce the dummy token `XXXX.DUMMY.TOKEN.XXXX`.

| Site key | Widget |
| --- | --- |
| `1x00000000000000000000AA` | Always passes (visible) |
| `2x00000000000000000000AB` | Always fails (visible) |
| `1x00000000000000000000BB` | Always passes (invisible) |
| `2x00000000000000000000BB` | Always fails (invisible) |
| `3x00000000000000000000FF` | Forces an interactive challenge |

| Secret key | Verification |
| --- | --- |
| `1x0000000000000000000000000000000AA` | Always passes |
| `2x0000000000000000000000000000000AA` | Always fails |
| `3x0000000000000000000000000000000AA` | Fails with `timeout-or-duplicate`: the token was already spent |

These keys are for tests only. **A production application refuses them**: with any of them in
`TURNSTILE_SITE_KEY` or `TURNSTILE_SECRET_KEY` and `APP_ENV` set to `production`, it does not start.
`turnstile.IsTestSiteKey` and `turnstile.IsTestSecretKey` tell whether a key is one of them.

With the always-passing secret key, Cloudflare answers a success without an `action` and without a
`cdata`, and with `example.com` as the hostname. A verifier that expects an action, a cdata or another
hostname rejects that answer, so use the fake for tests that need them.
