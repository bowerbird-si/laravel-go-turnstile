# Getting started

This page installs the module, shows the widget on a page and verifies the token the form sends back.

## Install

Install the module:

```sh
go get github.com/bowerbird-si/laravel-go-turnstile
```

You need Go 1.27 or newer. The root package `turnstile` imports only the standard library. The Laravel
for Go package, `laravelturnstile`, needs `go.laravel.com` v0.3.0.

## Get the keys

Add a widget for your site in the Cloudflare dashboard. It gives you two keys:

- the **site key**, which is public and goes into the page;
- the **secret key**, which stays on the server and is sent to Cloudflare with each token.

The examples read them from `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY`. For local work and tests,
Cloudflare publishes test keys; [Testing](testing.md#cloudflares-test-keys) lists them.

## With Laravel for Go

Install the package, then add the rule to the token field. The [Laravel for Go](laravel.md) page has the
details.

```go
laravel.Run(laravel.Options{
	Packages: []laravel.Package{laravelturnstile.New()},
	// Routes, Views, …
})
```

```go
type ContactRequest struct {
	Message   string `json:"message"`
	Turnstile string `json:"cf-turnstile-response"`
}

func (f *ContactRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Message, rule.Required),
		rule.Field(&f.Turnstile, laravelturnstile.Rule()),
	)
}
```

In the form's view:

```html
<form method="post" action="/contact">
  {{ csrfField }}
  <textarea name="message"></textarea>
  {{ turnstileWidget }}
  {{ turnstileScripts }}
  <button>Send</button>
</form>
```

The widget puts the token in the `cf-turnstile-response` field. A missing, rejected or expired token
fails validation with a message on that field.

## With the standard library

Build a client once and share it: it is safe for concurrent use.

```go
client, err := turnstile.New(
	turnstile.NewSecret(os.Getenv("TURNSTILE_SECRET_KEY")),
	turnstile.WithHostnames("example.com"),
)
if err != nil {
	log.Fatal(err)
}
```

`New` fails with `turnstile.ErrMissingSecret` when the key is empty or not printable ASCII without
spaces. `Secret` keeps the key out of `fmt`, `log/slog` and JSON output: it always prints `[REDACTED]`.

Render the widget and the script tag for the page:

```go
widget, err := turnstile.Widget(os.Getenv("TURNSTILE_SITE_KEY"),
	turnstile.Attr{Name: "data-action", Value: "contact"})
if err != nil {
	log.Fatal(err)
}
script, err := turnstile.Script()
if err != nil {
	log.Fatal(err)
}
```

Both return `template.HTML`, so `html/template` does not escape them again. With the test site key they
render:

```html
<div data-sitekey="1x00000000000000000000AA" class="cf-turnstile" data-action="contact"></div>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
```

Then verify the token the form posts:

```go
http.HandleFunc("POST /contact", func(w http.ResponseWriter, r *http.Request) {
	_, err := client.Verify(r.Context(),
		r.PostFormValue(turnstile.ResponseField),
		turnstile.ExpectAction("contact"),
	)
	if err != nil {
		http.Error(w, turnstile.EnglishMessages().For(turnstile.Codes(err)[0]), http.StatusUnprocessableEntity)
		return
	}
	fmt.Fprintln(w, "Thanks for your message.")
})
```

With Cloudflare's test keys this handler fails every submission: their answer carries no `action` and
comes from `example.com`. Use the fake to test this flow; see [Testing](testing.md#cloudflares-test-keys).

## Read the result

`Verify` returns a `Response` and an error. The error is nil if and only if Cloudflare answered HTTP 200
with `success: true` and every expectation matched. When it is not nil, `resp.Success()` is false and
`turnstile.Codes(err)` returns at least one code.

| Code | When |
| --- | --- |
| `missing-input-secret` | No secret key |
| `invalid-input-secret` | Cloudflare rejected the secret key |
| `missing-input-response` | The token is empty |
| `invalid-input-response` | The token is malformed, invalid or expired |
| `bad-request` | Cloudflare rejected the request, or the remote IP or idempotency key passed to `Verify` was invalid |
| `timeout-or-duplicate` | The token was already used, or is too old |
| `internal-error` | Cloudflare reported an internal error, could not be reached, or sent a reply that could not be trusted |
| `response-mismatch` | Cloudflare accepted the token, but the hostname, action or cdata did not match |
| `unexpected` | A failure without an error code |

Cloudflare may add codes; an unknown code is kept in `Codes(err)`. The messages have no entry for
`response-mismatch` or for an unknown code, so both show the `unexpected` message.

To tell the main cases apart, use `errors.Is` with the package's errors:

| Error | Meaning |
| --- | --- |
| `turnstile.ErrRejected` | Cloudflare answered `success: false` |
| `turnstile.ErrMismatch` | Cloudflare answered `success: true`, but an expectation failed |
| `turnstile.ErrUnavailable` | No trusted answer: a transport failure, timeout, redirect, non-200 status or malformed reply |
| `turnstile.ErrInvalidToken` | The token was refused before any request |
| `turnstile.ErrMissingSecret` | The client has no valid secret key |

An error never contains the secret, the token, the cdata or the raw reply.

On success, the response carries what Cloudflare returned: `Hostname()`, `Action()`, `CData()`,
`ChallengeTS()` and `Metadata()`.

## Next

- [Laravel for Go](laravel.md): the rule's options, custom response fields, the template functions and the verifier.
- [Configuration](configuration.md): every setting and its default.
- [Testing](testing.md): the fake and Cloudflare's test keys.
- [Cookbook](cookbook.md): worked forms, standard-library handlers, explicit rendering and [switching providers with session CAPTCHA](cookbook.md#shared-challenge).
