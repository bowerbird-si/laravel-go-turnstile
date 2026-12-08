# Troubleshooting

Find the error code, sentinel error or startup message you got, what causes it and the change that fixes it.

## Error codes

A failed verification carries one or more `turnstile.ErrorCode` values: `turnstile.Codes(err)` returns them, and the rule shows one message for each. Cloudflare's codes are kept as it sent them, and a code the package doesn't know is kept too and shown with the `unexpected` message.

| Code | Cause | What to do |
| --- | --- | --- |
| `missing-input-secret` | No secret key was sent. Outside production, an application without `TURNSTILE_SECRET_KEY` fails every verification with this code and sends no request. | Set `TURNSTILE_SECRET_KEY`. The rule also logs `turnstile: no secret key is configured, so every verification fails`. |
| `invalid-input-secret` | Cloudflare doesn't know the secret key. | Copy the key of the same widget as the site key. The rule logs `turnstile: Cloudflare rejected the secret key`. |
| `missing-input-response` | The form sent no token, or an empty one. Nothing was sent to Cloudflare. | Check that the page renders the widget and the script, and that the form field matches `cf-turnstile-response` (or your custom `data-response-field-name`). |
| `invalid-input-response` | The token is not a string, is longer than 2048 bytes, holds a space or a byte outside printable ASCII, or Cloudflare refused it. | The visitor solves the challenge again. |
| `bad-request` | Cloudflare found the request malformed, or `RemoteIP` or `IdempotencyKey` was given an invalid value. | Pass an IP address without a port, and a key of 1 to 36 printable ASCII bytes. |
| `timeout-or-duplicate` | The token expired or was used before: a token is good for one verification. | The visitor solves the challenge again. Don't verify a token twice. |
| `internal-error` | Cloudflare had an error, answered something the package can't trust (a status other than 200, a reply over 64 KiB or one that isn't one JSON object), or the client was set up with an invalid option. | See the [unavailable errors](#errors-from-verify). |
| `response-mismatch` | Cloudflare accepted the token, but the hostname, action or cdata isn't the one expected. The error names which claim, never its value. | Render the widget with the `data-action` the rule expects, and list the hostname in `TURNSTILE_HOSTNAMES`. |
| `unexpected` | A code the package doesn't know, or a failed reply without any code. It is also the message for `response-mismatch`. | Read the code in `turnstile.Codes(err)`; check Cloudflare's documentation for a new one. |

`ErrorCode.IsConfigurationError()` is true for the first two. They are for the operator: a visitor can't fix them.

## Errors from `Verify` {#errors-from-verify}

`Verify` returns a `*turnstile.VerifyError`. It wraps one sentinel, so `errors.Is` sorts it. Its text never holds a secret, a token, a cdata value or the raw reply:

| Sentinel | Raised when | Treat it as |
| --- | --- | --- |
| `ErrRejected` | Cloudflare answered `success: false`. | The visitor's problem: show the messages. |
| `ErrMismatch` | `success: true`, but the hostname, action or cdata didn't match, or the response lacked it. | Refuse the submission. |
| `ErrUnavailable` | A transport error, a timeout, a redirect, a status other than 200, an oversized reply or a reply that isn't valid. | Cloudflare's or the network's problem: ask the visitor to try again. |
| `ErrInvalidToken` | The token is empty, over 2048 bytes or not printable ASCII, found before any request. | The visitor's problem. |
| `ErrInvalidRemoteIP` | `RemoteIP` was given something that isn't an IP address, or the unspecified address. | A bug in your code. |
| `ErrInvalidIdempotencyKey` | `IdempotencyKey` is empty, over 36 bytes or not printable ASCII. | A bug in your code. |
| `ErrInvalidOption` | A per-call option such as `ExpectHostnames` got an entry that is empty or not printable ASCII, or a client option is invalid. | A bug in your code. |

Caller cancellation and a cancelled context also appear in the chain as `context.Canceled` or `context.DeadlineExceeded`, and the client doesn't retry them. A custom verifier builds the same errors with `turnstile.NewVerifyError(kind, codes...)`.

These sentinels come from `New`, `Widget` and `Script`, and not from `Verify`:

| Sentinel | Returned by | Cause |
| --- | --- | --- |
| `ErrMissingSecret` | `turnstile.New` | The secret is empty or not printable ASCII. |
| `ErrInvalidEndpoint` | `turnstile.New`, `WithEndpoint` | The endpoint isn't an absolute `https` URL with a host and without user info or a fragment. |
| `ErrMissingSiteKey` | `turnstile.Widget` | The site key is empty. |
| `ErrInvalidAttr` | `Widget`, `Script`, `ScriptWithOptions` | An attribute that isn't allowed or is repeated, or an invalid value. |

## The application won't start in production

When `APP_ENV` is `production`, which it also is when the variable is not set, the package refuses a setup that would let every visitor through or fail every visitor:

| Message | Cause | Fix |
| --- | --- | --- |
| `TURNSTILE_SITE_KEY is one of Cloudflare's test site keys …` | The site key is one of the [test keys](testing.md#cloudflares-test-keys). | Use the site's own key. |
| `TURNSTILE_SECRET_KEY is one of Cloudflare's test secret keys …` | The secret key is a test key, which accepts the dummy token. | Use the site's own key. |
| `TURNSTILE_SECRET_KEY is not set` | No secret key and no `Config.Verifier`. | Set the key, or install a verifier. |
| `TURNSTILE_SITE_KEY is not set: set the site key, or Config.APIOnly …` | No site key, and `APIOnly` is false. | Set the key, or set `APIOnly` for an application that renders no widget. |
| `a turnstiletest.Fake passes every token and cannot be installed in production` | `Config.Verifier` is a fake. | Install the fake only in tests. |
| `the Config.Verifier client has no secret key …` | A `*turnstile.Client` without a key, or a nil one. | Build it with `turnstile.NewSecret` and a real key. |
| `the Config.Verifier client holds one of Cloudflare's test secret keys …` | A client built with a test key. | Build it with the site's own key. |

Outside production none of these stops the application, except a malformed setting: an application without a secret key starts, and every verification fails with `missing-input-secret`. It never passes a token without checking it.

## The application won't start: the site key equals the secret key

| Message | Cause | Fix |
| --- | --- | --- |
| `TURNSTILE_SITE_KEY equals TURNSTILE_SECRET_KEY …` | The same key is in both places. | Put the public site key in `TURNSTILE_SITE_KEY`. |
| `the Config.Verifier client's secret key equals TURNSTILE_SITE_KEY …` | A client built with the key that is also the site key. | Build the client with the site's secret key. |

This check runs in every environment: the site key is printed by every widget, so the same key in both places publishes the secret.

## `ErrInvalidEndpoint` on a local server

`WithEndpoint` and `Config.Endpoint` accept only `https`. A server from `httptest.NewServer` is plaintext, so `New` fails with `ErrInvalidEndpoint`, and an application using it fails at registration. Use `httptest.NewTLSServer`, and give the client its certificate through `srv.Client()`: see [the real transport recipe](cookbook.md#real-transport).

## `ErrInvalidAttr` in a template or page

A widget or a script tag refuses an attribute rather than render it:

- A name the tag doesn't allow. The widget allows `id`, `class`, `dir`, `lang`, `title`, `role`, `tabindex`, `aria-*` and `data-*`; the script tag allows `nonce`, `crossorigin`, `integrity`, `referrerpolicy`, `id` and `data-*`.
- A name that is repeated, in any letter case. `data-sitekey`, `src`, `async` and `defer` are fixed and can't be passed.
- An `id` or a callback attribute (`data-callback` and the other `data-*-callback` attributes) whose value isn't a JavaScript identifier: `^[A-Za-z_][A-Za-z0-9_]*$`. `login-widget` is refused and `login_widget` works.
- An `onload` name in `ScriptOptions` that isn't an identifier.

In a template, the error is a render error, so the page returns a server error; an odd number of arguments to `turnstileWidget` or `turnstileScripts` is one too, and so is a widget without a site key. `turnstile.IsValidIdentifier` tells whether a name passes.

## The secret in a log or a dump

`turnstile.Secret` prints as `[REDACTED]` through `fmt`, `log/slog`, JSON and text encoding, and so does a `Config` that holds one, also as a field of your own struct. If a key shows up in a log, it was a plain string before it got there: keep it a `turnstile.Secret` from `turnstile.NewSecret` onward, and don't format the environment variable's value yourself. A `Config` with an `HTTPClient` can't be JSON-encoded at all.

## A custom response field is flashed back to the session

`laravelturnstile` excludes `cf-turnstile-response` from flashed old input automatically, but it cannot
guess a custom `data-response-field-name` (such as `challenge` in the
[shared challenge recipe](cookbook.md#shared-challenge)) or a nested path (such as
`contact.cf-turnstile-response`). Add every custom or nested field path to `Config.DontFlashFields`
when registering `laravelturnstile.New(...)`:

```go
laravelturnstile.New(func(cfg *laravelturnstile.Config) {
	cfg.DontFlashFields = []string{"challenge"}
})
```

When switching between Turnstile and `laravel-go-captcha`'s `Session().FailClosedWhenDisabled()`, test
the Turnstile branch with `turnstiletest.New()` and the CAPTCHA branch with `captchatest.Record(pkg)`
rather than `captchatest.Disable()`, because a fail-closed CAPTCHA rule rejects disabled CAPTCHA.

## No Livewire and no `wire:model`

Laravel for Go has no Livewire runtime, so the package has none. The widget refuses `wire:model`, as it refuses any attribute outside its list, and no Livewire script is added. Let the widget add its hidden `cf-turnstile-response` input to the form, or use `data-callback` with a name of a function that stores the token where your script reads it.

## Next steps

- Configure timeouts, retries, and hostnames in [Configuration](configuration.md).
- Test forms offline with `turnstiletest` in [Testing](testing.md).
- Copy end-to-end form and API recipes from the [Cookbook](cookbook.md).
