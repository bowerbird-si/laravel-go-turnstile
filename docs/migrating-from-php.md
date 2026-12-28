# Migrating from PHP

Each ryangjchandler/laravel-cloudflare-turnstile call and its Go equivalent, followed by every place where the Go port behaves differently.

## Side-by-side example

PHP (`ryangjchandler/laravel-cloudflare-turnstile`):

```php
$request->validate([
    'cf-turnstile-response' => ['required', Rule::turnstile()],
]);
```

Go (`laravel-go-turnstile`):

```go
failures, err := validation.Validate(r.Context(), &form,
	rule.Field(&form.TurnstileToken, laravelturnstile.Rule()),
)
```

The Go names live in three packages: `turnstile` (the root), `laravelturnstile` and `turnstiletest`.

## Setup

| PHP | Go |
| --- | --- |
| `composer require ryangjchandler/laravel-cloudflare-turnstile` | `go get github.com/bowerbird-si/laravel-go-turnstile` |
| `LaravelCloudflareTurnstileServiceProvider` | `laravelturnstile.New()` in `laravel.Options.Packages` |
| `'turnstile' => ['key' => env('TURNSTILE_SITE_KEY'), ...]` in `config/services.php` | Nothing: the package reads `TURNSTILE_SITE_KEY` itself |
| `services.turnstile.key` / `config('services.turnstile.key')` | `Config.SiteKey`; `laravelturnstile.SiteKey(ctx)` or `{{ turnstileSiteKey }}` to read it |
| `services.turnstile.secret` | `Config.SecretKey`, from `TURNSTILE_SECRET_KEY` |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | The same variables |
| (none) | `TURNSTILE_HOSTNAMES`, `TURNSTILE_SEND_REMOTE_IP`, `TURNSTILE_LOCALE`, `TURNSTILE_CONNECT_TIMEOUT`, `TURNSTILE_TIMEOUT`, `TURNSTILE_TOTAL_TIMEOUT`, `TURNSTILE_ATTEMPTS`: see [Configuration](configuration.md) |
| Binding your own `ClientInterface` in the container | `cfg.Verifier = yourVerifier` (a `laravelturnstile.Verifier`) |

## The client and the facade

| PHP | Go |
| --- | --- |
| `new Client($secret)` | `turnstile.New(turnstile.NewSecret(secret), opts...)`, which returns an error |
| `$client->siteverify($token)` | `client.Verify(ctx, token, opts...)`, which returns `(turnstile.Response, error)` |
| `Turnstile::siteverify($token)` | `laravelturnstile.Verify(ctx, token, opts...)` |
| `app(ClientInterface::class)` | `laravelturnstile.From(ctx)` |
| `Turnstile::dummy()`, `$client->dummy()` | `laravelturnstile.Dummy()`, `client.Dummy()` |
| `ClientInterface::RESPONSE_DUMMY_TOKEN` | `turnstile.DummyToken` (or `turnstiletest.DummyToken`) |

In PHP you test `$response->success`. In Go, test the error: it is nil if and only if the token was
verified.

```go
resp, err := client.Verify(ctx, token)
if err != nil {
	codes := turnstile.Codes(err) // never empty
	// …
}
```

## The response

| PHP | Go |
| --- | --- |
| `SiteverifyResponse` | `turnstile.Response` |
| `$response->success` | `resp.Success()` |
| `$response->errorCodes` | `resp.ErrorCodes()`, or `turnstile.Codes(err)` |
| `$response->toArray()` | `resp.ToMap()` |
| `new SiteverifyResponse($success, $errorCodes)` | `turnstile.NewResponse(success, codes...)` |
| `SiteverifyResponse::success()` | `turnstile.SuccessResponse()` |
| `SiteverifyResponse::failure($errorCodes)` | `turnstile.FailureResponse(codes...)` |

`turnstile.Response` also has `Hostname()`, `Action()`, `CData()`, `ChallengeTS()` and `Metadata()`.
`NewResponse(true, codes...)` with any code gives a failed response.

## Testing

| PHP | Go |
| --- | --- |
| `Turnstile::fake()` | `fake := turnstiletest.New()`, installed with `cfg.Verifier = fake` |
| `->pass()` | `fake.Pass()` |
| `->fail()` | `fake.Fail()`, or `fake.Fail(codes...)` for other codes |
| `->expired()` | `fake.Expire()` |
| (none) | `fake.Respond(resp, err)`, `fake.Tokens()`, `fake.Calls()`, `fake.Reset()` |

See [Testing](testing.md).

## Validation

| PHP | Go |
| --- | --- |
| `'cf-turnstile-response' => ['required', new Turnstile]` | `rule.Field(&f.Turnstile, laravelturnstile.Rule())`; `rule.Required` is not needed |
| (none) | `Rule().Action(...)`, `.CData(...)`, `.Hostnames(...)`, `.RemoteIP(...)`, `.SendRemoteIP(...)`, `.Messages(...)` |
| `cloudflare-turnstile::errors.<code>` translations, `en` and `ar` | `turnstile.EnglishMessages()`, `turnstile.ArabicMessages()`; the locale comes from `TURNSTILE_LOCALE` |
| Published translation overrides | `cfg.Messages`, or `Rule().Messages(...)` for one field |

See [Laravel for Go](laravel.md#the-rule).

## Views

| PHP | Go |
| --- | --- |
| `<x-turnstile.scripts />` | `{{ turnstileScripts }}`, or `turnstile.Script()` |
| `<x-turnstile.scripts nonce="..." />` | `{{ turnstileScripts "nonce" "..." }}`; without it, the render's CSP nonce is used |
| `<x-turnstile />` | `{{ turnstileWidget }}`, or `turnstile.Widget(siteKey)` |
| `<x-turnstile data-action="login" />` | `{{ turnstileWidget "data-action" "login" }}` |
| `data-cdata`, `data-callback`, `data-expired-callback`, `data-error-callback`, `data-theme`, `data-tabindex` | The same names, as pairs: `{{ turnstileWidget "data-theme" "dark" "data-tabindex" "1" }}` |
| `class="..."` | `"class" "..."`, added after `cf-turnstile` |
| `id="my_widget"` | `"id" "my_widget"`, rendered as the `id` attribute |
| Other attributes | `dir`, `lang`, `title`, `role`, `tabindex`, `aria-*` and `data-*` only; anything else is an error |
| `<x-turnstile wire:model="captcha" />` | No equivalent: Laravel for Go has no Livewire |
| `<x-turnstile nonce="..." />` (for the Livewire script) | No equivalent: there is no Livewire script |
| Publishing the views | A template function of your own named `turnstileWidget` or `turnstileScripts` replaces the package's |

The callback attributes take a JavaScript function name. See
[Configuration](configuration.md#the-widget-and-the-script-tag) for the exact rules.

## What behaves differently

These differences are deliberate. Each one is a `diverged` row in `parity.toml` with a test that checks
the result PHP recorded and the port's own.

**Verification**

- **The client uses its own secret.** `turnstile.New(secret)` sends the secret it was built with on every
  call. PHP's `Client` stores its constructor argument and sends `config('services.turnstile.secret')`.
- **A missing secret key makes no request.** Outside production every verification fails with
  `missing-input-secret`; PHP throws a `TypeError` when it resolves the client. A production application
  does not start without the key, unless it installs a verifier of its own.
- **The token is checked first.** The request is the same form POST with `Accept: application/json`. A
  token that is not 1 to 2048 bytes of printable ASCII, spaces excluded, is refused without a request;
  PHP forwards any string. A verification that may retry carries one idempotency key, shared by its
  attempts; a single attempt sends none unless you pass one. A `remoteip` is sent when you ask for one.
- **A success reply must be well typed.** `challenge_ts`, `hostname`, `action` and `cdata` must be strings
  and `metadata` an object, or null; an empty `challenge_ts` counts as absent. A reply with another type
  there passes in PHP and fails here with `internal-error`.
- **Only a well-formed reply is trusted.** That is one HTTP 200 UTF-8 JSON object of at most 64 KiB, with
  nothing after it, no repeated key, a boolean `success` and, when `error-codes` is present, an array of
  strings. Any other reply fails with `internal-error`. PHP reads only `success` and `error-codes`, and
  casts what it finds; it refuses a `success` that is not `true` as well, and reports a failure that
  carries whatever `error-codes` the reply had.
- **Unavailable means failed.** An HTTP 201 reply, an exhausted 5xx and a connection failure fail with
  `internal-error`, as in PHP. Redirects differ: PHP follows them and trusts the reply at the end; the
  port never follows one. The PHP fixtures have no timeout case, so the port's deadlines are tested on
  their own.
- **Retries are bounded.** With `Http::retry(3, 100)`, PHP retries the replies it counts as failed, an
  HTTP 400, a 5xx and a redirect; on an HTTP 201 reply it makes one request and returns a failed
  verification with `internal-error`. The port retries only transport errors, timeouts and HTTP 408, 429
  and 5xx: three attempts in all, within a connect, a per-attempt and a total deadline (3s, 5s and 10s
  by default), sharing one idempotency key.

**Responses**

- **`new SiteverifyResponse(true, $codes)` gives a failure here.** `turnstile.NewResponse(true, codes...)`
  keeps the codes and reports failure: a response that claims success and carries error codes at once is
  not trusted.

**Validation rule**

- **A verification that did not succeed always fails.** Cloudflare's codes stay on the response, empty
  when it gave none; the error then carries `unexpected`, the message the field gets. PHP reports one
  failure per error code, so a failure without codes passes.
- **The rule is implicit.** A missing or blank token fails with `missing-input-response` and no request,
  whether or not `rule.Required` is on the field. PHP's rule skips a value that is not present.
- **Only a token is sent.** A value that is not a string, or not a token of 1 to 2048 bytes of printable
  ASCII without spaces, fails with a validation message and no request. PHP throws a `TypeError` on `null`
  and on an array, casts other scalars, and forwards a long string.
- **Messages come from Go.** Laravel for Go has `go.laravel.com/lang`; this package does not read it
  yet. The messages are `turnstile.Messages`, chosen with `TURNSTILE_LOCALE` (`en` or `ar`) and
  replaced through `Config.Messages` or `Rule().Messages(...)`.

**Views**

- **The script tag takes a fixed set of attributes:** `nonce`, `crossorigin`, `integrity`,
  `referrerpolicy`, `id` and `data-*`. The package sets `src`, `async` and `defer`. Values are escaped.
  Without a `nonce`, the tag carries the render's CSP nonce. PHP renders every attribute it is given.
- **The widget takes a fixed set of attributes:** `id`, `class`, `dir`, `lang`, `title`, `role`,
  `tabindex`, `aria-*` and `data-*`. `data-sitekey` always comes from the configuration.
- **A missing site key is an error.** PHP renders `data-sitekey=""`; the port refuses to render the
  widget, and a production application does not start without a site key unless it renders no widget.
- **To change the markup**, an application defines a template function with the same name instead of
  publishing a view.
- **`id` must be a JavaScript identifier** (`^[A-Za-z_][A-Za-z0-9_]*$`; a final newline is refused too),
  and it is rendered as the element's `id` attribute. PHP checks the id with a regex a final newline
  passes, and leaves it off the `<div>`.
- **No Livewire.** Laravel for Go has no Livewire runtime, so `wire:model` is refused.

**Testing**

- **A fresh fake passes every well-formed token.** An empty token fails with `missing-input-response`
  before the fake is asked; PHP's fake passes it. PHP's fake can be installed anywhere; a production
  application does not start with this fake installed.
- **The fake holds one state.** `Pass`, `Fail` and `Expire` each replace the previous outcome. In PHP,
  `expired()` sets a flag that `pass()` and `fail()` do not clear.

**Wiring.** Two of these are `diverged` rows. The service provider's row is `covered`, because its hooks
do what PHP's do:

- **The client is a value, not a container binding.** `Contracts\ClientInterface` is
  `laravelturnstile.Verifier`, passed through `Config.Verifier` when the application is built. No scoped
  lifecycle resolves it, and nothing swaps it once the application has started.
- **`Turnstile::fake()` has no call of its own.** `Facades\Turnstile` is
  `laravelturnstile.Verify(ctx, token)` and `laravelturnstile.Dummy()`. A fake is installed through
  `Config.Verifier` when the application is built; it cannot replace a verifier the application already
  resolved.
- The service provider is `laravelturnstile.New()` in `laravel.Options.Packages`; nothing is discovered
  from `vendor`.

## Next steps

- Configure timeouts, hostnames, and retries in [Configuration](configuration.md).
- Fake verifications cleanly in [Testing](testing.md) or browse recipes in the [Cookbook](cookbook.md).
- Look up error codes and failure causes in [Troubleshooting](troubleshooting.md).
