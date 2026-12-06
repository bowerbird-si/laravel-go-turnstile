# Laravel for Go

The `laravelturnstile` package installs Turnstile in a Laravel for Go app: the validation rule, the template functions and the verifier.

## Install the package

List it in `laravel.Options.Packages`:

```go
import (
	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-turnstile/laravelturnstile"
)

laravel.Run(laravel.Options{
	Packages: []laravel.Package{
		laravelturnstile.New(func(cfg *laravelturnstile.Config) {
			cfg.Hostnames = []string{"example.com"}
		}),
	},
	// Routes, Views, …
})
```

The package reads the `TURNSTILE_*` variables when the application starts; each function passed to
`New` then changes the settings in code. `laravelturnstile.New()` with no function uses the environment
alone. [Configuration](configuration.md) lists every setting.

Registering the package:

- installs the verifier as a service: the client that calls Cloudflare, or the `Config.Verifier` you set;
- keeps `cf-turnstile-response`, and any field in `Config.DontFlashFields`, out of the old input flashed
  to the session after a failed validation, so a token is never sent back to the browser;
- adds a global middleware that keeps the visitor's IP address for `SendRemoteIP`;
- adds the template functions `turnstileWidget`, `turnstileScripts` and `turnstileSiteKey`.

An invalid setting returns an error from registration, and the application does not start. One
`Package` value can be listed in several applications: each builds its own state from its own
environment.

## The rule

Add `laravelturnstile.Rule()` to the token field of a form:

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

```go
route.Post("/contact", func(r *web.Request) *web.Response {
	if _, err := r.Validate[ContactRequest](); err != nil {
		return web.Fail(err)
	}
	return web.Text("Thanks for your message.")
})
```

A failed submission redirects back with the messages on the `cf-turnstile-response` field. Show them with
`{{error "cf-turnstile-response"}}`.

### The rule is implicit

The rule runs even when the field is missing or blank, so `rule.Required` is not needed. A missing or blank
token fails with the `missing-input-response` message, and Cloudflare is not called.

Laravel for Go trims request input before validation. A token sent with spaces around it is verified in
its trimmed form, and a token of spaces only counts as blank.

The rule then checks the value before any request:

- a value that is not a string fails with the `invalid-input-response` message (`null` counts as
  missing);
- a token that is longer than 2048 bytes, or holds a space or a byte outside printable ASCII, fails
  with the `invalid-input-response` message.

Laravel for Go still skips the rule for a field under an omitted `validation.Sometimes`, under a nil
optional parent, or behind a wildcard without matches.

### One message per error code

When Cloudflare rejects a token, the field gets one message per error code, in Cloudflare's order. A
verification that did not succeed always fails: when there is no error code, the field gets the
`unexpected` message. A hostname, action or cdata that does not match shows the `unexpected` message too.

When the error is not a verification result (a custom verifier returned some other error, or the request
was cancelled), the rule returns that error to the validator instead of a field message.

### Options

Each option returns a new rule, so they chain:

| Option | What it does |
| --- | --- |
| `Action(action)` | Cloudflare's response must carry this action: the `data-action` the widget was rendered with. A response without it fails. |
| `CData(cdata)` | The response must carry this custom data: the widget's `data-cdata`. |
| `Hostnames(hosts...)` | The response hostname must match one of these, ASCII case-insensitively, in place of `TURNSTILE_HOSTNAMES` for this field. Pass no hostname to accept any hostname for this field. |
| `RemoteIP(ip)` | Sends this address as `remoteip`, whatever `SendRemoteIP` says. `""` sends none. An address that is not an IP makes every verification of the field fail with the `bad-request` message. |
| `SendRemoteIP(send)` | Sends the visitor's IP address for this field (`true`) or never (`false`), in place of the application's setting. |
| `Messages(messages)` | Replaces the messages for this field. |

```go
rule.Field(&f.Turnstile, laravelturnstile.Rule().
	Action("login").
	Hostnames("example.com", "www.example.com").
	SendRemoteIP(true))
```

The visitor's IP address is the one Laravel for Go resolved through its trusted proxies. When it is
missing or not a usable address, none is sent.

The rule checks its options before it calls any verifier, and checks the action, cdata and hostname
again after the verifier answers, so a custom verifier cannot skip them. `laravelturnstile.Verify` does
neither: see [Verify in code](#verify-in-code).

### Key problems are logged

A problem with the secret key is for the operator, not the visitor, so the rule also logs an error with
`log/slog`, with the field path:

- when no secret key is configured: `turnstile: no secret key is configured, so every verification fails`;
- when Cloudflare answers `missing-input-secret` or `invalid-input-secret`: `turnstile: Cloudflare rejected
  the secret key`, with those codes.

The key is never logged. The visitor sees the matching message.

## Views

The package adds three template functions:

```html
<form method="post" action="/login">
  {{ csrfField }}
  {{ turnstileWidget "data-action" "login" "data-theme" "dark" "class" "mt-4" }}
  <button>Log in</button>
</form>
{{ turnstileScripts }}
```

- `turnstileWidget` renders the widget container with the application's site key:
  `<div data-sitekey="…" class="cf-turnstile mt-4" data-action="login" data-theme="dark"></div>`.
- `turnstileScripts` renders the script tag for Cloudflare's `api.js`.
- `turnstileSiteKey` returns the site key, or `""` when none is set, for widgets you render yourself.

Attributes come as name and value pairs. An odd number of arguments is an error. The widget accepts `id`,
`class`, `dir`, `lang`, `title`, `role`, `tabindex`, `aria-*` and `data-*`; the script tag accepts `nonce`,
`crossorigin`, `integrity`, `referrerpolicy`, `id` and `data-*`, and its `id` must be a JavaScript
identifier. [Configuration](configuration.md#the-widget-and-the-script-tag)
has the exact rules. A refused attribute, or a widget without a site key, is a template error, so the
page fails to render.

### Use a custom response field

Set `data-response-field-name` to change the name of the input that Cloudflare adds to the form:

```html
{{ turnstileWidget "data-response-field-name" "challenge" }}
```

Bind the rule to a field tagged `json:"challenge"`, show its errors with `{{ error "challenge" }}`,
and set `cfg.DontFlashFields = []string{"challenge"}` in your `laravelturnstile.New`
configuration. The default `cf-turnstile-response` is always excluded from flashed input,
but a custom field needs that explicit entry.

To share the field with another provider, let the application select a `validation.Rule`
in parameterless `Rules()` and render the matching widget from one partial. The
[shared challenge recipe](cookbook.md#shared-challenge) shows the rule, partial and
test setup for Turnstile and session CAPTCHA.

### CSP nonce

When the render's context holds a CSP nonce, `turnstileScripts` puts it on the script tag. A `"nonce"`
pair you pass wins:

```html
{{ turnstileScripts }}
{{ turnstileScripts "nonce" "r4nd0m" }}
```

### Replace the markup

To render different markup, give the application a template function with the same name. It replaces
the package's:

```go
laravel.Options{
	Packages: []laravel.Package{laravelturnstile.New()},
	ViewFuncs: func(ctx context.Context) template.FuncMap {
		return template.FuncMap{
			"turnstileWidget": func(pairs ...string) template.HTML {
				return template.HTML(`<div class="cf-turnstile" data-sitekey="…"></div>`)
			},
		}
	},
}
```

Your function then renders the attributes itself, and escapes them.

## Verify in code

Outside a form, use the application's verifier directly. The functions that take a context need one
from the application, such as a request's `r.Context()`:

| Function | What |
| --- | --- |
| `laravelturnstile.Verify(ctx, token, opts...)` | Verifies `token` with the application's verifier. Takes the root package's [per-call options](configuration.md#per-call-options). |
| `laravelturnstile.From(ctx)` | The application's verifier: the client that calls Cloudflare, or `Config.Verifier`. |
| `laravelturnstile.SiteKey(ctx)` | The site key, or `""`. |
| `laravelturnstile.Dummy()` | The token Cloudflare's test site keys produce, `XXXX.DUMMY.TOKEN.XXXX`. |

```go
resp, err := laravelturnstile.Verify(r.Context(), token, turnstile.ExpectAction("signup"))
if err != nil {
	return web.Fail(err)
}
log.Println(resp.Hostname())
```

`Verify` passes its options to the verifier and returns its answer as it is: it does not check the claims
again, and does not apply `TURNSTILE_HOSTNAMES` itself. The client that calls Cloudflare does both, so a
custom verifier must check them on its own. `From` and the functions that use it panic when the context
carries no application that installed the package: that is a setup mistake.

## No Livewire

Laravel for Go has no Livewire runtime. `wire:model` is refused by the widget, and there is no Livewire
script. Bind the token with the `cf-turnstile-response` field the widget adds to its form, or use the
widget's `data-callback`.
