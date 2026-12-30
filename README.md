# laravel-go-turnstile

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-turnstile/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-turnstile/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-turnstile) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-turnstile/) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%20146%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`ryangjchandler/laravel-cloudflare-turnstile`](https://github.com/ryangjchandler/laravel-cloudflare-turnstile):
verify Cloudflare Turnstile tokens on the server for Go and Laravel for Go, with a fail-closed validation
rule, the widget and script tags, and a test fake. The root package `turnstile` imports only the Go
standard library; `laravelturnstile` adds the Laravel for Go package and `turnstiletest` the fake. It is
tested against fixtures that the PHP package itself generates.

**Status:** alpha. Install it with `go get github.com/bowerbird-si/laravel-go-turnstile`.

## Quick start

The widget uses the current [supported language](https://developers.cloudflare.com/turnstile/reference/supported-languages/).
An explicit `data-language` wins. For unsupported languages, Cloudflare chooses the language.
For validation, put the English message in Laravel’s language JSON file as the key.
Without a translation, Arabic requests use the bundled Arabic text and other requests use English.
Explicit messages and `TURNSTILE_LOCALE` take priority.

```sh
go get github.com/bowerbird-si/laravel-go-turnstile
```

With the standard library: render the widget and the script tag, then verify the token the form sends.

```go
import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

func Example() {
	client, err := turnstile.New(
		turnstile.NewSecret(os.Getenv("TURNSTILE_SECRET_KEY")),
		turnstile.WithHostnames("example.com"),
	)
	if err != nil {
		log.Fatal(err)
	}

	// The widget and the script tag for the page.
	widget, err := turnstile.Widget(os.Getenv("TURNSTILE_SITE_KEY"),
		turnstile.Attr{Name: "data-action", Value: "contact"})
	if err != nil {
		log.Fatal(err)
	}
	script, err := turnstile.Script()
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("POST /contact", func(w http.ResponseWriter, r *http.Request) {
		_, err := client.Verify(r.Context(),
			r.PostFormValue(turnstile.ResponseField),
			turnstile.ExpectAction("contact"),
		)
		if err != nil {
			// err is nil if and only if Cloudflare's reply is trusted and matches your expectations.
			http.Error(w, turnstile.EnglishMessages().For(turnstile.Codes(err)[0]), http.StatusUnprocessableEntity)
			return
		}
		fmt.Fprintln(w, "Thanks for your message.")
	})
	http.HandleFunc("GET /contact", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<form method="post" action="/contact">`, widget, script, `<button>Send</button></form>`)
	})
	log.Fatal(http.ListenAndServe(":8080", nil))
}
```

With Laravel for Go: install the package, put the widget in the view, and add the rule to the form.

```go
import (
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-turnstile/laravelturnstile"
)

func Example() {
	pkg := laravelturnstile.New(func(cfg *laravelturnstile.Config) {
		cfg.Hostnames = []string{"example.com"}
	})

	laravel.Run(laravel.Options{
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Post("/contact", func(r *web.Request) *web.Response {
					if _, err := r.Validate[ContactRequest](); err != nil {
						return web.Fail(err)
					}
					return web.Text("Thanks for your message.")
				})
			},
		},
	})
}

// ContactRequest is a form protected by Turnstile.
type ContactRequest struct {
	Message   string `json:"message"`
	Turnstile string `json:"cf-turnstile-response"`
}

// Rules validates the form. The Turnstile rule needs no other rule: a missing or
// blank token already fails.
func (f *ContactRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Message, rule.Required),
		rule.Field(&f.Turnstile, laravelturnstile.Rule().Action("contact")),
	)
}
```

```html
<form method="post" action="/contact">
  {{ csrfField }}
  <textarea name="message"></textarea>
  {{ turnstileWidget "data-action" "contact" }}
  {{ turnstileScripts }}
  <button>Send</button>
</form>
```

Set `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY` to the keys Cloudflare gave the site. The same code is
in [`example_test.go`](example_test.go) and [`laravelturnstile/example_test.go`](laravelturnstile/example_test.go).
CI compiles both examples but does not run them, because they need Cloudflare keys and a running server.
The [guide](docs/index.md) covers the rule's options, the settings and testing.

## PHP parity

<!-- kit:parity -->
Follows [ryangjchandler/laravel-cloudflare-turnstile](https://github.com/ryangjchandler/laravel-cloudflare-turnstile) v3.0.4 (commit `37f4618ec650`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 40 | 19 | 21 | 0 | 146 | 2026-12-08 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-turnstile/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

The PHP fixtures are generated by the owner of this port's fixture set, another port of the same PHP
package, which runs it in a pinned PHP project. Both ports test against the same files, copied unchanged
into [`testdata/conformance`](testdata/conformance). Each of the 146 cases is replayed by a test that
checks the result PHP recorded as well as the port's own. The inventory is what the package does at run
time: the Laravel Boost skill bundled upstream is not part of it.

## Differences from PHP

The port keeps the client, the facade calls, the rule, the components and the fake, and changes these on
purpose. Each one is a `diverged` row in [`parity.toml`](parity.toml) with a test.

**Verification**

- **The client uses its own secret.** `turnstile.New(secret)` sends the secret it was built with on every
  call.
- **A missing secret key makes no request.** Outside production every verification fails with
  `missing-input-secret`; PHP throws when it resolves the client. A production application does not start
  without the key, unless it installs a verifier of its own.
- **The token is checked first.** The request is the same form POST with `Accept: application/json`. A
  token that is not 1 to 2048 bytes of printable ASCII, spaces excluded, is refused without a request.
  A verification that may retry carries one idempotency key, shared by its attempts; a single attempt
  sends none unless you pass one. A `remoteip` is sent when you ask for one.
- **A success reply must be well typed.** `challenge_ts`, `hostname`, `action` and `cdata` must be strings
  and `metadata` an object, or null; an empty `challenge_ts` counts as absent. A reply with another type
  there passes in PHP and fails here with `internal-error`.
- **Only a well-formed reply is trusted.** That is one HTTP 200 UTF-8 JSON object of at most 64 KiB, with
  nothing after it, no repeated key, a boolean `success` and, when `error-codes` is present, an array of
  strings. Any other reply fails with `internal-error`. PHP refuses a `success` that is not `true` as
  well, and reports a failure that carries whatever `error-codes` the reply had.
- **Unavailable means failed.** An HTTP 201 reply, an exhausted 5xx and a connection failure fail with
  `internal-error`, as in PHP. Redirects differ: PHP follows them and trusts the reply at the end; the
  port never follows one. The PHP fixtures have no timeout case, so the port's deadlines are tested on
  their own.
- **Retries are bounded.** PHP retries the replies it counts as failed, an HTTP 400, a 5xx and a redirect;
  on an HTTP 201 reply it makes one request and returns a failed verification with `internal-error`. The
  port retries only transport errors, timeouts and HTTP 408, 429 and 5xx: three attempts in all, within
  a connect, a per-attempt and a total deadline (3s, 5s and 10s by default), sharing one idempotency key.

**Responses**

- **`NewResponse(true, codes...)` is a failure.** A response that claims success and carries error codes
  at once keeps the codes and reports failure. PHP keeps `success` true.

**Validation rule**

- **A verification that did not succeed always fails.** Cloudflare's codes stay on the response, empty
  when it gave none; the error then carries `unexpected`, the message the field gets. PHP reports one
  failure per error code, so it passes.
- **The rule is implicit.** A missing or blank token fails with `missing-input-response` and no request,
  whether or not `rule.Required` is on the field.
- **Only a token is sent.** A value that is not a string, or not a token of 1 to 2048 bytes of printable
  ASCII without spaces, fails with a validation message and no request.
- **Language.** Laravel supplies the request language. Set `TURNSTILE_LOCALE` to pin the messages or supply custom messages on the rule or in the config.

**Views**

- **The script tag takes a fixed set of attributes:** `nonce`, `crossorigin`, `integrity`,
  `referrerpolicy`, `id` and `data-*`. The package sets `src`, `async` and `defer`. Values are escaped.
  Without a `nonce`, the tag carries the render's CSP nonce.
- **The widget takes a fixed set of attributes:** `id`, `class`, `dir`, `lang`, `title`, `role`,
  `tabindex`, `aria-*` and `data-*`. `data-sitekey` always comes from the configuration.
- **A missing site key is an error.** PHP renders `data-sitekey=""`; the port refuses to render the
  widget, and a production application does not start without a site key unless it renders no widget.
- **To change the markup**, an application defines a template function with the same name
  (`turnstileWidget` or `turnstileScripts`) instead of publishing a view.
- **`id` must be a JavaScript identifier** (`^[A-Za-z_][A-Za-z0-9_]*$`; a final newline is refused too),
  and it is rendered as the element's `id` attribute.
- **No Livewire.** Laravel for Go has no Livewire runtime, so `wire:model` is refused.

**Testing**

- **A fresh fake passes every well-formed token.** An empty token fails with `missing-input-response`
  before the fake is asked. PHP's fake can be installed anywhere; a production application does not
  start with this fake installed.
- **The fake holds one state.** `Pass`, `Fail` and `Expire` each replace the previous outcome.

**Wiring**

- **The client is a value, not a container binding.** `laravelturnstile.Verifier` is the interface. A
  verifier is passed through `Config.Verifier` when the application is built: no scoped lifecycle
  resolves it, and nothing swaps it once the application has started.
- **`Turnstile::fake()` has no call of its own.** A fake is installed through `Config.Verifier` when the
  application is built; it cannot replace a verifier the application already resolved.
- **The package is listed, not discovered.** It registers its hooks through `laravel.Options.Packages`;
  nothing is found from `vendor`.

The first two are `diverged` rows. The service provider's row is `covered`: its hooks do what PHP's do.

[Migrating from PHP](docs/migrating-from-php.md) maps each PHP call to its Go equivalent.

## Installation and configuration

```sh
go get github.com/bowerbird-si/laravel-go-turnstile
```

The Laravel for Go package reads `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` and seven optional
variables. A production application, and `APP_ENV` is `production` when it is not set, does not start
with one of Cloudflare's test keys, without a secret key or a verifier of its own, or without a site
key unless it renders no widget. No application starts with a site key that equals `Config.SecretKey`
or the secret of a prebuilt client.
`Config.SecretKey` is a `turnstile.Secret`, which prints and encodes as `[REDACTED]`, also inside a
`Config`. Errors never contain the key, the token or Cloudflare's reply. See the
[guide](docs/index.md): [getting started](docs/getting-started.md), [Laravel for Go](docs/laravel.md),
[configuration](docs/configuration.md) and [testing](docs/testing.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-turnstile` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
72 tests · 146 PHP fixtures · 5 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-turnstile`](https://github.com/bowerbird-si/laravel-rust-turnstile): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [ryangjchandler/laravel-cloudflare-turnstile](https://github.com/ryangjchandler/laravel-cloudflare-turnstile),
MIT. Its licence notice is in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active. Alpha, first released as `v0.1.0`. MIT licensed, see
[LICENSE](LICENSE).

Community package, not affiliated with Laravel.
