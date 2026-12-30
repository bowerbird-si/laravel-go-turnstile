# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.5.0] - 2026-12-30

### Changed

- **Breaking:** Laravel widgets and validation messages now follow the current language by default.

### Migration from 0.4

Before, the browser selected the widget language and messages defaulted to English.
After upgrading, pass `data-language="auto"` and set `TURNSTILE_LOCALE=en` to retain those defaults.

The widget uses the current [supported language](https://developers.cloudflare.com/turnstile/reference/supported-languages/).
An explicit `data-language` wins. For unsupported languages, Cloudflare chooses the language.
For validation, put the English message in Laravel’s language JSON file as the key.
Without a translation, Arabic requests use the bundled Arabic text and other requests use English.
Explicit messages and `TURNSTILE_LOCALE` take priority.

## [0.4.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.3

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-turnstile v0.3.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-turnstile@v0.4.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-turnstile v0.4.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.3.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-turnstile v0.2.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-turnstile@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-turnstile v0.3.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-11

Requires go.laravel.com v0.3.0 (was v0.2.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.3.0 (was v0.2.0).

### Security

- Update the suggested Go toolchain to 1.27.5 and `golang.org/x/net` to v0.64.0.
  The minimum Go version remains 1.27.

### Migration from 0.1

Before:

```go
require (
    github.com/bowerbird-si/laravel-go-turnstile v0.1.1
    go.laravel.com v0.2.0
)
```

After:

```go
require (
    github.com/bowerbird-si/laravel-go-turnstile v0.2.0
    go.laravel.com v0.3.0
)
```

To update both requirements, run:

```shellscript
go get github.com/bowerbird-si/laravel-go-turnstile@v0.2.0 go.laravel.com@v0.3.0
go mod tidy
```

No package API or configuration changes are required.

## [0.1.1] - 2026-12-08

### Added

- Document custom response fields and how to switch a form between Turnstile and session CAPTCHA without a bridge module.

### Fixed

- An application does not start when its site key equals its secret key, the one from `Config.SecretKey` or the one a prebuilt client holds: the site key is printed by every widget. `Secret.Equal` and `Client.SecretEqual` make the comparison.
- A `Config` prints a site key that equals a secret key it holds, its own or a prebuilt client's, as `[REDACTED]` when it is formatted, so a `Config` logged before the application is refused shows no key. JSON encoding and a `Config` in an unexported field are not covered; the configuration guide says so.

## [0.1.0] - 2026-12-06

### Added

- The `turnstile` package, with no dependencies outside the Go standard library:
  - `Client` verifies tokens with Cloudflare's siteverify API within connect, per-attempt and total
    deadlines, retries HTTP 408, 429 and 5xx and transport failures with one idempotency key, and fails
    closed on every reply it cannot trust;
  - `Secret` keeps a key out of formatting, logging and encoding, as `Client` does;
  - `ParseResponse` decodes a reply strictly;
  - `Widget`, `Script` and `ScriptWithOptions` render the widget and script tags from an attribute
    allowlist;
  - `Messages` carries the English and Arabic validation messages.
- `turnstiletest.Fake`, an in-memory verifier whose `Pass`, `Fail`, `Expire` and `Respond` each
  replace the previous outcome.
- The `laravelturnstile` package: `New` and `Register` read the `TURNSTILE_*` variables, `Rule()` is
  the implicit validation rule with action, cdata, hostname and remote IP options, and
  `turnstileWidget`, `turnstileScripts` and `turnstileSiteKey` are template functions.
- `Rule()` checks its options before it calls any verifier, and checks the action, cdata and hostname
  again after the verifier answers. `Rule().Hostnames()` with no hostname accepts any hostname for that
  field, in place of the application's list.
- `turnstileScripts` uses the render's CSP nonce, and a `nonce` pair passed to it wins over that.
- A production application does not start with one of Cloudflare's test keys, with the test fake, with
  a prebuilt client that holds a test key or no key, or without a secret key or a verifier of its own.
- A failed validation never sends the token back to the browser: `cf-turnstile-response` is kept out of
  the flashed old input, as are the fields in `Config.DontFlashFields`.
- `TURNSTILE_HOSTNAMES` with an empty entry is a configuration error, not an empty list that accepts
  any hostname.
- A `challenge_ts` with an offset beyond ±23:59 is refused.
- The 146 shared PHP parity fixtures, each replayed by a conformance test that checks the result PHP
  recorded as well as the port's.
- Fuzz targets for the reply decoder, the token check, `Retry-After` and both renderers, with their
  corpora under `testdata/fuzz`.
