# Turnstile threat model

The threat model and security controls are shared with `laravel-rust-turnstile`. This document records
the Go port's controls, verification tests, and fuzz targets.

## Trust boundaries

Browsers and HTTP clients submit arbitrary `cf-turnstile-response` values, forge tokens, replay spent
tokens, omit fields, send non-string payloads, spoof `X-Forwarded-For` headers, and submit oversized
bodies. The Cloudflare Turnstile secret key (`TURNSTILE_SECRET_KEY`) and verification policy are
server-side assets. Cloudflare's `siteverify` endpoint is an external network dependency subject to
timeouts, transient 5xx/429 failures, network errors, redirects, or malformed responses.

The client-side Turnstile widget is a browser gate only; security rests on server-side token
verification paired with application rate limiting.

## Controls

- **Fail-closed verification.** `Client.Verify` returns `err == nil` if and only if Cloudflare answers
  HTTP 200 with a valid UTF-8, single top-level JSON object within 64 KiB, exact lowercase `"success": true`,
  no duplicate keys (including escaped or nested names), valid empty `"error-codes"`, no trailing tokens,
  and every configured expectation matches (`parse_test.go`, `client_test.go`). Whenever `err != nil`, the
  returned `Response.Success()` is `false` and `VerifyError.Codes()` is non-empty. A nil or zero `*Client`
  fails closed with `ErrMissingSecret` (`[MissingInputSecret]`). Any `success: false` with empty
  `error-codes` fails closed with `[Unexpected]`.
- **Bounded HTTP and safe retries.** Outgoing `siteverify` calls own a cloned transport with an explicit
  connect timeout (`3s` default), drop any cookie jar, and forbid redirects (`http.ErrUseLastResponse`).
  Every call enforces a per-attempt timeout (`5s` default) covering both headers and full body reads, an
  outer monotonic total deadline (`10s` default) covering all attempts and waits, and a hard `64 KiB`
  limit (`io.LimitReader`) on response bodies. Status codes are classified before reading error bodies,
  and each body is closed and attempt context cancelled before sleeping. Retries (`3` total attempts by
  default, max `5`) run only on transient transport/body-read errors (excluding permanent TLS/x509 errors
  and caller cancellation) and HTTP `408`, `429`, or `5xx`, honoring `Retry-After` (with overflow clamping)
  capped by the remaining total budget, and reusing a single `crypto/rand` UUIDv4 `idempotency_key` across
  attempts (`client_test.go`). `WithEndpoint` enforces `https://` with no userinfo or fragment (tests use
  `httptest.NewTLSServer`).
- **Secret and token hygiene.** `Secret` stores the key behind an unexported pointer with a zero-size
  incomparable field (`_ [0]func()`) and implements `String`, `GoString`, `Format`, `LogValue`,
  `MarshalText`, and `MarshalJSON` returning `"[REDACTED]"` — as does `Client` — so neither direct
  formatting nor enclosing structs can leak the key through `fmt`, `slog`, or `encoding/json`
  (`secret_test.go`). Returned `*VerifyError` values never wrap raw `*url.Error`, transport errors, body
  snippets, secrets, tokens, or `cdata`. Tokens are validated locally before any network call (non-empty,
  at most `2048` bytes, printable ASCII). In Laravel for Go, `cf-turnstile-response` and the fields in
  `Config.DontFlashFields` are registered with `web.Errors.DontFlash`, so a token is never flashed back
  into old input. The rule checks the token as the framework hands it over, after its own
  `TrimStrings` middleware, and never trims or rewrites it itself. Production startup
  (`config.Production`) rejects Cloudflare's documented test keys and `turnstiletest.Fake`.
- **Input bounds and implicit validation.** `laravelturnstile.ValidationRule` returns `Implicit() == true`
  so the check still runs when `rule.Required` is left out (noting that `go.laravel.com`'s omitted
  `validation.Sometimes`, nil optional parent structs, and empty wildcards still skip implicit rules).
  A missing, blank, non-string, or malformed token fails cleanly without a network call.
- **Remote IP and claim binding.** Optional `remoteip` is off by default. An explicit `RemoteIP("")`
  omits it. Any other value is parsed with `netip.ParseAddr`, with IPv4-mapped IPv6 unmapped and zone
  identifiers stripped; an address that does not parse or is unspecified fails closed.
  Derived request IPs come strictly from `r.IP()` (Laravel's trusted-proxy resolution, never raw
  `X-Forwarded-For`) and are omitted when absent or unspecified. `CheckExpectations`
  runs both in `Client.Verify` and in `laravelturnstile` after any custom `Verifier`, requiring presence
  and exact match for `action` and `cdata` (redacted from errors) and ASCII case-insensitive match for
  `hostname`.
- **XSS-safe HTML rendering.** `Widget`, `Script`, and `ScriptWithOptions` enforce strict ASCII attribute
  name validation before lowercasing, per-element allowlists (rejecting `on*`, `style`, `src`, `href`,
  `wire:*`, case-insensitive duplicates, and reserved overrides), strict `^[A-Za-z_][A-Za-z0-9_]*$`
  validation (rejecting trailing newlines) for callback, `id` and `onload` names, and
  `html.EscapeString` on all
  values (`html_test.go`). `turnstileScripts` inherits `vite.CSPNonce(ctx)` lazily at render time.
  Livewire inline `<script>` generation is omitted in v0.1.

## Fuzzing and release evidence

Native Go fuzz targets in `fuzz_test.go` exercise:

- `FuzzParseResponse`: verifies strict RFC 7493 JSON decoding, duplicate-key rejection, 64 KiB bounds,
  exact lowercase boolean `success`, and fail-closed invariants.
- `FuzzValidateToken`: verifies token length, UTF-8, and printable ASCII bounds.
- `FuzzParseRetryAfter`: verifies integer delta-seconds overflow handling and HTTP-date parsing against
  an injected clock.
- `FuzzWidget` and `FuzzScript`: verify rendered markup against an independent HTML tag/attribute scanner
  confirming balanced tags, no unescaped delimiters, and no duplicate or disallowed attributes.

Before release: `scripts/kit ci` passes (including `-race`, `staticcheck`, `govulncheck`, and minimum Go
`1.27.0`), timed `go test -fuzz` runs pass with corpora committed under `testdata/fuzz/`, and an
independent `review-port` audit plus dedicated security review are recorded on the release pull request.

### Fuzz runs

Each target ran for 60 seconds on 4 December 2026 (Go 1.27.4) without a failure. The inputs Go found
are committed under `testdata/fuzz/` and run as seed corpus in every `scripts/kit ci`.

| Target | Executions | Corpus files |
| --- | --- | --- |
| `FuzzParseResponse` | 657,897 | 217 |
| `FuzzValidateToken` | 1,181,193 | 42 |
| `FuzzParseRetryAfter` | 1,276,524 | 79 |
| `FuzzWidget` | 1,686,209 | 165 |
| `FuzzScript` | 2,167,476 | 112 |
