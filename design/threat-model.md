# Turnstile threat model

The threat model and security controls are shared with the Rust port of the same PHP package. This
document records the Go port's controls, the tests that verify them, and its fuzz targets.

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
  no duplicate keys (including escaped or nested names), no error codes (`error-codes` may be left out;
  when present it must be an array of strings), no trailing tokens, typed optional fields (`challenge_ts`
  a strict RFC 3339 string with an offset within ±23:59, `hostname`, `action` and `cdata` strings, and
  `metadata` an object; each may be `null`, and an empty `challenge_ts` counts as absent), and every
  configured expectation matches (`parse_test.go`, `client_test.go`).
  Whenever `err != nil`, the returned `Response.Success()` is `false` and the error's codes are
  non-empty. A failure keeps Cloudflare's codes on the response and on the error, or `[Unexpected]` on
  the error alone when Cloudflare gave none. A nil or zero `*Client` fails closed with `ErrMissingSecret`
  (`[MissingInputSecret]`).
- **Bounded HTTP and safe retries.** The client the package builds gives its `siteverify` calls a
  transport of its own with an explicit connect timeout (`3s` default); with `WithHTTPClient` the
  supplied transport is shared as it is, its dial settings and connect timeout included. Either way a
  call drops any cookie jar and forbids redirects (`http.ErrUseLastResponse`).
  Every call enforces a per-attempt timeout (`5s` default) covering both headers and full body reads, an
  outer monotonic total deadline (`10s` default) covering all attempts and waits, and a hard `64 KiB`
  limit (`io.LimitReader`) on response bodies. Status codes are classified before reading error bodies,
  and each body is closed and attempt context cancelled before sleeping. Retries (`3` total attempts by
  default, max `5`) run on HTTP `408`, `429` and `5xx` and on transport or body-read errors, except the
  permanent ones the classifier names: certificate errors, `http.ErrUseLastResponse` and the caller's
  cancellation. It excludes those known errors; it does not identify every transient one. `Retry-After`
  is honoured with overflow clamping, capped by the remaining total budget, and one `crypto/rand` UUIDv4
  `idempotency_key` is reused across attempts (`client_test.go`). One attempt is one call to
  `http.Client.Do`: an HTTP/2 transport may retry a request on its own inside that call. `WithEndpoint`
  enforces `https://` with no userinfo or fragment (tests use `httptest.NewTLSServer`).
- **Secret and token hygiene.** `Secret` stores the key behind an unexported pointer with a zero-size
  incomparable field (`_ [0]func()`) and implements `String`, `GoString`, `Format`, `LogValue`,
  `MarshalText`, and `MarshalJSON` returning `"[REDACTED]"`. `Client` does the same, and
  `laravelturnstile.Config.SecretKey` is a `Secret`, so neither direct formatting nor enclosing structs
  can leak the key through `fmt`, `slog`, or `encoding/json` (`secret_test.go`,
  `laravelturnstile/turnstile_test.go`). Returned `*VerifyError` values wrap package sentinels and
  context errors only: `NewVerifyError` turns any other error into `ErrUnavailable`, so no raw
  `*url.Error`, transport error, body snippet, secret, token, or `cdata` is reachable through an
  unwrap chain. Tokens are validated locally before any network call (non-empty, at most `2048` bytes,
  printable ASCII without spaces). In Laravel for Go, `cf-turnstile-response` and the fields in
  `Config.DontFlashFields` are registered with `web.Errors.DontFlash`, so a token is never flashed back
  into old input. The rule checks the token as the framework hands it over, after its own
  `TrimStrings` middleware, and never trims or rewrites it itself. Production startup
  (`config.Production`) rejects Cloudflare's documented test keys, `turnstiletest.Fake`, and a prebuilt
  `*turnstile.Client` that holds a test key or no key; `Client.KeyState` reports which without exposing
  the key. Startup in every environment refuses a site key that equals the secret key, the one in
  `Config.SecretKey` or the one a prebuilt client holds, because every widget prints the site key;
  `Secret.Equal` and `Client.SecretEqual` compare without exposing it. Formatting a `Config` directly,
  or through an exported field of another struct, prints such a site key as `[REDACTED]`. Two paths
  are not covered until the site key moves behind accessors: JSON encoding prints `SiteKey` as it is,
  and a `Config` in an unexported field of another struct is printed field by field, without its
  methods.
- **Input bounds and implicit validation.** `laravelturnstile.ValidationRule` returns `Implicit() == true`
  so the check still runs when `rule.Required` is left out (noting that `go.laravel.com`'s omitted
  `validation.Sometimes`, nil optional parent structs, and empty wildcards still skip implicit rules).
  A missing, blank, non-string, or malformed token fails cleanly without a network call.
- **Remote IP and claim binding.** Optional `remoteip` is off by default. An explicit `RemoteIP("")`
  omits it. Any other value is parsed with `netip.ParseAddr`, with IPv4-mapped IPv6 unmapped and zone
  identifiers stripped; an address that does not parse or is unspecified fails closed.
  Derived request IPs come strictly from `r.IP()` (Laravel's trusted-proxy resolution, never raw
  `X-Forwarded-For`) and are omitted when absent or unspecified. `CheckExpectations`
  runs in `Client.Verify` and again in the `laravelturnstile` rule after any custom `Verifier`,
  requiring presence and exact match for `action` and `cdata` (redacted from errors) and an ASCII
  case-insensitive match for `hostname`, on both operands; configured hostnames are trimmed and must be
  printable ASCII. The rule resolves its options (`Prepare`) before it calls any verifier, so an
  invalid one fails the field whatever the verifier does with it. `laravelturnstile.Verify` returns the
  verifier's answer as it is: a custom verifier is the application's trust boundary.
- **XSS-safe HTML rendering.** `Widget`, `Script`, and `ScriptWithOptions` enforce strict ASCII attribute
  name validation before lowercasing, per-element allowlists (rejecting `on*`, `style`, `src`, `href`,
  `wire:*`, case-insensitive duplicates, and reserved overrides), strict `^[A-Za-z_][A-Za-z0-9_]*$`
  validation (rejecting trailing newlines) for callback names, a widget's or a script's `id`, and `onload`
  names, and `html.EscapeString` on all values (`html_test.go`). `turnstileScripts` inherits
  `vite.CSPNonce(ctx)` lazily at render time. Livewire inline `<script>` generation is omitted in v0.1.

## Fuzzing and release evidence

Native Go fuzz targets in `fuzz_test.go` exercise:

- `FuzzParseResponse`: a reply the port accepts is one JSON object with nothing after it, seen again
  with `encoding/json`: a boolean `success` that is true, no error codes, strings for `challenge_ts`
  (RFC 3339 when set, with an offset within ±23:59), `hostname`, `action` and `cdata`, and an object for
  `metadata`. Every rejection leaves `Response.Success()` false with non-empty codes. The duplicate-key
  rule has no independent oracle; `parse_test.go` covers it with fixed inputs.
- `FuzzValidateToken`: a token is accepted exactly when it is 1 to 2048 bytes of printable ASCII
  without spaces.
- `FuzzParseRetryAfter`: accepted delta-seconds are checked against `math/big`, and a clean
  delta-seconds value or HTTP-date is never rejected. It shares digit classification and HTTP-date
  parsing with the code.
- `FuzzWidget` and `FuzzScript`: rendered markup is checked against a scanner written for the test:
  one element, unique lowercase names, quoted and escaped values, no `on*`, nothing outside each
  element's allowlist, an identifier `id`, the fixed script origin with bare `async` and `defer`, and
  the widget's site key and class. `TestHTMLFuzzOracle` feeds that scanner the markup it must refuse,
  which the renderers cannot produce and the fuzz targets never come across.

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
