# Configuration

Every setting of the Laravel for Go package and of the root client, with its default and the values it accepts.

## Widget and message languages

The widget uses the current [supported language](https://developers.cloudflare.com/turnstile/reference/supported-languages/).
An explicit `data-language` wins. For unsupported languages, Cloudflare chooses the language.
For validation, put the English message in Laravel’s language JSON file as the key.
Without a translation, Arabic requests use the bundled Arabic text and other requests use English.
Explicit messages and `TURNSTILE_LOCALE` take priority.

## Environment variables

`laravelturnstile.New` reads these when the application starts. A blank value counts as unset.

| Variable | Default | What |
| --- | --- | --- |
| `TURNSTILE_SITE_KEY` | none | The public site key the widget renders. |
| `TURNSTILE_SECRET_KEY` | none | The secret key sent to Cloudflare. |
| `TURNSTILE_HOSTNAMES` | none (any hostname) | Comma-separated hostnames; a successful verification must come from one of them. A blank value counts as unset; a value with an empty entry, such as `a,,b`, is a configuration error. |
| `TURNSTILE_SEND_REMOTE_IP` | `false` | Send the visitor's IP address with each verification. |
| `TURNSTILE_LOCALE` | Request language | The language of the messages: `ar` (or a tag such as `ar-EG` or `ar_EG`) for Arabic; any other value gives English. |
| `TURNSTILE_CONNECT_TIMEOUT` | `3s` | How long connecting to Cloudflare may take. |
| `TURNSTILE_TIMEOUT` | `5s` | How long one attempt may take, reading the reply included. |
| `TURNSTILE_TOTAL_TIMEOUT` | `10s` | How long one verification may take across all its attempts and waits. |
| `TURNSTILE_ATTEMPTS` | `3` | How many attempts a verification makes in all, from 1 to 5. |

Durations use Go's syntax (`5s`, `250ms`) and must be positive. `TURNSTILE_SEND_REMOTE_IP` accepts `true`,
`1`, `on` and `yes`, or `false`, `0`, `off` and `no`. A value that does not parse is reported as a
configuration error when the application starts. A value of `null`, `(null)`, `empty` or `(empty)`, in
any letter case, counts as unset, as the framework reads it.

These four settings apply to the client the package builds to call Cloudflare, not to a
`Config.Verifier`. For that client, the timeouts must satisfy connect ≤ per attempt ≤ total and the
attempts must be from 1 to 5; otherwise the application does not start.

The three timeouts bound how long a verification waits for Cloudflare, not when `Verify` returns. A
reply whose body arrives before its attempt's deadline is judged on its content, pass or refusal; one
that does not arrive in time is a failed attempt. That holds for the package's own transport; a
transport you inject with `WithHTTPClient` has to honour the request's cancellation itself, as
[below](#the-root-client) says.

## Config

Each function passed to `laravelturnstile.New` receives the `Config` after the environment was read, and
can change any field:

```go
laravelturnstile.New(func(cfg *laravelturnstile.Config) {
	cfg.Hostnames = []string{"example.com", "www.example.com"}
	cfg.SendRemoteIP = true
	cfg.Attempts = 2
})
```

| Field | Environment | What |
| --- | --- | --- |
| `SiteKey` | `TURNSTILE_SITE_KEY` | The public site key. |
| `SecretKey` | `TURNSTILE_SECRET_KEY` | The secret key, a `turnstile.Secret` that prints and encodes as `[REDACTED]`. Build it with `turnstile.NewSecret`. |
| `Hostnames` | `TURNSTILE_HOSTNAMES` | Allowed response hostnames, matched ASCII case-insensitively. Each entry is trimmed and must then be printable ASCII and not empty. |
| `SendRemoteIP` | `TURNSTILE_SEND_REMOTE_IP` | Send the visitor's IP address, as Laravel for Go resolved it through its trusted proxies. |
| `Messages` | `TURNSTILE_LOCALE` | The validation messages. See [Messages](#messages). |
| `ConnectTimeout` | `TURNSTILE_CONNECT_TIMEOUT` | See the table above. |
| `Timeout` | `TURNSTILE_TIMEOUT` | See the table above. |
| `TotalTimeout` | `TURNSTILE_TOTAL_TIMEOUT` | See the table above. |
| `Attempts` | `TURNSTILE_ATTEMPTS` | See the table above. |
| `DontFlashFields` | code only | Further input paths that hold tokens, such as `contact.cf-turnstile-response`, kept out of flashed old input. `cf-turnstile-response` is always kept out. |
| `Verifier` | code only | Replaces the client that calls Cloudflare: a test fake, a verifier of your own, or a `*turnstile.Client` you built yourself. The keys are then not required. Production has rules for what it accepts; see [What production requires](#what-production-requires). |
| `Endpoint` | code only | Replaces Cloudflare's siteverify URL. It must be an `https` URL with a host and no user info or fragment. |
| `HTTPClient` | code only | The `*http.Client` for siteverify requests. Tests pass the client of an `httptest.NewTLSServer` together with `Endpoint`. |
| `APIOnly` | code only | The application renders no widget and validates tokens issued elsewhere, so `SiteKey` is not required. |

`Config` prints with the secret key redacted, and with a site key that equals a secret key it holds
redacted too: its own, or the one of a prebuilt client. That holds when the `Config` is formatted
directly or through an exported field of one of your structs. Two paths are not covered until the site
key moves behind accessors, in the next minor: JSON encoding prints `SiteKey` as it is, and a `Config`
kept in an unexported field of one of your structs is printed field by field, because Go does not call
its methods there. A `Config` with an `HTTPClient` cannot be JSON-encoded at all. Never paste a secret
into the site key's place: registration refuses it.

`Endpoint`, `HTTPClient`, the timeouts and the attempts apply only when the package builds the client:
not when `Verifier` is set, and not when the secret key is missing outside production.

## Keys that must differ

The application does not start, in any environment, when the site key equals the secret key: the one in
`Config.SecretKey`, or the one a `*turnstile.Client` set as `Verifier` holds. The site key is printed by
every widget, so a key pasted into both places would publish the secret on every page.

## What production requires

`APP_ENV` is `production` when the variable is not set. In production, the application does not start
when:

- `TURNSTILE_SECRET_KEY` is missing and no `Config.Verifier` is set;
- `TURNSTILE_SITE_KEY` is missing and `Config.APIOnly` is false;
- either key is one of Cloudflare's [test keys](testing.md#cloudflares-test-keys);
- `Config.Verifier` is a `*turnstile.Client` built with one of Cloudflare's test secret keys, or without
  a key;
- `Config.Verifier` is a `turnstiletest.Fake`.

Outside production, an application without a secret key starts, and every verification fails with
`missing-input-secret` without a request, until a key is set.

When the package builds the client, a secret key that is not printable ASCII without spaces stops the
application.

## Messages

The rule's messages come from `turnstile.Messages`, a map from error code to text. The package ships the
PHP package's English and Arabic messages:

| Code | English |
| --- | --- |
| `missing-input-secret` | The secret parameter was not passed. |
| `invalid-input-secret` | The secret parameter was invalid or did not exist. |
| `missing-input-response` | The response parameter was not passed. |
| `invalid-input-response` | The response parameter is invalid or has expired. |
| `bad-request` | The request was rejected because it was malformed. |
| `timeout-or-duplicate` | The response parameter has already been validated before. |
| `internal-error` | An internal error happened while validating the response. |
| `unexpected` | An unexpected error occurred. |

A code without a message, such as `response-mismatch` or a code Cloudflare adds later, gets the
`unexpected` message.

To change the wording, start from a copy and replace entries:

```go
messages := turnstile.EnglishMessages()
messages[turnstile.TimeoutOrDuplicate] = "This check has expired. Please try again."

laravelturnstile.New(func(cfg *laravelturnstile.Config) {
	cfg.Messages = messages
})
```

`turnstile.EnglishMessages()`, `turnstile.ArabicMessages()` and `turnstile.MessagesForLocale(locale)`
each return a fresh copy. `Rule().Messages(messages)` replaces the messages for one field.

## The root client

`turnstile.New(secret, opts...)` builds a `*turnstile.Client`. It is immutable and safe for concurrent use.
`New` fails with `ErrMissingSecret` when the secret is empty or not printable ASCII, with
`ErrInvalidEndpoint` for a bad endpoint, and with `ErrInvalidOption` for any other invalid option.

| Option | Default | Accepts |
| --- | --- | --- |
| `WithHTTPClient(c)` | the package's own transport | A non-nil `*http.Client`. |
| `WithConnectTimeout(d)` | 3s | More than zero, and at most the per-attempt timeout. |
| `WithTimeout(d)` | 5s | More than zero, and at most the total timeout. Covers the headers and the whole reply. |
| `WithTotalTimeout(d)` | 10s | More than zero, and at least the per-attempt timeout. Covers all attempts and the waits between them. |
| `WithAttempts(n)` | 3 | 1 to 5, the first attempt included. |
| `WithRetryDelay(d)` | 100ms | Zero or more. |
| `WithEndpoint(url)` | Cloudflare's siteverify URL | An `https` URL with a host and no user info or fragment. |
| `WithHostnames(hosts...)` | none (any hostname) | Each entry is trimmed and must be non-empty printable ASCII. Matched ASCII case-insensitively. |

`WithHTTPClient` copies the client you pass: the copy drops its cookie jar, never follows a redirect and
clears `Timeout`, because the package sets deadlines on each request. The transport stays shared, with
its proxy and dial settings, and must honour context cancellation. `WithConnectTimeout` applies to the
package's own transport; with `WithHTTPClient`, your transport's dial settings apply.

One attempt is one call to the client's `Do`. An HTTP/2 transport can retry a request on its own inside
that call, so the wire can carry more requests than attempts.

### How a verification runs

- The token is checked first: it must be 1 to 2048 bytes of ASCII from `!` to `~`, so without spaces.
  Otherwise `Verify` fails with `missing-input-response` (empty) or `invalid-input-response`, without a
  request. The token is never trimmed.
- The request is a form POST with `Accept: application/json`, carrying the secret and the token, plus the
  idempotency key and `remoteip` when there is one.
- HTTP 408, 429 and 5xx are retried, and so are transport errors and timeouts, except certificate errors
  and your own cancellation. Between attempts the client waits the retry delay, or longer when Cloudflare
  sends `Retry-After`, as long as the total deadline allows.
- When more than one attempt is allowed and you pass no key, `Verify` generates one random UUIDv4
  idempotency key per call, and its retries reuse it. With one attempt it sends no key unless you pass
  one.
- Redirects are never followed. A reply larger than 64 KiB fails with `internal-error`.
- Any other status than 200 fails with `internal-error`. So does a reply that is not one well-formed
  JSON object: a boolean `success`; `error-codes`, when present, an array of strings; and optional
  fields that are strings when present (`challenge_ts` an RFC 3339 timestamp with an offset within
  ±23:59, then `hostname`, `action` and `cdata`), with `metadata` an object. Each optional field may also
  be `null`; an empty `challenge_ts` counts as absent.
- A failure keeps Cloudflare's codes, unknown ones included, on the response and on the error. When
  Cloudflare gave none, the response has none and the error carries `unexpected`.

## Per-call options

`Verify` takes options for one call. An invalid one fails the call before any request.

| Option | What | When invalid |
| --- | --- | --- |
| `RemoteIP(ip)` | Sends the visitor's address as `remoteip`. Off by default; `""` sends none. An IPv4-mapped IPv6 address is sent as IPv4, and a zone is dropped. | Not an IP address, or an unspecified one (`0.0.0.0`, `::`): `ErrInvalidRemoteIP`, code `bad-request`. |
| `IdempotencyKey(key)` | Uses your key instead of a generated one: 1 to 36 ASCII bytes from `!` to `~`, such as a UUID. | `ErrInvalidIdempotencyKey`, code `bad-request`. |
| `ExpectAction(action)` | The response must carry exactly this action. `""` checks nothing. | |
| `ExpectCData(cdata)` | The response must carry exactly this cdata. `""` checks nothing. | |
| `ExpectHostnames(hosts...)` | Replaces the client's hostnames for this call, after trimming each entry. With no hosts, this call checks no hostname. | An entry that is empty or not printable ASCII once trimmed: `ErrInvalidOption`, code `internal-error`. |

A failed expectation, or an expected claim that is missing from the response, fails with
`ErrMismatch` and the code `response-mismatch`. The error names which claim failed, never its value.

```go
resp, err := client.Verify(ctx, token,
	turnstile.RemoteIP(visitorIP),
	turnstile.ExpectAction("login"),
)
```

Pass the visitor's address as your proxy setup resolves it. `http.Request.RemoteAddr` holds a port, so
split it off first. In Laravel for Go, `SendRemoteIP` does this for you, and leaves out an address that
is missing or unspecified.

## The widget and the script tag

`turnstile.Widget(siteKey, attrs...)` renders `<div data-sitekey="…" class="cf-turnstile …"></div>`:

- The site key must not be empty (`ErrMissingSiteKey`), and `data-sitekey` cannot be passed.
- Allowed attributes: `id`, `class`, `dir`, `lang`, `title`, `role`, `tabindex`, `aria-*` (lowercase
  letters and hyphens) and `data-*` (lowercase letters, digits and hyphens).
- `id` and the callback attributes (`data-callback`, `data-expired-callback`, `data-error-callback`,
  `data-timeout-callback`, `data-before-interactive-callback`, `data-after-interactive-callback`,
  `data-unsupported-callback`) must be JavaScript identifiers: `^[A-Za-z_][A-Za-z0-9_]*$`.
- `class` is added after `cf-turnstile`.

`turnstile.Script(attrs...)` renders the `<script>` tag for Cloudflare's `api.js`, with `async` and
`defer`. Allowed attributes: `nonce`, `crossorigin`, `integrity`, `referrerpolicy`, `id` and `data-*`.
`id` must be a JavaScript identifier, as a widget's must. `src`, `async` and `defer` cannot be passed.

`turnstile.ScriptWithOptions(opts, attrs...)` does the same and adds query parameters to the script URL:
`ExplicitRender: true` adds `render=explicit`, and `Onload: "name"` adds `onload=name`, where the name
must be a JavaScript identifier.

For both, attribute names are matched case-insensitively and written in lowercase. A name that is not
allowed, a repeated name or an invalid value fails with `ErrInvalidAttr`. Every value is HTML-escaped.
