# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

### Added

- The `turnstile` package, with no dependencies outside the Go standard library:
  `Client` verifies tokens with Cloudflare's siteverify API within connect, per-attempt and total
  deadlines, retries only transient failures with one idempotency key, and fails closed on every
  reply it cannot trust; `Secret` keeps the key out of formatting, logging and encoding;
  `ParseResponse` decodes a reply strictly; `Widget` and `Script` render the widget and script tags
  from an attribute allowlist; `Messages` carries the English and Arabic validation messages.
- `turnstiletest.Fake`, an in-memory verifier whose `Pass`, `Fail`, `Expire` and `Respond` each
  replace the previous outcome.
- The `laravelturnstile` package: `New` and `Register` read the `TURNSTILE_*` variables, `Rule()` is
  the implicit validation rule with action, cdata, hostname and remote IP options, and
  `turnstileWidget`, `turnstileScripts` and `turnstileSiteKey` are template functions.
- The 146 shared PHP parity fixtures, each replayed by a conformance test.
