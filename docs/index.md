# laravel-go-turnstile

Verify Cloudflare Turnstile tokens on the server for Go and Laravel for Go, with a validation rule, the widget and script tags, and a test fake.

It is a Go port of [`ryangjchandler/laravel-cloudflare-turnstile`](https://github.com/ryangjchandler/laravel-cloudflare-turnstile),
tested against fixtures the PHP package generates. A verification succeeds only when Cloudflare answered
HTTP 200 with `success: true` and every expectation matched; anything else fails.

The module has three packages:

| Package | What |
| --- | --- |
| `turnstile` | The client, the widget and script tags, and the messages. Standard library only. |
| `laravelturnstile` | The Laravel for Go package: settings from `TURNSTILE_*`, the rule and the template functions. |
| `turnstiletest` | An in-memory fake for tests. |

Install it with `go get github.com/bowerbird-si/laravel-go-turnstile`.

## Start

| If you want to… | Read |
| --- | --- |
| Install the package and verify a first token | [Getting started](getting-started.md) |

## Features and configuration

| If you want to… | Read |
| --- | --- |
| Use it in a Laravel for Go app: the rule, custom response fields, the views and the verifier | [Laravel for Go](laravel.md) |
| Change keys, hostnames, timeouts, retries and messages | [Configuration](configuration.md) |
| Test forms that have a Turnstile widget | [Testing](testing.md) |

## Recipes and help

| If you want to… | Read |
| --- | --- |
| Copy a worked, tested example: a contact form, switching providers with session CAPTCHA, a stdlib handler, explicit rendering and an API-only app | [Cookbook](cookbook.md) |
| Fix an error code, a sentinel error or a startup check | [Troubleshooting](troubleshooting.md) |

## Reference and migration

| If you want to… | Read |
| --- | --- |
| Find the Go equivalent of a PHP call | [Migrating from PHP](migrating-from-php.md) |

Community package, not affiliated with Laravel.
