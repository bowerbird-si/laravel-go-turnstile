// Package turnstile is a Go port of ryangjchandler/laravel-cloudflare-turnstile:
// it verifies Cloudflare Turnstile tokens server-side, renders the widget and
// script HTML tags, and provides English and Arabic validation error messages.
//
// The root package depends only on the Go standard library. For Laravel for Go
// integration (package registration, validation rule, DontFlash, and template
// functions), import github.com/bowerbird-si/laravel-go-turnstile/laravelturnstile.
// For deterministic in-memory testing, import
// github.com/bowerbird-si/laravel-go-turnstile/turnstiletest.
//
// Community package, not affiliated with Laravel.
//
// Upstream: https://github.com/ryangjchandler/laravel-cloudflare-turnstile
package turnstile
