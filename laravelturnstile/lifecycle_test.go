package laravelturnstile_test

import (
	"net/url"
	"testing"
	"testing/fstest"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-turnstile/laravelturnstile"
	"github.com/bowerbird-si/laravel-go-turnstile/turnstiletest"
)

// TestVerifierLifecycle holds the port to the lifecycle it documents: one
// verifier per application, the one installed when the application was built.
// Every request in that application resolves the same value, and nothing
// swaps it afterwards. PHP's binding is scoped to one request instead.
func TestVerifierLifecycle(t *testing.T) {
	t.Parallel()

	installed := turnstiletest.New()
	var resolved []laravelturnstile.Verifier
	client := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelturnstile.New(func(cfg *laravelturnstile.Config) {
			cfg.Verifier = installed
		})},
		Views: fstest.MapFS{},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			route.Post("/resolve", func(r *web.Request) *web.Response {
				resolved = append(resolved, laravelturnstile.From(r.Context()))
				return web.Text("ok")
			})
		}},
	}, laraveltest.Env(map[string]string{"TURNSTILE_SITE_KEY": testSiteKey}))

	for range 3 {
		client.Post("/resolve", url.Values{}).AssertOK()
	}
	if len(resolved) != 3 {
		t.Fatalf("resolved %d verifiers, want 3", len(resolved))
	}
	for i, verifier := range resolved {
		if verifier != installed {
			t.Errorf("request %d resolved %T, want the verifier installed when the application was built", i, verifier)
		}
	}
}
