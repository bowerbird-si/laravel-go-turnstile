package laravelturnstile_test

import (
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-turnstile/laravelturnstile"
)

// The Laravel for Go quick start: the README shows this example, and CI compiles
// it. It needs an application with a site key and a secret key, so it does not
// run on its own.
//
// A view renders the widget and the script tag:
//
//	<form method="post" action="/contact">
//	  {{ csrfField }}
//	  <textarea name="message"></textarea>
//	  {{ turnstileWidget "data-action" "contact" }}
//	  {{ turnstileScripts }}
//	  <button>Send</button>
//	</form>
//
// The visitor's failed submission redirects back with one message per Cloudflare
// error code on the cf-turnstile-response field, shown with {{error "cf-turnstile-response"}}.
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
