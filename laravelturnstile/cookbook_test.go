package laravelturnstile_test

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	"github.com/bowerbird-si/laravel-go-turnstile"
	"github.com/bowerbird-si/laravel-go-turnstile/laravelturnstile"
	"github.com/bowerbird-si/laravel-go-turnstile/turnstiletest"
)

// The Laravel for Go recipes of docs/cookbook.md, compiled and run. The recipes
// of the root package are in ../cookbook_test.go.

// Recipe 1: a contact form with a matching data-action, tested with turnstiletest.
// ContactRequest is the form of example_test.go: its token rule expects the action "contact".

const cookbookContactView = `<form method="post" action="/contact">
  <textarea name="message">{{ old "message" }}</textarea>
  {{ turnstileWidget "data-action" "contact" }}
  {{ turnstileScripts }}
  <button>Send</button>
</form>`

func cookbookContactApp(t *testing.T, fake *turnstiletest.Fake) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelturnstile.New(func(cfg *laravelturnstile.Config) {
			cfg.Verifier = fake
		})},
		Views: fstest.MapFS{"contact.html": &fstest.MapFile{Data: []byte(cookbookContactView)}},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/contact", func(r *web.Request) *web.Response {
					return web.View("contact", nil)
				})
				route.Post("/contact", func(r *web.Request) *web.Response {
					if _, err := r.Validate[ContactRequest](); err != nil {
						return web.Fail(err)
					}
					return web.Text("Thanks for your message.")
				})
			},
		},
	}, laraveltest.Env(map[string]string{"TURNSTILE_SITE_KEY": testSiteKey}))
}

func TestCookbookLaravelContactForm(t *testing.T) {
	t.Parallel()

	fake := turnstiletest.New()
	client := cookbookContactApp(t, fake)

	// The widget carries the action the rule expects.
	client.Get("/contact").AssertOK().
		AssertSee(`<div data-sitekey="1x00000000000000000000AA" class="cf-turnstile" data-action="contact" data-language="en"></div>`).
		AssertSee(`api.js" async defer></script>`)

	post := func(fields url.Values) *webtest.Response {
		return client.From("/contact").Post("/contact", fields)
	}
	form := func(message, token string) url.Values {
		return url.Values{"message": {message}, "cf-turnstile-response": {token}}
	}

	// A solved challenge passes, and the verifier was asked to check the action.
	post(form("hello", turnstiletest.DummyToken)).AssertOK().AssertSee("Thanks for your message.")
	calls := fake.Calls()
	if len(calls) != 1 || calls[0].Params.Expectations.Action != "contact" {
		t.Fatalf("calls = %+v, want one call that expected the action contact", calls)
	}

	// An expired token fails with its message, and the token is not in the old input.
	fake.Expire()
	post(form("hello", turnstiletest.DummyToken)).
		AssertRedirect("/contact").
		AssertInvalidMessage(tokenField, msgDuplicate).
		AssertSessionHasInput("message", "hello").
		AssertSessionMissingInput(tokenField)

	// A token solved for another action fails, with the same hidden token.
	fake.Respond(turnstile.SuccessResponse().WithAction("signup"), nil)
	post(form("hello", turnstiletest.DummyToken)).
		AssertInvalidMessage(tokenField, msgUnexpected).
		AssertSessionMissingInput(tokenField)

	// A missing token fails without asking the verifier.
	fake.Pass().Reset()
	post(url.Values{"message": {"hello"}}).AssertInvalidMessage(tokenField, msgMissing)
	if len(fake.Calls()) != 0 {
		t.Errorf("a missing token reached the verifier: %+v", fake.Calls())
	}

	// A form that fails on another field keeps the token out of the old input as well.
	post(form("", turnstiletest.DummyToken)).
		AssertInvalid("message").
		AssertSessionMissingInput(tokenField)
}

// Recipe 6: an API-only application and a verifier of your own.

// gatewayVerifier asks a service of your own whether a token passed. It is a
// stand-in for any Verifier that does not call Cloudflare itself.
type gatewayVerifier struct {
	lookup func(ctx context.Context, token string) (turnstile.Response, error)
	strict bool
}

func (g gatewayVerifier) Verify(ctx context.Context, token string, opts ...turnstile.VerifyOption) (turnstile.Response, error) {
	// Prepare checks the token and the options as the real client does, and returns what was asked for.
	params, err := turnstile.Prepare(token, opts...)
	if err != nil {
		return turnstile.Response{}, err
	}
	resp, err := g.lookup(ctx, token)
	if err != nil {
		return turnstile.Response{}, turnstile.NewVerifyError(turnstile.ErrUnavailable, turnstile.InternalError)
	}
	if g.strict {
		// Enforce the claims here, so a caller that is not the rule gets them checked too.
		if err := turnstile.CheckExpectations(resp, params.Expectations); err != nil {
			return resp, err
		}
	}
	return resp, nil
}

// cookbookSignupApp is an application that issues its own widgets elsewhere and only
// validates tokens: no site key, and a verifier of its own.
func cookbookSignupApp(t *testing.T, v laravelturnstile.Verifier) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelturnstile.New(func(cfg *laravelturnstile.Config) {
			cfg.APIOnly = true
			cfg.Verifier = v
		})},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Post("/signup", func(r *web.Request) *web.Response {
					if _, err := r.Validate[SignupRequest](); err != nil {
						return web.Fail(err)
					}
					return web.Text("welcome")
				})
				route.Post("/direct", func(r *web.Request) *web.Response {
					// Outside a validation rule, laravelturnstile.Verify passes the options to the
					// verifier and returns its answer as it is.
					_, err := laravelturnstile.Verify(r.Context(), laravelturnstile.Dummy(), turnstile.ExpectAction("signup"))
					if err != nil {
						return web.Text("rejected").WithStatus(http.StatusUnprocessableEntity)
					}
					return web.Text("accepted")
				})
			},
		},
	}, laraveltest.Env(map[string]string{"TURNSTILE_SITE_KEY": ""}))
}

// SignupRequest is validated with a rule that expects the action "signup".
type SignupRequest struct {
	Email     string `json:"email"`
	Turnstile string `json:"cf-turnstile-response"`
}

func (f *SignupRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required),
		rule.Field(&f.Turnstile, laravelturnstile.Rule().Action("signup")),
	)
}

func TestCookbookAPIOnlyWithAVerifierOfYourOwn(t *testing.T) {
	t.Parallel()

	// The answer of the service behind the verifier: a good token, but for another action.
	otherAction := func(context.Context, string) (turnstile.Response, error) {
		return turnstile.SuccessResponse().WithAction("login").WithHostname("example.com"), nil
	}
	body := func(token string) map[string]any {
		return map[string]any{"email": "visitor", tokenField: token}
	}

	for _, strict := range []bool{false, true} {
		client := cookbookSignupApp(t, gatewayVerifier{lookup: otherAction, strict: strict})

		// Through the rule, a claim that does not match always fails: the rule checks the
		// response again after the verifier, whatever the verifier did.
		res := client.PostJSON("/api/signup", body(turnstiletest.DummyToken))
		res.AssertStatus(http.StatusUnprocessableEntity)
		if got := errorMessages(t, res, tokenField); len(got) != 1 || got[0] != msgUnexpected {
			t.Errorf("strict=%v: rule messages = %q, want [%q]", strict, got, msgUnexpected)
		}

		// A direct call has no rule behind it. Only a verifier that checks the claims
		// itself turns the same answer into an error.
		direct := client.PostJSON("/api/direct", map[string]any{})
		if strict {
			direct.AssertStatus(http.StatusUnprocessableEntity)
		} else {
			direct.AssertOK().AssertSee("accepted")
		}
	}

	// The matching action passes both ways.
	matching := func(context.Context, string) (turnstile.Response, error) {
		return turnstile.SuccessResponse().WithAction("signup"), nil
	}
	cookbookSignupApp(t, gatewayVerifier{lookup: matching, strict: true}).
		PostJSON("/api/signup", body(turnstiletest.DummyToken)).AssertOK().AssertSee("welcome")
}

func TestCookbookAPIOnlyInProduction(t *testing.T) {
	t.Parallel()

	v := gatewayVerifier{lookup: func(context.Context, string) (turnstile.Response, error) {
		return turnstile.SuccessResponse(), nil
	}}
	production := map[string]string{"APP_ENV": "production", "TURNSTILE_SITE_KEY": "", "TURNSTILE_SECRET_KEY": ""}

	// A verifier of your own needs no secret key, and APIOnly needs no site key.
	apiOnly := laravelturnstile.New(func(cfg *laravelturnstile.Config) {
		cfg.APIOnly = true
		cfg.Verifier = v
	})
	if _, err := buildApp(t, apiOnly, production); err != nil {
		t.Errorf("an API-only application with a verifier did not start in production: %v", err)
	}

	// Without APIOnly, production wants a site key for the widget.
	withWidget := laravelturnstile.New(func(cfg *laravelturnstile.Config) { cfg.Verifier = v })
	if _, err := buildApp(t, withWidget, production); err == nil || !strings.Contains(err.Error(), "TURNSTILE_SITE_KEY is not set") {
		t.Errorf("production without a site key and without APIOnly: got %v, want an error that names TURNSTILE_SITE_KEY", err)
	}
}

// Recipe 7: one field, a config-selected rule, and one shared partial.
const cookbookChallengeView = `<form method="post" action="/challenge">
  <textarea name="message">{{ old "message" }}</textarea>
  {{ template "challenge" . }}
  <button>Send</button>
</form>`

const cookbookChallengePartial = `{{ if eq .ChallengeDriver "turnstile" }}
  {{ turnstileWidget "data-response-field-name" "challenge" }}
  {{ turnstileScripts }}
{{ else if eq .ChallengeDriver "captcha" }}
  <img src="{{ captchaSrc "default" }}" alt="Security code">
  <label>Security code <input name="challenge"></label>
{{ end }}
{{ with error "challenge" }}<p>{{ . }}</p>{{ end }}`

type cookbookChallengeRequest struct {
	Message   string `json:"message"`
	Challenge string `json:"challenge"`
	driver    string
}

func (f *cookbookChallengeRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Message, rule.Required),
		rule.Field(&f.Challenge, cookbookChallengeRule(f.driver)),
	)
}

func cookbookChallengeRule(driver string) validation.Rule {
	switch driver {
	case "turnstile":
		return laravelturnstile.Rule()
	// The cookbook's application adds the captcha case here. Turnstile itself
	// does not depend on the captcha module.
	default:
		panic("unsupported challenge driver: " + driver)
	}
}

func TestCookbookSharedChallengeField(t *testing.T) {
	t.Parallel()

	const driver, field = "turnstile", "challenge"
	fake := turnstiletest.New()
	client := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelturnstile.New(func(cfg *laravelturnstile.Config) {
			cfg.DontFlashFields = []string{field}
			cfg.Verifier = fake
		})},
		// The parser needs both template functions even when only one branch
		// renders. In the application the captcha package provides captchaSrc.
		ViewFuncs: func(context.Context) template.FuncMap {
			return template.FuncMap{"captchaSrc": func(string) string {
				t.Error("captchaSrc ran with Turnstile selected")
				return ""
			}}
		},
		Views: fstest.MapFS{
			"form.html":      {Data: []byte(cookbookChallengeView)},
			"challenge.html": {Data: []byte(cookbookChallengePartial)},
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/challenge", func(r *web.Request) *web.Response {
					return web.View("form", map[string]any{"ChallengeDriver": driver})
				})
				route.Post("/challenge", func(r *web.Request) *web.Response {
					form := cookbookChallengeRequest{driver: driver}
					if err := r.ValidateInto(&form); err != nil {
						return web.Fail(err)
					}
					return web.Text("Thanks for your message.")
				})
			},
		},
	}, laraveltest.Env(map[string]string{"TURNSTILE_SITE_KEY": testSiteKey}))

	client.Get("/challenge").AssertOK().
		AssertSee(`<div data-sitekey="1x00000000000000000000AA" class="cf-turnstile" data-response-field-name="challenge" data-language="en"></div>`).
		AssertSee(`api.js" async defer></script>`)

	post := func(fields url.Values) *webtest.Response {
		return client.From("/challenge").Post("/challenge", fields)
	}
	post(url.Values{"message": {"hello"}, field: {turnstiletest.DummyToken}}).
		AssertOK().AssertSee("Thanks for your message.")
	if calls := fake.Calls(); len(calls) != 1 || calls[0].Token != turnstiletest.DummyToken {
		t.Fatalf("verifier calls = %+v, want one call with the submitted token", calls)
	}

	fake.Reset()
	post(url.Values{"message": {"hello"}, turnstile.ResponseField: {turnstiletest.DummyToken}}).
		AssertRedirect("/challenge").AssertInvalidMessage(field, msgMissing)
	if len(fake.Calls()) != 0 {
		t.Fatal("a request missing the custom field reached the verifier")
	}

	fake.Fail()
	post(url.Values{"message": {"hello"}, field: {"rejected.token"}}).
		AssertRedirect("/challenge").
		AssertInvalidMessage(field, msgInvalid).
		AssertSessionHasInput("message", "hello").
		AssertSessionMissingInput(field)

	fake.Pass()
	post(url.Values{field: {turnstiletest.DummyToken}}).
		AssertRedirect("/challenge").
		AssertInvalid("message").
		AssertSessionMissingInput(field)
}
