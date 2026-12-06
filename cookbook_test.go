package turnstile_test

import (
	"context"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-turnstile"
	"github.com/bowerbird-si/laravel-go-turnstile/turnstiletest"
)

// The recipes of docs/cookbook.md for the root package, compiled and run. The
// Laravel for Go recipes are in laravelturnstile/cookbook_test.go.

// cbVerifier is what a handler needs: *turnstile.Client and *turnstiletest.Fake
// both implement it.
type cbVerifier interface {
	Verify(ctx context.Context, token string, opts ...turnstile.VerifyOption) (turnstile.Response, error)
}

// Recipe 2: a stdlib handler with one reusable client and errors.Is.

// contactHandler verifies the Turnstile token of a contact form post. It sorts
// a failure into the answer the visitor needs, so a Cloudflare outage never
// looks like a rejected token.
func contactHandler(v cbVerifier) http.HandlerFunc {
	messages := turnstile.EnglishMessages()
	return func(w http.ResponseWriter, r *http.Request) {
		_, err := v.Verify(r.Context(),
			r.PostFormValue(turnstile.ResponseField),
			turnstile.ExpectAction("contact"),
		)
		switch {
		case err == nil:
			_, _ = io.WriteString(w, "Thanks for your message.")
		case errors.Is(err, turnstile.ErrUnavailable):
			// Transport failure, timeout, non-200 status or a reply that cannot be trusted:
			// the visitor did nothing wrong, so ask them to try again.
			http.Error(w, "The check is unavailable. Please try again shortly.", http.StatusServiceUnavailable)
		case errors.Is(err, turnstile.ErrMismatch):
			// Cloudflare accepted the token, but it was solved for another action or hostname.
			http.Error(w, "The check does not belong to this form.", http.StatusForbidden)
		case errors.Is(err, turnstile.ErrRejected), errors.Is(err, turnstile.ErrInvalidToken):
			// One message for the first error code; Codes(err) holds all of them.
			http.Error(w, messages.For(turnstile.Codes(err)[0]), http.StatusUnprocessableEntity)
		default:
			// A setup problem: a missing secret or an invalid option. Log it; the visitor cannot fix it.
			http.Error(w, "The form cannot be checked right now.", http.StatusInternalServerError)
		}
	}
}

// cbPost sends a form post with this Turnstile token to handler.
func cbPost(handler http.Handler, token string) *httptest.ResponseRecorder {
	form := url.Values{"message": {"hello"}}
	if token != "" {
		form.Set(turnstile.ResponseField, token)
	}
	req := httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// cbSiteverify stands in for Cloudflare. The token a test submits picks the answer.
func cbSiteverify(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.PostFormValue("response") {
		case "good.token":
			_, _ = io.WriteString(w, `{"success":true,"error-codes":[],"hostname":"example.com","action":"contact"}`)
		case "expired.token":
			_, _ = io.WriteString(w, `{"success":false,"error-codes":["timeout-or-duplicate"]}`)
		case "other-form.token":
			_, _ = io.WriteString(w, `{"success":true,"error-codes":[],"hostname":"example.com","action":"signup"}`)
		default: // "outage.token"
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCookbookStdlibHandler(t *testing.T) {
	t.Parallel()

	srv := cbSiteverify(t)
	// One client for the whole process: it is immutable and safe for concurrent use.
	client, err := turnstile.New(turnstile.NewSecret("test-secret"),
		turnstile.WithHTTPClient(srv.Client()),
		turnstile.WithEndpoint(srv.URL),
		turnstile.WithHostnames("example.com"),
		turnstile.WithAttempts(2),
		turnstile.WithRetryDelay(time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	handler := contactHandler(client)

	for _, tc := range []struct {
		name  string
		token string
		code  int
		body  string
	}{
		{"solved", "good.token", http.StatusOK, "Thanks for your message."},
		{"expired", "expired.token", http.StatusUnprocessableEntity, "The response parameter has already been validated before."},
		{"another form", "other-form.token", http.StatusForbidden, "The check does not belong to this form."},
		{"outage", "outage.token", http.StatusServiceUnavailable, "The check is unavailable. Please try again shortly."},
		{"no token", "", http.StatusUnprocessableEntity, "The response parameter was not passed."},
		{"malformed token", "has a space", http.StatusUnprocessableEntity, "The response parameter is invalid or has expired."},
	} {
		rec := cbPost(handler, tc.token)
		if rec.Code != tc.code || strings.TrimSpace(rec.Body.String()) != tc.body {
			t.Errorf("%s: got %d %q, want %d %q", tc.name, rec.Code, rec.Body.String(), tc.code, tc.body)
		}
	}
}

// Recipe 3: an explicit widget with ScriptWithOptions and a CSP nonce.

var cbPage = template.Must(template.New("page").Parse(
	`<form method="post" action="/login">{{ .Widget }}<button>Log in</button></form>{{ .Script }}`))

func TestCookbookExplicitRendering(t *testing.T) {
	t.Parallel()

	const nonce = "r4nd0m" // from your CSP middleware, new for every response
	script, err := turnstile.ScriptWithOptions(
		turnstile.ScriptOptions{ExplicitRender: true, Onload: "onloadTurnstile"},
		turnstile.Attr{Name: "nonce", Value: nonce},
	)
	if err != nil {
		t.Fatal(err)
	}
	widget, err := turnstile.Widget("1x00000000000000000000AA",
		turnstile.Attr{Name: "id", Value: "login_widget"},
		turnstile.Attr{Name: "data-action", Value: "login"},
		turnstile.Attr{Name: "data-callback", Value: "onSolved"},
	)
	if err != nil {
		t.Fatal(err)
	}

	// Both values are template.HTML, so html/template writes them as they are.
	var page strings.Builder
	if err := cbPage.Execute(&page, map[string]template.HTML{"Widget": widget, "Script": script}); err != nil {
		t.Fatal(err)
	}
	want := `<form method="post" action="/login">` +
		`<div data-sitekey="1x00000000000000000000AA" class="cf-turnstile" id="login_widget" data-action="login" data-callback="onSolved"></div>` +
		`<button>Log in</button></form>` +
		`<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=onloadTurnstile&amp;render=explicit" async defer nonce="r4nd0m"></script>`
	if page.String() != want {
		t.Errorf("page:\n%s\nwant:\n%s", page.String(), want)
	}

	// A name that is not a JavaScript identifier is refused, so it cannot reach the page.
	_, err = turnstile.ScriptWithOptions(turnstile.ScriptOptions{Onload: "on-load"})
	if !errors.Is(err, turnstile.ErrInvalidAttr) {
		t.Errorf("onload %q: got %v, want ErrInvalidAttr", "on-load", err)
	}
	_, err = turnstile.Widget("1x00000000000000000000AA", turnstile.Attr{Name: "id", Value: "login-widget"})
	if !errors.Is(err, turnstile.ErrInvalidAttr) {
		t.Errorf("id %q: got %v, want ErrInvalidAttr", "login-widget", err)
	}
}

// Recipe 4: rejection, expiry, claim mismatch and a missing token with turnstiletest.

func TestCookbookTestingWithTheFake(t *testing.T) {
	t.Parallel()

	fake := turnstiletest.New()
	handler := contactHandler(fake)

	// A fresh fake passes a well-formed token, and the call records what the handler expected.
	if rec := cbPost(handler, turnstiletest.DummyToken); rec.Code != http.StatusOK {
		t.Fatalf("pass: %d %q", rec.Code, rec.Body.String())
	}
	calls := fake.Calls()
	if len(calls) != 1 || calls[0].Token != turnstiletest.DummyToken || calls[0].Params.Expectations.Action != "contact" {
		t.Fatalf("calls = %+v, want one call for the dummy token that expected the action contact", calls)
	}

	// Each setter replaces the outcome; the last one wins.
	for _, tc := range []struct {
		name   string
		set    func() *turnstiletest.Fake
		status int
		body   string
	}{
		{"rejection", func() *turnstiletest.Fake { return fake.Fail() }, 422, "The response parameter is invalid or has expired."},
		{"expiry", func() *turnstiletest.Fake { return fake.Expire() }, 422, "The response parameter has already been validated before."},
		{"claim mismatch", func() *turnstiletest.Fake {
			return fake.Respond(turnstile.SuccessResponse().WithAction("signup"), nil)
		}, 403, "The check does not belong to this form."},
		{"outage", func() *turnstiletest.Fake {
			return fake.Respond(turnstile.Response{}, turnstile.NewVerifyError(turnstile.ErrUnavailable, turnstile.InternalError))
		}, 503, "The check is unavailable. Please try again shortly."},
	} {
		tc.set()
		rec := cbPost(handler, turnstiletest.DummyToken)
		if rec.Code != tc.status || strings.TrimSpace(rec.Body.String()) != tc.body {
			t.Errorf("%s: got %d %q, want %d %q", tc.name, rec.Code, rec.Body.String(), tc.status, tc.body)
		}
	}

	// A missing token fails before the verifier records anything.
	fake.Pass().Reset()
	rec := cbPost(handler, "")
	if rec.Code != http.StatusUnprocessableEntity || strings.TrimSpace(rec.Body.String()) != "The response parameter was not passed." {
		t.Errorf("missing token: got %d %q", rec.Code, rec.Body.String())
	}
	if len(fake.Calls()) != 0 {
		t.Errorf("a missing token was recorded: %+v", fake.Calls())
	}
}

// Recipe 5: the real transport against a local TLS server.

func TestCookbookRealTransport(t *testing.T) {
	t.Parallel()

	var (
		mu    sync.Mutex
		forms []url.Values
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		mu.Lock()
		forms = append(forms, form)
		attempt := len(forms)
		mu.Unlock()
		if attempt == 1 {
			w.WriteHeader(http.StatusServiceUnavailable) // the first attempt fails; the client retries
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"success":true,"error-codes":[],"hostname":"example.com","action":"contact"}`)
	}))
	defer srv.Close()

	// srv.Client() trusts the server's certificate. WithEndpoint needs https, so a plain
	// httptest.NewServer would be refused.
	client, err := turnstile.New(turnstile.NewSecret("test-secret"),
		turnstile.WithHTTPClient(srv.Client()),
		turnstile.WithEndpoint(srv.URL),
		turnstile.WithAttempts(3),
		turnstile.WithRetryDelay(time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := client.Verify(context.Background(), "good.token",
		turnstile.ExpectAction("contact"),
		turnstile.ExpectHostnames("example.com"),
		turnstile.RemoteIP("203.0.113.9"),
	)
	if err != nil || !resp.Success() || resp.Hostname() != "example.com" {
		t.Fatalf("Verify = %v, %v", resp, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(forms) != 2 {
		t.Fatalf("the server saw %d requests, want a failed attempt and a retry", len(forms))
	}
	for i, form := range forms {
		if form.Get("secret") != "test-secret" || form.Get("response") != "good.token" || form.Get("remoteip") != "203.0.113.9" {
			t.Errorf("request %d form = %v", i, form)
		}
	}
	// Both attempts carry one idempotency key, so Cloudflare can tell a retry from a second use.
	if key := forms[0].Get("idempotency_key"); len(key) != 36 || key != forms[1].Get("idempotency_key") {
		t.Errorf("idempotency keys = %q and %q", forms[0].Get("idempotency_key"), forms[1].Get("idempotency_key"))
	}

	// A plaintext server is refused when the client is built, before any request.
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	if _, err := turnstile.New(turnstile.NewSecret("test-secret"), turnstile.WithEndpoint(plain.URL)); !errors.Is(err, turnstile.ErrInvalidEndpoint) {
		t.Errorf("plaintext endpoint: got %v, want ErrInvalidEndpoint", err)
	}
}
