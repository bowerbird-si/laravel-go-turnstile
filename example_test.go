package turnstile_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

// The quick start: the README shows this example, and CI compiles it. It needs a
// site key and a secret key from Cloudflare, so it does not run on its own.
func Example() {
	client, err := turnstile.New(
		turnstile.NewSecret(os.Getenv("TURNSTILE_SECRET_KEY")),
		turnstile.WithHostnames("example.com"),
	)
	if err != nil {
		log.Fatal(err)
	}

	// The widget and the script tag for the page.
	widget, err := turnstile.Widget(os.Getenv("TURNSTILE_SITE_KEY"),
		turnstile.Attr{Name: "data-action", Value: "contact"})
	if err != nil {
		log.Fatal(err)
	}
	script, err := turnstile.Script()
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("POST /contact", func(w http.ResponseWriter, r *http.Request) {
		_, err := client.Verify(r.Context(),
			r.PostFormValue(turnstile.ResponseField),
			turnstile.ExpectAction("contact"),
		)
		if err != nil {
			// err is nil if and only if Cloudflare's reply is trusted and matches your expectations.
			http.Error(w, turnstile.EnglishMessages().For(turnstile.Codes(err)[0]), http.StatusUnprocessableEntity)
			return
		}
		fmt.Fprintln(w, "Thanks for your message.")
	})
	http.HandleFunc("GET /contact", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<form method="post" action="/contact">`, widget, script, `<button>Send</button></form>`)
	})
	log.Fatal(http.ListenAndServe(":8080", nil))
}

// A verification against a siteverify endpoint. err is nil if and only if
// Cloudflare accepted the token and the expectations matched.
func ExampleClient_Verify() {
	// Stands in for https://challenges.cloudflare.com/turnstile/v0/siteverify.
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("response") == "an-expired-token" {
			w.Write([]byte(`{"success":false,"error-codes":["timeout-or-duplicate"]}`))
			return
		}
		w.Write([]byte(`{"success":true,"error-codes":[],"hostname":"example.com","action":"contact"}`))
	}))
	defer endpoint.Close()

	client, err := turnstile.New(
		turnstile.NewSecret("0x4AAAAAAA-your-secret-key"),
		turnstile.WithHTTPClient(endpoint.Client()),
		turnstile.WithEndpoint(endpoint.URL),
	)
	if err != nil {
		log.Fatal(err)
	}

	result, err := client.Verify(context.Background(), "the-token-from-the-form",
		turnstile.ExpectAction("contact"), turnstile.RemoteIP("203.0.113.9"))
	fmt.Println(err == nil, result.Hostname(), result.Action())

	_, err = client.Verify(context.Background(), "an-expired-token")
	fmt.Println(errors.Is(err, turnstile.ErrRejected), turnstile.Codes(err))
	// Output:
	// true example.com contact
	// true [timeout-or-duplicate]
}

// The widget container and the script tag.
func ExampleWidget() {
	widget, err := turnstile.Widget("1x00000000000000000000AA",
		turnstile.Attr{Name: "data-theme", Value: "dark"},
		turnstile.Attr{Name: "class", Value: "mt-4"},
	)
	if err != nil {
		log.Fatal(err)
	}
	script, err := turnstile.Script(turnstile.Attr{Name: "nonce", Value: "r4nd0m"})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(widget)
	fmt.Println(script)
	// Output:
	// <div data-sitekey="1x00000000000000000000AA" class="cf-turnstile mt-4" data-theme="dark"></div>
	// <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer nonce="r4nd0m"></script>
}
