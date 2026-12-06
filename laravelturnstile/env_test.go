package laravelturnstile_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-turnstile/laravelturnstile"
)

// TestHostnamesFromEnvironment checks the TURNSTILE_HOSTNAMES forms: a value
// with an empty entry stops the application instead of switching the hostname
// check off, a blank value is unset, and a good list is trimmed and enforced.
func TestHostnamesFromEnvironment(t *testing.T) {
	t.Parallel()

	for _, value := range []string{" , , ", "example.com, ,www.example.com", "example.com,", ",example.com"} {
		_, err := buildApp(t, laravelturnstile.New(), map[string]string{"TURNSTILE_HOSTNAMES": value})
		if err == nil || !strings.Contains(err.Error(), "TURNSTILE_HOSTNAMES") {
			t.Errorf("TURNSTILE_HOSTNAMES=%q: error = %v, want a TURNSTILE_HOSTNAMES error", value, err)
		}
	}

	hostname := "other.example"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"error-codes":[],"hostname":"` + hostname + `"}`))
	}))
	defer srv.Close()

	// A blank value counts as unset: any hostname is accepted.
	client := newApp(t, appOptions{
		pkg: withServer(srv),
		env: map[string]string{"TURNSTILE_HOSTNAMES": "   "},
	})
	client.PostJSON("/api/contact", jsonForm("a.real.token")).AssertOK()

	// A good list is trimmed, and enforced against the answer.
	client = newApp(t, appOptions{
		pkg: withServer(srv),
		env: map[string]string{"TURNSTILE_HOSTNAMES": " example.com , www.example.com "},
	})
	client.PostJSON("/api/contact", jsonForm("a.real.token")).
		AssertStatus(http.StatusUnprocessableEntity).AssertInvalidMessage(tokenField, msgUnexpected)
	hostname = "Example.COM"
	client.PostJSON("/api/contact", jsonForm("a.real.token")).AssertOK()
}

// TestConfiguredHostnamesApplyBesideARuleAction checks that a rule's own
// options do not switch off the hostname check the application configured:
// only a rule that names hostnames of its own replaces that list.
func TestConfiguredHostnamesApplyBesideARuleAction(t *testing.T) {
	t.Parallel()

	hostname := "example.com"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"error-codes":[],"hostname":"` + hostname + `","action":"contact"}`))
	}))
	defer srv.Close()

	rule := laravelturnstile.Rule().Action("contact")
	client := newApp(t, appOptions{
		pkg:  withServer(srv),
		env:  map[string]string{"TURNSTILE_HOSTNAMES": "example.com"},
		rule: &rule,
	})
	client.PostJSON("/api/contact", jsonForm("a.real.token")).AssertOK()

	// The action matches and the hostname does not: the configured list still
	// applies.
	hostname = "evil.example"
	client.PostJSON("/api/contact", jsonForm("a.real.token")).
		AssertStatus(http.StatusUnprocessableEntity).AssertInvalidMessage(tokenField, msgUnexpected)
}
