package turnstile_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

const realTestSecret = "0x4AAAAAAA-real-secret-key"

// TestNewVerifyErrorKeepsForeignErrorsOut checks that a VerifyError built
// with an error from outside the package carries neither its text nor its
// chain: only a package sentinel is wrapped.
func TestNewVerifyErrorKeepsForeignErrorsOut(t *testing.T) {
	t.Parallel()

	const marker = "transport echoed the secret"
	err := turnstile.NewVerifyError(errors.New(marker), turnstile.InternalError)
	if !errors.Is(err, turnstile.ErrUnavailable) {
		t.Fatalf("error = %v, want ErrUnavailable", err)
	}
	if strings.Contains(strings.Join(errorTexts(err), "\n"), marker) {
		t.Fatalf("the foreign error's text is in %q", err.Error())
	}
	if errors.Is(err, turnstile.ErrRejected) {
		t.Fatal("a foreign error must not read as a rejection by Cloudflare")
	}
	if got := turnstile.Codes(err); !slices.Equal(got, []turnstile.ErrorCode{turnstile.InternalError}) {
		t.Fatalf("codes = %q", got)
	}

	// nil is a foreign error too; a sentinel is kept as it is.
	if !errors.Is(turnstile.NewVerifyError(nil), turnstile.ErrUnavailable) {
		t.Fatal("a nil kind must become ErrUnavailable")
	}
	built := turnstile.NewVerifyError(turnstile.ErrRejected, turnstile.TimeoutOrDuplicate)
	if unwrapped := built.Unwrap(); len(unwrapped) != 1 || unwrapped[0] != turnstile.ErrRejected {
		t.Fatalf("a sentinel kind must wrap that sentinel alone: %v", unwrapped)
	}
}

// errorTexts lists the text of err and of every error in its unwrap chain.
func errorTexts(err error) []string {
	var texts []string
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		texts = append(texts, e.Error())
		if multi, ok := e.(interface{ Unwrap() []error }); ok {
			for _, sub := range multi.Unwrap() {
				walk(sub)
			}
			return
		}
		walk(errors.Unwrap(e))
	}
	walk(err)
	return texts
}

// TestKeyState checks what an application can learn about a client's key
// without reading it.
func TestKeyState(t *testing.T) {
	t.Parallel()

	var nilClient *turnstile.Client
	if nilClient.KeyState() != turnstile.NoKey || (&turnstile.Client{}).KeyState() != turnstile.NoKey {
		t.Fatal("a nil or zero client has no key")
	}
	testClient, err := turnstile.New(turnstile.NewSecret(testSecret))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if testClient.KeyState() != turnstile.TestKey {
		t.Fatal("a client built with a test secret holds a test key")
	}
	realClient, err := turnstile.New(turnstile.NewSecret(realTestSecret))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if realClient.KeyState() != turnstile.RegularKey {
		t.Fatal("a client built with another key holds a regular key")
	}
}

func TestNormalizeHostnames(t *testing.T) {
	t.Parallel()

	got, err := turnstile.NormalizeHostnames([]string{" Example.COM ", "\twww.example.com\n"})
	if err != nil {
		t.Fatalf("NormalizeHostnames: %v", err)
	}
	if !slices.Equal(got, []string{"Example.COM", "www.example.com"}) {
		t.Fatalf("NormalizeHostnames = %q", got)
	}
	for _, hosts := range [][]string{{"  "}, {""}, {"exámple.com"}, {"a b"}} {
		if _, err := turnstile.NormalizeHostnames(hosts); !errors.Is(err, turnstile.ErrInvalidOption) {
			t.Errorf("NormalizeHostnames(%q) = %v, want ErrInvalidOption", hosts, err)
		}
	}
	for _, hosts := range [][]string{{"example.com", ""}, {"example.com", " "}} {
		if _, err := turnstile.New(turnstile.NewSecret(realTestSecret), turnstile.WithHostnames(hosts...)); !errors.Is(err, turnstile.ErrInvalidOption) {
			t.Errorf("WithHostnames(%q): %v, want ErrInvalidOption", hosts, err)
		}
	}
}

// TestHostnameMatchIsASCIIOnly checks that a hostname entry with spaces
// around it matches after trimming, that ASCII letters match whatever their
// case, and that a look-alike character outside ASCII never matches.
func TestHostnameMatchIsASCIIOnly(t *testing.T) {
	t.Parallel()

	hostname := "Example.COM"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"error-codes":[],"hostname":"` + hostname + `"}`))
	}))
	defer srv.Close()

	client, err := turnstile.New(turnstile.NewSecret(realTestSecret),
		turnstile.WithHTTPClient(srv.Client()),
		turnstile.WithEndpoint(srv.URL),
		turnstile.WithHostnames(" example.com "),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := client.Verify(context.Background(), turnstile.DummyToken); err != nil {
		t.Fatalf("Verify against a trimmed, case-insensitive entry: %v", err)
	}

	// U+212A (KELVIN SIGN) equals "k" under Unicode case folding. It is not
	// that letter here, so the claim does not match the entry.
	hostname = "wor\u212A.example"
	if _, err := client.Verify(context.Background(), turnstile.DummyToken, turnstile.ExpectHostnames(" work.example ")); !errors.Is(err, turnstile.ErrMismatch) {
		t.Fatalf("Verify against a hostname that only folds to an entry: %v, want ErrMismatch", err)
	}
	lookAlike := turnstile.SuccessResponse().WithHostname("long\u017F.example")
	if err := turnstile.CheckExpectations(lookAlike, turnstile.Expectations{Hostnames: []string{"longs.example"}}); !errors.Is(err, turnstile.ErrMismatch) {
		t.Fatalf("CheckExpectations against a look-alike hostname: %v, want ErrMismatch", err)
	}
	upper := turnstile.SuccessResponse().WithHostname("LONGS.EXAMPLE")
	if err := turnstile.CheckExpectations(upper, turnstile.Expectations{Hostnames: []string{"longs.example"}}); err != nil {
		t.Fatalf("CheckExpectations with ASCII case differences: %v", err)
	}

	// A per-call list is normalized the same way.
	hostname = "other.example"
	if _, err := client.Verify(context.Background(), turnstile.DummyToken, turnstile.ExpectHostnames(" Other.Example ")); err != nil {
		t.Fatalf("Verify with a trimmed per-call entry: %v", err)
	}
	_, err = client.Verify(context.Background(), turnstile.DummyToken, turnstile.ExpectHostnames("other.example", "é.example"))
	if !errors.Is(err, turnstile.ErrInvalidOption) || !slices.Equal(turnstile.Codes(err), []turnstile.ErrorCode{turnstile.InternalError}) {
		t.Fatalf("Verify with a non-ASCII entry: %v %q, want ErrInvalidOption with internal-error", err, turnstile.Codes(err))
	}
	_, err = client.Verify(context.Background(), turnstile.DummyToken, turnstile.RemoteIP("not-an-ip"))
	if !errors.Is(err, turnstile.ErrInvalidRemoteIP) || !slices.Equal(turnstile.Codes(err), []turnstile.ErrorCode{turnstile.BadRequest}) {
		t.Fatalf("Verify with an invalid address: %v %q, want ErrInvalidRemoteIP with bad-request", err, turnstile.Codes(err))
	}
}
