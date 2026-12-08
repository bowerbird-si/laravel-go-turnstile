package laravelturnstile_test

import (
	"strings"
	"testing"

	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-turnstile"
	"github.com/bowerbird-si/laravel-go-turnstile/laravelturnstile"
)

// TestSiteKeyEqualToSecretIsRefused checks that an application does not start
// when its site key is also its secret key, the one from the environment or
// the one a prebuilt client holds. The site key is printed by every widget, so
// a pasted secret would be published on every page.
func TestSiteKeyEqualToSecretIsRefused(t *testing.T) {
	t.Parallel()

	const key = "0x4AAAAAAA-the-same-key-in-both-places"
	_, err := buildApp(t, laravelturnstile.New(),
		map[string]string{"TURNSTILE_SITE_KEY": key, "TURNSTILE_SECRET_KEY": key})
	if err == nil || !strings.Contains(err.Error(), "TURNSTILE_SITE_KEY equals TURNSTILE_SECRET_KEY") {
		t.Errorf("error = %v, want the site key to be refused", err)
	}
	if err != nil && strings.Contains(err.Error(), key) {
		t.Errorf("the error names the key: %v", err)
	}

	client, err := turnstile.New(turnstile.NewSecret(key))
	if err != nil {
		t.Fatalf("turnstile.New: %v", err)
	}
	_, err = buildApp(t, laravelturnstile.New(func(cfg *laravelturnstile.Config) {
		cfg.SiteKey, cfg.Verifier = key, client
	}), nil)
	if err == nil || !strings.Contains(err.Error(), "Config.Verifier client's secret key equals TURNSTILE_SITE_KEY") {
		t.Errorf("error = %v, want the prebuilt client's key to be refused", err)
	}

	// Keys that differ start the application, with or without a widget.
	for name, pkg := range map[string]laravel.Package{
		"keys from the environment": laravelturnstile.New(),
		"prebuilt client": laravelturnstile.New(func(cfg *laravelturnstile.Config) {
			cfg.Verifier = client
		}),
	} {
		// The test keys are allowed outside production.
		if _, err := buildApp(t, pkg, map[string]string{"APP_ENV": "local"}); err != nil {
			t.Errorf("%s: an application whose keys differ did not start: %v", name, err)
		}
	}
}
