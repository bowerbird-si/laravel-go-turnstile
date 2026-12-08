package laravelturnstile_test

import (
	"fmt"
	"strings"
	"testing"

	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-turnstile"
	"github.com/bowerbird-si/laravel-go-turnstile/laravelturnstile"
)

// TestSiteKeyEqualToSecretIsRefused checks that an application does not start
// when its site key is also its secret key, the one from the environment or
// the one a prebuilt client holds, and that the error names no key. The site
// key is printed by every widget, so a pasted secret would be published on
// every page. The settings are otherwise valid for production, so only this
// check can refuse them.
func TestSiteKeyEqualToSecretIsRefused(t *testing.T) {
	t.Parallel()

	const (
		key        = "0x4AAAAAAA-the-same-key-in-both-places"
		siteKey    = "0x4AAAAAAA-a-site-key"
		realSecret = "0x4AAAAAAA-a-real-secret-key"
	)
	production := map[string]string{
		"APP_ENV":              "production",
		"TURNSTILE_SITE_KEY":   key,
		"TURNSTILE_SECRET_KEY": key,
	}
	_, err := buildApp(t, laravelturnstile.New(), production)
	if err == nil || !strings.Contains(err.Error(), "TURNSTILE_SITE_KEY equals TURNSTILE_SECRET_KEY") {
		t.Errorf("error = %v, want the site key to be refused", err)
	}
	if err != nil && strings.Contains(err.Error(), key) {
		t.Errorf("the error names the key: %v", err)
	}

	// The check is not only for production.
	local := map[string]string{"APP_ENV": "local", "TURNSTILE_SITE_KEY": key, "TURNSTILE_SECRET_KEY": key}
	if _, err := buildApp(t, laravelturnstile.New(), local); err == nil ||
		!strings.Contains(err.Error(), "TURNSTILE_SITE_KEY equals TURNSTILE_SECRET_KEY") {
		t.Errorf("error = %v, want the site key to be refused outside production too", err)
	}

	client, err := turnstile.New(turnstile.NewSecret(key))
	if err != nil {
		t.Fatalf("turnstile.New: %v", err)
	}
	prebuilt := map[string]string{
		"APP_ENV":              "production",
		"TURNSTILE_SITE_KEY":   key,
		"TURNSTILE_SECRET_KEY": realSecret,
	}
	_, err = buildApp(t, laravelturnstile.New(func(cfg *laravelturnstile.Config) {
		cfg.SiteKey, cfg.Verifier = key, client
	}), prebuilt)
	if err == nil || !strings.Contains(err.Error(), "Config.Verifier client's secret key equals TURNSTILE_SITE_KEY") {
		t.Errorf("error = %v, want the prebuilt client's key to be refused", err)
	}
	if err != nil && strings.Contains(err.Error(), key) {
		t.Errorf("the error names the key: %v", err)
	}

	// Keys that differ start the application, in production too.
	for name, pkg := range map[string]laravel.Package{
		"keys from the environment": laravelturnstile.New(),
		"prebuilt client": laravelturnstile.New(func(cfg *laravelturnstile.Config) {
			cfg.SiteKey, cfg.Verifier = siteKey, client
		}),
	} {
		_, err := buildApp(t, pkg, map[string]string{
			"APP_ENV":              "production",
			"TURNSTILE_SITE_KEY":   siteKey,
			"TURNSTILE_SECRET_KEY": realSecret,
		})
		if err != nil {
			t.Errorf("%s: an application whose keys differ did not start: %v", name, err)
		}
	}
}

// TestConfigHidesASiteKeyEqualToTheSecret checks that a Config prints its site
// key as [REDACTED] when it equals a secret the Config holds, the one in
// SecretKey or the one of a prebuilt client, directly and as an exported field
// of another struct, so a Config logged before registration refuses it shows
// no key. Two paths are not covered, and the configuration guide says so:
// JSON encoding prints the site key as it is, and a Config in an unexported
// field of another struct is printed field by field, without its methods.
func TestConfigHidesASiteKeyEqualToTheSecret(t *testing.T) {
	t.Parallel()

	const key = "0x4AAAAAAA-pasted-into-both"
	client, err := turnstile.New(turnstile.NewSecret(key))
	if err != nil {
		t.Fatalf("turnstile.New: %v", err)
	}
	type exported struct{ Config laravelturnstile.Config }
	for name, cfg := range map[string]laravelturnstile.Config{
		"the key in SecretKey":    {SiteKey: key, SecretKey: turnstile.NewSecret(key)},
		"a prebuilt client's key": {SiteKey: key, SecretKey: turnstile.NewSecret("0x4AAAAAAA-another-secret"), Verifier: client},
	} {
		for _, printed := range []string{
			fmt.Sprintf("%v %+v %#v %s", cfg, cfg, cfg, cfg),
			fmt.Sprintf("%v %+v %#v", exported{cfg}, exported{cfg}, exported{cfg}),
			fmt.Sprint(cfg.LogValue()),
		} {
			if strings.Contains(printed, key) {
				t.Errorf("%s: a Config prints the pasted secret as its site key: %s", name, printed)
			}
		}
	}

	// A site key that differs from the secrets is public and prints.
	cfg := laravelturnstile.Config{SiteKey: "0x4AAAAAAA-the-site-key", SecretKey: turnstile.NewSecret(key)}
	if printed := fmt.Sprintf("%v %v", cfg, exported{cfg}); !strings.Contains(printed, cfg.SiteKey) {
		t.Errorf("Config does not print a site key that differs from the secrets: %s", printed)
	}
}
