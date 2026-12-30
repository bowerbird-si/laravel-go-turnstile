// Package laravelturnstile integrates Cloudflare Turnstile with Laravel for Go:
// a fail-closed validation rule, the widget and script template functions, and
// environment-based configuration.
//
// Install it with laravel.Options.Packages. The verification logic itself lives
// in the framework-free root package turnstile.
//
// Community package, not affiliated with Laravel.
//
// PHP equivalent: RyanChandler\LaravelCloudflareTurnstile\LaravelCloudflareTurnstileServiceProvider.
package laravelturnstile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

// Verifier verifies Turnstile tokens. [*turnstile.Client] and
// [*turnstiletest.Fake] implement it. A custom Verifier stands in for Cloudflare,
// PHP's replaceable ClientInterface binding.
type Verifier interface {
	Verify(ctx context.Context, token string, opts ...turnstile.VerifyOption) (turnstile.Response, error)
}

// testFake marks a verifier that must never run in production.
type testFake interface {
	IsTurnstileTestFake() bool
}

// Config is the package's settings. New reads them from the environment; each
// configure function passed to [New] then changes them in code.
//
// PHP equivalent: the "turnstile" entry in config/services.php.
type Config struct {
	// SiteKey is the public site key the widget renders (TURNSTILE_SITE_KEY).
	// PHP: services.turnstile.key.
	SiteKey string
	// SecretKey is the secret key sent to Cloudflare (TURNSTILE_SECRET_KEY).
	// Build it with turnstile.NewSecret: a Secret prints and encodes as
	// "[REDACTED]", also inside this Config.
	// PHP: services.turnstile.secret.
	SecretKey turnstile.Secret
	// Hostnames restricts successful verifications to responses whose hostname
	// matches one of them, ASCII case-insensitively (TURNSTILE_HOSTNAMES,
	// comma-separated).
	Hostnames []string
	// SendRemoteIP sends the visitor's IP address, as Laravel resolved it
	// through its trusted proxies, with every verification (TURNSTILE_SEND_REMOTE_IP).
	// It is off by default.
	SendRemoteIP bool
	// Messages are the validation messages (TURNSTILE_LOCALE: "en", the default,
	// or "ar"). Replace entries to change the wording.
	Messages turnstile.Messages
	// ConnectTimeout bounds establishing a connection to Cloudflare
	// (TURNSTILE_CONNECT_TIMEOUT, default 3s).
	ConnectTimeout time.Duration
	// Timeout bounds each verification attempt, the response body included
	// (TURNSTILE_TIMEOUT, default 5s).
	Timeout time.Duration
	// TotalTimeout bounds one verification across all its attempts
	// (TURNSTILE_TOTAL_TIMEOUT, default 10s).
	TotalTimeout time.Duration
	// Attempts is how many times a transiently failed verification is tried
	// in total, from 1 to 5 (TURNSTILE_ATTEMPTS, default 3).
	Attempts int
	// DontFlashFields lists further input paths that hold tokens, such as
	// "contact.cf-turnstile-response", which are kept out of flashed old input.
	// turnstile.ResponseField is always excluded.
	DontFlashFields []string
	// Verifier replaces the client that calls Cloudflare: a test fake, or a
	// verifier of your own. The keys are then not required.
	Verifier Verifier
	// Endpoint overrides Cloudflare's siteverify URL. It must be an https URL.
	// It is only set in code, never read from the environment.
	Endpoint string
	// HTTPClient is the client used for siteverify requests. Tests pass the
	// client of an httptest.NewTLSServer together with Endpoint.
	HTTPClient *http.Client
	// APIOnly marks an application that renders no widget, so Turnstile
	// validates tokens issued elsewhere and SiteKey is not required.
	APIOnly bool
}

func defaultConfig() Config {
	return Config{
		ConnectTimeout: 3 * time.Second,
		Timeout:        5 * time.Second,
		TotalTimeout:   10 * time.Second,
		Attempts:       3,
	}
}

// readFrom reads the TURNSTILE_* variables from env.
func (c *Config) readFrom(env *config.Env) {
	c.SiteKey = env.String("TURNSTILE_SITE_KEY", c.SiteKey)
	// Lookup, not String: an invalid secret is reported without its value.
	if secret, ok := env.Lookup("TURNSTILE_SECRET_KEY"); ok {
		c.SecretKey = turnstile.NewSecret(secret)
	}
	// Not env.List: it drops empty entries, so a value made only of commas and
	// spaces would become an empty list and switch the hostname check off. A
	// list that is set keeps its empty entries, and newService rejects them.
	if raw, ok := env.Lookup("TURNSTILE_HOSTNAMES"); ok && strings.TrimSpace(raw) != "" {
		c.Hostnames = strings.Split(raw, ",")
	}
	c.SendRemoteIP = env.Bool("TURNSTILE_SEND_REMOTE_IP", c.SendRemoteIP)
	if c.Messages == nil {
		c.Messages = turnstile.MessagesForLocale(env.String("TURNSTILE_LOCALE", "en"))
	}
	c.ConnectTimeout = env.Value("TURNSTILE_CONNECT_TIMEOUT", c.ConnectTimeout, positiveDuration)
	c.Timeout = env.Value("TURNSTILE_TIMEOUT", c.Timeout, positiveDuration)
	c.TotalTimeout = env.Value("TURNSTILE_TOTAL_TIMEOUT", c.TotalTimeout, positiveDuration)
	c.Attempts = env.Int("TURNSTILE_ATTEMPTS", c.Attempts)
}

func positiveDuration(value string) (time.Duration, error) {
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return 0, errors.New("isn't a positive duration such as 5s or 250ms")
	}
	return d, nil
}

// String redacts the secret key, and a site key that equals a secret key the
// Config holds: a secret pasted into the site key's place must not show in a
// Config logged before registration refuses it.
func (c Config) String() string {
	siteKey := c.SiteKey
	if c.siteKeyIsASecret() {
		siteKey = redacted
	}
	return fmt.Sprintf("laravelturnstile.Config{SiteKey:%q, SecretKey:%s, Hostnames:%v, SendRemoteIP:%t, "+
		"ConnectTimeout:%s, Timeout:%s, TotalTimeout:%s, Attempts:%d, APIOnly:%t}",
		siteKey, redacted, c.Hostnames, c.SendRemoteIP, c.ConnectTimeout, c.Timeout, c.TotalTimeout, c.Attempts, c.APIOnly)
}

// siteKeyIsASecret reports whether the site key equals a secret key the Config
// holds: the one in SecretKey, or the one of a prebuilt client. A missing
// site key is not.
func (c Config) siteKeyIsASecret() bool {
	siteKey := turnstile.NewSecret(c.SiteKey)
	if siteKey.IsZero() {
		return false
	}
	if c.SecretKey.Equal(siteKey) {
		return true
	}
	client, ok := c.Verifier.(*turnstile.Client)
	return ok && client.SecretEqual(siteKey)
}

// GoString redacts the secret key.
func (c Config) GoString() string {
	return c.String()
}

// Format writes the redacted representation for every format verb.
func (c Config) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(c.String()))
}

// LogValue redacts the secret key.
func (c Config) LogValue() slog.Value {
	return slog.StringValue(c.String())
}

const redacted = "[REDACTED]"

// Package installs Turnstile in a Laravel for Go application. Its zero value
// installs the defaults. It is immutable: Register builds fresh state for each
// application, so one Package value can be listed in several applications and
// tests run in parallel.
//
// PHP equivalent: LaravelCloudflareTurnstileServiceProvider.
type Package struct {
	configure []func(cfg *Config)
}

// New returns the package. Each configure function changes the settings after
// the package read them from the environment:
//
//	laravel.Options{
//		Packages: []laravel.Package{
//			laravelturnstile.New(func(cfg *laravelturnstile.Config) {
//				cfg.Hostnames = []string{"example.com"}
//			}),
//		},
//	}
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register installs the package in an application: the verifier as a service,
// the token field in DontFlash, the template functions, and the middleware that
// keeps the visitor's IP address for SendRemoteIP. It returns an error for an
// invalid configuration, which stops the application from starting.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laravelturnstile: the package is nil: create it with New")
	}
	cfg := defaultConfig()
	cfg.readFrom(app.Env())
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}

	svc, err := newService(cfg, app.Config().App.Env)
	if err != nil {
		return fmt.Errorf("laravelturnstile: %w", err)
	}

	_, pinned := app.Env().Lookup("TURNSTILE_LOCALE")
	svc.translate = !pinned && maps.Equal(cfg.Messages, turnstile.EnglishMessages())
	app.Services(svc)
	app.Errors(web.Errors{DontFlash: slices.Clone(svc.dontFlash)})
	app.Middleware(func(m *laravel.Middleware) {
		m.Global.Append(web.MiddlewareFunc(captureClientIP))
	})
	app.ViewFuncs(svc.viewFuncs)
	return nil
}

// service is what one application's Register builds. It is immutable.
type service struct {
	translate    bool
	verifier     Verifier
	siteKey      string
	messages     turnstile.Messages
	hostnames    []string
	sendRemoteIP bool
	dontFlash    []string
}

// newService validates cfg and builds the service for env.
func newService(cfg Config, env config.Environment) (*service, error) {
	production := env == config.Production

	// Hostnames are normalized once; the verifier and the rule's own check then
	// compare the same list.
	hostnames, err := turnstile.NormalizeHostnames(cfg.Hostnames)
	if err != nil {
		return nil, fmt.Errorf("TURNSTILE_HOSTNAMES: %w", err)
	}

	// The site key is printed by every widget. If it is also a secret key the
	// Config holds, a pasted secret is published on every page, so the
	// application does not start. This holds in every environment.
	if cfg.siteKeyIsASecret() {
		if cfg.SecretKey.Equal(turnstile.NewSecret(cfg.SiteKey)) {
			return nil, errors.New("TURNSTILE_SITE_KEY equals TURNSTILE_SECRET_KEY: the site key is public, so every page would show the secret key")
		}
		return nil, errors.New("the Config.Verifier client's secret key equals TURNSTILE_SITE_KEY: the site key is public, so every page would show the secret key")
	}

	if production {
		if turnstile.IsTestSiteKey(cfg.SiteKey) {
			return nil, errors.New("TURNSTILE_SITE_KEY is one of Cloudflare's test site keys, which every visitor passes or fails: set the site's own key")
		}
		if cfg.SecretKey.IsTestKey() {
			return nil, errors.New("TURNSTILE_SECRET_KEY is one of Cloudflare's test secret keys, which accept the dummy token: set the site's own key")
		}
		if fake, ok := cfg.Verifier.(testFake); ok && fake.IsTurnstileTestFake() {
			return nil, errors.New("a turnstiletest.Fake passes every token and cannot be installed in production")
		}
		// A client of this package carries its own key, so it is held to the
		// same rule as the key set through Config.SecretKey.
		if client, ok := cfg.Verifier.(*turnstile.Client); ok {
			switch client.KeyState() {
			case turnstile.NoKey:
				return nil, errors.New("the Config.Verifier client has no secret key, so every verification would fail")
			case turnstile.TestKey:
				return nil, errors.New("the Config.Verifier client holds one of Cloudflare's test secret keys, which accept the dummy token")
			}
		}
	}

	messages := cfg.Messages
	if messages == nil {
		messages = turnstile.EnglishMessages()
	} else {
		messages = messages.Clone()
	}

	svc := &service{
		siteKey:      cfg.SiteKey,
		messages:     messages,
		hostnames:    hostnames,
		sendRemoteIP: cfg.SendRemoteIP,
		dontFlash:    append([]string{turnstile.ResponseField}, cfg.DontFlashFields...),
	}

	var verifier Verifier
	switch {
	case cfg.Verifier != nil:
		verifier = cfg.Verifier
	case cfg.SecretKey.IsZero() && !production:
		// Without a key outside production, every verification fails closed
		// with missing-input-secret until one is configured.
		verifier = &turnstile.Client{}
	default:
		if cfg.SecretKey.IsZero() {
			return nil, errors.New("TURNSTILE_SECRET_KEY is not set")
		}
		opts := []turnstile.Option{
			turnstile.WithConnectTimeout(cfg.ConnectTimeout),
			turnstile.WithTimeout(cfg.Timeout),
			turnstile.WithTotalTimeout(cfg.TotalTimeout),
			turnstile.WithAttempts(cfg.Attempts),
			turnstile.WithHostnames(hostnames...),
		}
		if cfg.HTTPClient != nil {
			opts = append(opts, turnstile.WithHTTPClient(cfg.HTTPClient))
		}
		if cfg.Endpoint != "" {
			opts = append(opts, turnstile.WithEndpoint(cfg.Endpoint))
		}
		client, err := turnstile.New(cfg.SecretKey, opts...)
		if err != nil {
			return nil, err
		}
		verifier = client
	}
	svc.verifier = verifier

	if production && cfg.SiteKey == "" && !cfg.APIOnly {
		return nil, errors.New("TURNSTILE_SITE_KEY is not set: set the site key, or Config.APIOnly for an application that renders no widget")
	}
	return svc, nil
}

// From returns the application's verifier: the client that calls Cloudflare, or
// the Verifier installed through [Config.Verifier].
//
// PHP equivalent: resolving ClientInterface from the container, as the Turnstile
// facade does. Like laravel.ServicesOf, it panics when ctx carries no application
// that installed the package, because that is a setup mistake.
func From(ctx context.Context) Verifier {
	return serviceFrom(ctx).verifier
}

// Verify verifies token with the application's verifier.
//
// PHP equivalent: Turnstile::siteverify($response).
func Verify(ctx context.Context, token string, opts ...turnstile.VerifyOption) (turnstile.Response, error) {
	return From(ctx).Verify(ctx, token, opts...)
}

// Dummy returns the token Cloudflare's test site keys produce, for tests that
// submit a form without solving a challenge.
//
// PHP equivalent: Turnstile::dummy().
func Dummy() string {
	return turnstile.DummyToken
}

// SiteKey returns the application's site key, or "" when none is configured.
//
// PHP equivalent: config('services.turnstile.key').
func SiteKey(ctx context.Context) string {
	return serviceFrom(ctx).siteKey
}

func serviceFrom(ctx context.Context) *service {
	return laravel.ServicesOf[*service](ctx)
}

type clientIPKey struct{}

// captureClientIP keeps the visitor's IP address, as Laravel resolved it through
// its trusted proxies, in the request context for the rule's SendRemoteIP.
func captureClientIP(r *web.Request, next web.Next) *web.Response {
	return next(r.WithContext(context.WithValue(r.Context(), clientIPKey{}, r.IP())))
}

func clientIP(ctx context.Context) string {
	ip, _ := ctx.Value(clientIPKey{}).(string)
	return strings.TrimSpace(ip)
}
