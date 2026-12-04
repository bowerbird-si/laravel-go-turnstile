package laravelturnstile

import (
	"context"
	"errors"
	"html/template"
	"slices"
	"strings"

	"go.laravel.com/vite"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

// viewFuncs returns the package's template functions, bound to the context of
// the render that calls them. Laravel builds the function map once to parse the
// templates, with an empty context, and again for each render.
//
// turnstileScripts renders the api.js <script> tag. Its attributes come in
// name/value pairs, as for turnstileWidget. Without a "nonce" pair, the tag
// carries the CSP nonce the render's context holds:
//
//	{{ turnstileScripts }}
//	{{ turnstileScripts "nonce" "r4nd0m" }}
//
// PHP equivalent: <x-turnstile.scripts />.
func (s *service) viewFuncs(ctx context.Context) template.FuncMap {
	return template.FuncMap{
		"turnstileWidget": s.widget,
		"turnstileScripts": func(pairs ...string) (template.HTML, error) {
			attrs, err := attrPairs(pairs)
			if err != nil {
				return "", err
			}
			if !slices.ContainsFunc(attrs, func(a turnstile.Attr) bool { return strings.EqualFold(a.Name, "nonce") }) {
				if nonce := vite.CSPNonce(ctx); nonce != "" {
					attrs = append(attrs, turnstile.Attr{Name: "nonce", Value: nonce})
				}
			}
			return turnstile.Script(attrs...)
		},
		// turnstileSiteKey is the configured site key, or "".
		"turnstileSiteKey": func() string { return s.siteKey },
	}
}

// widget renders the widget container for the application's site key.
// Attributes come in name/value pairs:
//
//	{{ turnstileWidget "data-action" "login" "class" "mt-4" }}
//
// PHP equivalent: <x-turnstile />.
func (s *service) widget(pairs ...string) (template.HTML, error) {
	attrs, err := attrPairs(pairs)
	if err != nil {
		return "", err
	}
	if s.siteKey == "" {
		return "", turnstile.ErrMissingSiteKey
	}
	return turnstile.Widget(s.siteKey, attrs...)
}

// attrPairs turns name/value pairs into attributes, keeping their order.
func attrPairs(pairs []string) ([]turnstile.Attr, error) {
	if len(pairs)%2 != 0 {
		return nil, errors.New("turnstile: attributes come in name and value pairs, such as \"data-action\" \"login\"")
	}
	attrs := make([]turnstile.Attr, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		attrs = append(attrs, turnstile.Attr{Name: pairs[i], Value: pairs[i+1]})
	}
	return attrs, nil
}
