package turnstile

import (
	"html"
	"html/template"
	"net/url"
	"strings"
)

// Attr is one HTML attribute for [Widget], [Script], or [ScriptWithOptions].
type Attr struct {
	// Name is the attribute's name, matched case-insensitively and written in
	// lowercase.
	Name string
	// Value is the attribute's value, HTML-escaped in the output.
	Value string
}

// ScriptOptions configures safe fixed-origin query parameters on Cloudflare's
// Turnstile script URL rendered by [ScriptWithOptions].
type ScriptOptions struct {
	// ExplicitRender appends render=explicit so widgets are rendered manually via
	// window.turnstile.render().
	ExplicitRender bool
	// Onload appends onload=<callback>. Must match ^[A-Za-z_][A-Za-z0-9_]*$.
	Onload string
}

var widgetCallbackAttrs = map[string]struct{}{
	"data-callback":                    {},
	"data-expired-callback":            {},
	"data-error-callback":              {},
	"data-timeout-callback":            {},
	"data-before-interactive-callback": {},
	"data-after-interactive-callback":  {},
	"data-unsupported-callback":        {},
}

var allowedWidgetAttrs = map[string]struct{}{
	"class":    {},
	"id":       {},
	"dir":      {},
	"lang":     {},
	"title":    {},
	"role":     {},
	"tabindex": {},
}

var allowedScriptAttrs = map[string]struct{}{
	"nonce":          {},
	"crossorigin":    {},
	"integrity":      {},
	"referrerpolicy": {},
	"id":             {},
}

// Widget renders the Cloudflare Turnstile widget container markup.
//
// It requires a non-empty siteKey (returning [ErrMissingSiteKey] otherwise),
// enforces a strict attribute allowlist (rejecting event handlers, style,
// wire:*, data-sitekey overrides, and case-insensitive duplicates with
// [ErrInvalidAttr]), validates callback names against strict ASCII
// ^[A-Za-z_][A-Za-z0-9_]*$, merges any class attribute after "cf-turnstile",
// and HTML-escapes every value.
//
// PHP equivalent: <x-turnstile /> (View\Components\Turnstile).
func Widget(siteKey string, attrs ...Attr) (template.HTML, error) {
	if siteKey == "" {
		return "", ErrMissingSiteKey
	}

	seen := make(map[string]struct{}, len(attrs)+2)
	var extraClasses []string
	ordered := make([]Attr, 0, len(attrs))

	for _, attr := range attrs {
		norm, ok := normalizeAttrName(attr.Name)
		if !ok {
			return "", ErrInvalidAttr
		}
		if norm == "data-sitekey" {
			return "", ErrInvalidAttr
		}
		if _, dup := seen[norm]; dup {
			return "", ErrInvalidAttr
		}
		if !isAllowedWidgetAttr(norm) {
			return "", ErrInvalidAttr
		}
		// A callback name and an id become JavaScript identifiers: both must be one.
		if _, isCallback := widgetCallbackAttrs[norm]; isCallback || norm == "id" {
			if !IsValidIdentifier(attr.Value) {
				return "", ErrInvalidAttr
			}
		}
		seen[norm] = struct{}{}

		if norm == "class" {
			if trimmed := strings.TrimSpace(attr.Value); trimmed != "" {
				extraClasses = append(extraClasses, trimmed)
			}
			continue
		}
		ordered = append(ordered, Attr{Name: norm, Value: attr.Value})
	}

	classVal := "cf-turnstile"
	if len(extraClasses) > 0 {
		classVal += " " + strings.Join(extraClasses, " ")
	}

	var b strings.Builder
	b.WriteString(`<div data-sitekey="`)
	b.WriteString(html.EscapeString(siteKey))
	b.WriteString(`" class="`)
	b.WriteString(html.EscapeString(classVal))
	b.WriteByte('"')
	for _, attr := range ordered {
		b.WriteByte(' ')
		b.WriteString(attr.Name)
		b.WriteString(`="`)
		b.WriteString(html.EscapeString(attr.Value))
		b.WriteByte('"')
	}
	b.WriteString(`></div>`)
	return template.HTML(b.String()), nil
}

// Script renders the Cloudflare Turnstile script tag pointing to [ScriptURL]
// with async and defer attributes.
//
// PHP equivalent: <x-turnstile.scripts /> (View\Components\Scripts).
func Script(attrs ...Attr) (template.HTML, error) {
	return ScriptWithOptions(ScriptOptions{}, attrs...)
}

// ScriptWithOptions renders the Cloudflare Turnstile script tag with optional
// safe query parameters (render=explicit and/or onload) and validated HTML
// attributes.
//
// Reserved attributes (src, async, defer) and non-allowlisted or duplicate
// attributes are rejected case-insensitively with [ErrInvalidAttr]. The id
// must be a JavaScript identifier, as a widget's id must.
func ScriptWithOptions(opts ScriptOptions, attrs ...Attr) (template.HTML, error) {
	src := ScriptURL
	q := url.Values{}
	if opts.ExplicitRender {
		q.Set("render", "explicit")
	}
	if opts.Onload != "" {
		if !IsValidIdentifier(opts.Onload) {
			return "", ErrInvalidAttr
		}
		q.Set("onload", opts.Onload)
	}
	if encoded := q.Encode(); encoded != "" {
		src += "?" + encoded
	}

	seen := make(map[string]struct{}, len(attrs)+3)
	ordered := make([]Attr, 0, len(attrs))

	for _, attr := range attrs {
		norm, ok := normalizeAttrName(attr.Name)
		if !ok {
			return "", ErrInvalidAttr
		}
		if norm == "src" || norm == "async" || norm == "defer" {
			return "", ErrInvalidAttr
		}
		if _, dup := seen[norm]; dup {
			return "", ErrInvalidAttr
		}
		if !isAllowedScriptAttr(norm) {
			return "", ErrInvalidAttr
		}
		// The id names the element for scripts, as a widget's id does.
		if norm == "id" && !IsValidIdentifier(attr.Value) {
			return "", ErrInvalidAttr
		}
		seen[norm] = struct{}{}
		ordered = append(ordered, Attr{Name: norm, Value: attr.Value})
	}

	var b strings.Builder
	b.WriteString(`<script src="`)
	b.WriteString(html.EscapeString(src))
	b.WriteString(`" async defer`)
	for _, attr := range ordered {
		b.WriteByte(' ')
		b.WriteString(attr.Name)
		b.WriteString(`="`)
		b.WriteString(html.EscapeString(attr.Value))
		b.WriteByte('"')
	}
	b.WriteString(`></script>`)
	return template.HTML(b.String()), nil
}

// IsValidIdentifier reports whether s matches strict ASCII
// ^[A-Za-z_][A-Za-z0-9_]*$ (rejecting empty strings, hyphens, spaces, and
// trailing newlines).
//
// PHP equivalent: callback / widget ID validation in turnstile.blade.php
// (strictly rejecting trailing newlines that PCRE $ allows).
func IsValidIdentifier(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		isLetter := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
		isDigit := b >= '0' && b <= '9'
		if i == 0 {
			if !isLetter {
				return false
			}
			continue
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

// normalizeAttrName verifies name is pure ASCII [A-Za-z][A-Za-z0-9-]* before
// returning its lowercase form.
func normalizeAttrName(name string) (string, bool) {
	if len(name) == 0 {
		return "", false
	}
	var out strings.Builder
	out.Grow(len(name))
	for i := range len(name) {
		b := name[i]
		switch {
		case b >= 'A' && b <= 'Z':
			out.WriteByte(b + ('a' - 'A'))
		case b >= 'a' && b <= 'z':
			out.WriteByte(b)
		case i > 0 && ((b >= '0' && b <= '9') || b == '-'):
			out.WriteByte(b)
		default:
			return "", false
		}
	}
	return out.String(), true
}

func isAllowedWidgetAttr(name string) bool {
	if _, ok := allowedWidgetAttrs[name]; ok {
		return true
	}
	if rest, ok := strings.CutPrefix(name, "aria-"); ok {
		return isLowerLettersOrHyphen(rest)
	}
	if rest, ok := strings.CutPrefix(name, "data-"); ok {
		return isLowerAlnumOrHyphen(rest)
	}
	return false
}

func isAllowedScriptAttr(name string) bool {
	if _, ok := allowedScriptAttrs[name]; ok {
		return true
	}
	if rest, ok := strings.CutPrefix(name, "data-"); ok {
		return isLowerAlnumOrHyphen(rest)
	}
	return false
}

func isLowerLettersOrHyphen(s string) bool {
	if len(s) == 0 {
		return false
	}
	hasLetter := false
	for i := range len(s) {
		b := s[i]
		if b >= 'a' && b <= 'z' {
			hasLetter = true
			continue
		}
		if b == '-' {
			continue
		}
		return false
	}
	return hasLetter
}

func isLowerAlnumOrHyphen(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' {
			continue
		}
		return false
	}
	return true
}
