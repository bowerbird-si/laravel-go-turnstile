package laravelturnstile

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"

	"go.laravel.com/lang"
	"go.laravel.com/validation"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

// ValidationRule is the Turnstile validation rule, PHP's Rules\Turnstile. Add it to the
// token field's rules:
//
//	type ContactForm struct {
//		Message   string `json:"message"`
//		Turnstile string `json:"cf-turnstile-response"`
//	}
//
//	func (f *ContactForm) Rules() validation.Rules {
//		return validation.For(f,
//			rule.Field(&f.Message, rule.Required),
//			rule.Field(&f.Turnstile, laravelturnstile.Rule()),
//		)
//	}
//
// The rule is implicit: a missing, blank, non-string, or malformed token fails
// without contacting Cloudflare, so leaving rule.Required out cannot skip the
// check. Laravel still skips it for a field under an omitted
// validation.Sometimes, a nil optional parent, or a wildcard without matches.
//
// A failed verification reports one message per Cloudflare error code, in
// order, from [Config.Messages].
type ValidationRule struct {
	action       string
	cdata        string
	hostnames    []string
	hasHostnames bool
	remoteIP     string
	hasRemoteIP  bool
	sendRemoteIP *bool
	messages     turnstile.Messages
}

// Rule returns the Turnstile validation rule.
//
// PHP equivalent: new Rules\Turnstile.
func Rule() ValidationRule {
	return ValidationRule{}
}

// Action requires Cloudflare's response to carry the widget's action, the
// data-action the widget was rendered with. A response without it fails.
func (r ValidationRule) Action(action string) ValidationRule {
	r.action = action
	return r
}

// CData requires Cloudflare's response to carry the widget's custom data, the
// data-cdata the widget was rendered with.
func (r ValidationRule) CData(cdata string) ValidationRule {
	r.cdata = cdata
	return r
}

// Hostnames requires the response hostname to match one of hostnames for this
// field, in place of the application's TURNSTILE_HOSTNAMES. Pass no value to
// accept any hostname.
func (r ValidationRule) Hostnames(hostnames ...string) ValidationRule {
	r.hostnames = slices.Clone(hostnames)
	r.hasHostnames = true
	return r
}

// RemoteIP sends this IP address as the visitor's remoteip, in place of the
// application's SendRemoteIP setting. "" sends none. An address that is not an
// IP makes every verification of this field fail.
func (r ValidationRule) RemoteIP(ip string) ValidationRule {
	r.remoteIP = ip
	r.hasRemoteIP = true
	return r
}

// SendRemoteIP sends the visitor's IP address, as Laravel resolved it through
// its trusted proxies, for this field whatever the application's setting is.
// false sends none.
func (r ValidationRule) SendRemoteIP(send bool) ValidationRule {
	r.sendRemoteIP = &send
	return r
}

// Messages replaces the validation messages for this field.
func (r ValidationRule) Messages(messages turnstile.Messages) ValidationRule {
	r.messages = messages.Clone()
	return r
}

// Implicit makes the rule run for a missing or blank token, which fails.
func (ValidationRule) Implicit() bool {
	return true
}

// Validate checks the field's token.
func (r ValidationRule) Validate(ctx context.Context, field validation.Field) error {
	svc := serviceFrom(ctx)
	messages := svc.messages
	if r.messages != nil {
		messages = r.messages
	} else if svc.translate {
		messages = turnstile.MessagesForLocale(lang.Locale(ctx))
		for code, english := range svc.messages {
			if translated := lang.Get(ctx, english); translated != english {
				messages[code] = translated
			}
		}
	}

	token, code := submittedToken(field)
	if code != "" {
		return field.Fail(messages.For(code))
	}

	hostnames := svc.hostnames
	if r.hasHostnames {
		// The field's own list replaces the application's, normalized the same
		// way; an empty one accepts any hostname.
		var err error
		if hostnames, err = turnstile.NormalizeHostnames(r.hostnames); err != nil {
			return err
		}
	}
	opts := make([]turnstile.VerifyOption, 0, 4)
	if r.hasHostnames || len(hostnames) > 0 {
		opts = append(opts, turnstile.ExpectHostnames(hostnames...))
	}
	if r.action != "" {
		opts = append(opts, turnstile.ExpectAction(r.action))
	}
	if r.cdata != "" {
		opts = append(opts, turnstile.ExpectCData(r.cdata))
	}

	sendRemoteIP := svc.sendRemoteIP
	if r.sendRemoteIP != nil {
		sendRemoteIP = *r.sendRemoteIP
	}
	switch {
	case r.hasRemoteIP:
		opts = append(opts, turnstile.RemoteIP(r.remoteIP))
	case sendRemoteIP:
		// A derived address that is missing, invalid, or unspecified is left
		// out; only an address the rule was explicitly given is an error.
		if ip := clientIP(ctx); isUsableIP(ip) {
			opts = append(opts, turnstile.RemoteIP(ip))
		}
	}

	// The options are checked here, before the verifier sees them, so an
	// invalid one fails the field whatever the verifier does with it.
	if _, err := turnstile.ResolveVerifyOptions(opts...); err != nil {
		code := turnstile.BadRequest
		if errors.Is(err, turnstile.ErrInvalidOption) {
			code = turnstile.InternalError
		}
		return field.Fail(messages.For(code))
	}

	resp, err := svc.verifier.Verify(ctx, token, opts...)
	if err == nil {
		// Checked again after any Verifier, so a custom one cannot skip the claims.
		err = turnstile.CheckExpectations(resp, turnstile.Expectations{
			Hostnames: hostnames,
			Action:    r.action,
			CData:     r.cdata,
		})
	}

	if err != nil {
		var verdict *turnstile.VerifyError
		if !errors.As(err, &verdict) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			// Not a verification verdict: an invalid option, a failing custom
			// Verifier, or a cancelled request. The validator reports it.
			return err
		}
		// A problem with the secret key is for the operator; a visitor cannot fix it.
		if errors.Is(err, turnstile.ErrMissingSecret) {
			slog.ErrorContext(ctx, "turnstile: no secret key is configured, so every verification fails",
				"field", field.Path)
		} else if codes := turnstile.Codes(err); slices.ContainsFunc(codes, turnstile.ErrorCode.IsConfigurationError) {
			slog.ErrorContext(ctx, "turnstile: Cloudflare rejected the secret key",
				"codes", codeNames(codes), "field", field.Path)
		}
	}

	var failures []error
	for _, code := range turnstile.Codes(err) {
		failures = append(failures, field.Fail(messages.For(code)))
	}
	return errors.Join(failures...)
}

// submittedToken returns the token the visitor submitted, or the error code
// that explains why it cannot be one. The rule never trims or rewrites a token;
// Laravel's own TrimStrings middleware has already run.
func submittedToken(field validation.Field) (string, turnstile.ErrorCode) {
	if field.Value == nil {
		return "", turnstile.MissingInputResponse
	}
	token, ok := field.Value.(string)
	if !ok {
		return "", turnstile.InvalidInputResponse
	}
	if err := turnstile.ValidateToken(token); err != nil {
		return "", turnstile.Codes(err)[0]
	}
	return token, ""
}

// isUsableIP reports whether ip can be sent as remoteip. It is normalised the
// way turnstile.RemoteIP normalises it, so an address the rule calls usable is
// one the client accepts: an IPv4-mapped IPv6 address is an IPv4 address, and
// a zone does not make the unspecified address specified.
func isUsableIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && !addr.Unmap().WithZone("").IsUnspecified()
}

// codeNames lists the configuration error codes in codes, as text.
func codeNames(codes []turnstile.ErrorCode) []string {
	var names []string
	for _, code := range codes {
		if code.IsConfigurationError() {
			names = append(names, string(code))
		}
	}
	return names
}
