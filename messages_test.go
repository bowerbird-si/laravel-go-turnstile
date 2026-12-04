package turnstile_test

import (
	"testing"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

func TestMessagesEnglishAndArabicMatchUpstream(t *testing.T) {
	t.Parallel()

	wantEN := map[turnstile.ErrorCode]string{
		turnstile.MissingInputSecret:   "The secret parameter was not passed.",
		turnstile.InvalidInputSecret:   "The secret parameter was invalid or did not exist.",
		turnstile.MissingInputResponse: "The response parameter was not passed.",
		turnstile.InvalidInputResponse: "The response parameter is invalid or has expired.",
		turnstile.BadRequest:           "The request was rejected because it was malformed.",
		turnstile.TimeoutOrDuplicate:   "The response parameter has already been validated before.",
		turnstile.InternalError:        "An internal error happened while validating the response.",
		turnstile.Unexpected:           "An unexpected error occurred.",
	}
	en := turnstile.EnglishMessages()
	for code, want := range wantEN {
		if got := en.For(code); got != want {
			t.Errorf("en.For(%q) = %q, want %q", code, got, want)
		}
	}
	if got := en.For("some-future-code"); got != wantEN[turnstile.Unexpected] {
		t.Errorf("en unknown fallback = %q", got)
	}

	// Mutating one copy does not affect fresh copies.
	en[turnstile.BadRequest] = "custom"
	if turnstile.EnglishMessages().For(turnstile.BadRequest) != wantEN[turnstile.BadRequest] {
		t.Error("EnglishMessages returned a shared mutable map")
	}

	wantAR := map[turnstile.ErrorCode]string{
		turnstile.MissingInputSecret:   "لم يتم إرسال البيانات اللازمة للتحقق من Captcha.",
		turnstile.InvalidInputSecret:   "البيانات اللازمة للتحقق من Captcha غير صحيحة أو غير موجودة.",
		turnstile.MissingInputResponse: "لم يتم إرسال الرد المطلوب للتحقق من Captcha.",
		turnstile.InvalidInputResponse: "الرد المطلوب للتحقق من Captcha غير صالح أو انتهت صلاحيته.",
		turnstile.BadRequest:           "تم رفض الطلب لأنه غير مكتمل أو يحتوي على خطأ.",
		turnstile.TimeoutOrDuplicate:   "تم استخدام رد Captcha هذا مسبقًا.",
		turnstile.InternalError:        "حدث خطأ داخلي أثناء التحقق من Captcha.",
		turnstile.Unexpected:           "حدث خطأ غير متوقع أثناء التحقق من Captcha.",
	}
	for _, loc := range []string{"ar", "AR", "ar-EG", "ar_SA"} {
		ar := turnstile.MessagesForLocale(loc)
		for code, want := range wantAR {
			if got := ar.For(code); got != want {
				t.Errorf("locale %q For(%q) = %q, want %q", loc, code, got, want)
			}
		}
	}

	if got := turnstile.MessagesForLocale("de").For(turnstile.BadRequest); got != wantEN[turnstile.BadRequest] {
		t.Errorf("fallback locale = %q, want English", got)
	}

	// Nil map falls back safely to default English unexpected.
	var nilMap turnstile.Messages
	if got := nilMap.For(turnstile.BadRequest); got != wantEN[turnstile.Unexpected] {
		t.Errorf("nil map fallback = %q", got)
	}
}
