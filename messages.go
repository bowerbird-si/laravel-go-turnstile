package turnstile

import (
	"maps"
	"strings"
)

// The two message tables below are those of
// ryangjchandler/laravel-cloudflare-turnstile v3.0.4
// (37f4618ec650521705a4a45cd62f980b235a3f41), resources/lang/en/errors.php and
// resources/lang/ar/errors.php, under the MIT licence. Its notice is in NOTICE.

// Messages maps Turnstile [ErrorCode] values to human-readable validation
// messages.
//
// PHP equivalent: resources/lang/{en,ar}/errors.php.
type Messages map[ErrorCode]string

const defaultUnexpectedEnglish = "An unexpected error occurred."

// EnglishMessages returns a fresh copy of the upstream English validation
// error messages.
//
// PHP equivalent: resources/lang/en/errors.php.
func EnglishMessages() Messages {
	return Messages{
		MissingInputSecret:   "The secret parameter was not passed.",
		InvalidInputSecret:   "The secret parameter was invalid or did not exist.",
		MissingInputResponse: "The response parameter was not passed.",
		InvalidInputResponse: "The response parameter is invalid or has expired.",
		BadRequest:           "The request was rejected because it was malformed.",
		TimeoutOrDuplicate:   "The response parameter has already been validated before.",
		InternalError:        "An internal error happened while validating the response.",
		Unexpected:           defaultUnexpectedEnglish,
	}
}

// ArabicMessages returns a fresh copy of the upstream Arabic validation error
// messages.
//
// PHP equivalent: resources/lang/ar/errors.php.
func ArabicMessages() Messages {
	return Messages{
		MissingInputSecret:   "لم يتم إرسال البيانات اللازمة للتحقق من Captcha.",
		InvalidInputSecret:   "البيانات اللازمة للتحقق من Captcha غير صحيحة أو غير موجودة.",
		MissingInputResponse: "لم يتم إرسال الرد المطلوب للتحقق من Captcha.",
		InvalidInputResponse: "الرد المطلوب للتحقق من Captcha غير صالح أو انتهت صلاحيته.",
		BadRequest:           "تم رفض الطلب لأنه غير مكتمل أو يحتوي على خطأ.",
		TimeoutOrDuplicate:   "تم استخدام رد Captcha هذا مسبقًا.",
		InternalError:        "حدث خطأ داخلي أثناء التحقق من Captcha.",
		Unexpected:           "حدث خطأ غير متوقع أثناء التحقق من Captcha.",
	}
}

// MessagesForLocale returns the built-in message catalog for locale.
// "ar" and Arabic regional tags such as "ar_EG" or "ar-EG" return
// [ArabicMessages]; "en" and all other values fall back to [EnglishMessages].
func MessagesForLocale(locale string) Messages {
	norm := strings.ToLower(strings.TrimSpace(locale))
	if norm == "ar" || strings.HasPrefix(norm, "ar-") || strings.HasPrefix(norm, "ar_") {
		return ArabicMessages()
	}
	return EnglishMessages()
}

// Clone returns a shallow copy of m so callers can customize entries without
// mutating a shared map.
func (m Messages) Clone() Messages {
	if m == nil {
		return nil
	}
	return maps.Clone(m)
}

// For returns the message configured for code, falling back to m[Unexpected],
// and finally to the default English unexpected message.
func (m Messages) For(code ErrorCode) string {
	if msg, ok := m[code]; ok && msg != "" {
		return msg
	}
	if msg, ok := m[Unexpected]; ok && msg != "" {
		return msg
	}
	return defaultUnexpectedEnglish
}
