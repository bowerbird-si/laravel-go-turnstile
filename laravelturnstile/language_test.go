package laravelturnstile

import "testing"

func TestWidgetLanguage(t *testing.T) {
	for tag, want := range map[string]string{"fr_CA": "fr", "zh-TW": "zh-tw", "zz": "", "": "", "de": "de"} {
		if got := widgetLanguage(tag); got != want {
			t.Errorf("%s = %q, want %q", tag, got, want)
		}
	}
}
