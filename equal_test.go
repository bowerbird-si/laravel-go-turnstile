package turnstile_test

import (
	"testing"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

// TestSecretEqual checks the comparison an application uses to refuse a site
// key that equals the secret key: it says yes only for the same key, also
// through a client, and never when one of the keys is missing.
func TestSecretEqual(t *testing.T) {
	t.Parallel()

	const key = "0x4AAAAAAA-a-secret-key"
	secret := turnstile.NewSecret(key)
	same := turnstile.NewSecret(key)
	other := turnstile.NewSecret("0x4AAAAAAA-another-key")
	var missing turnstile.Secret
	if !secret.Equal(same) {
		t.Error("two Secrets holding the same key are equal")
	}
	if secret.Equal(other) || secret.Equal(missing) || missing.Equal(secret) {
		t.Error("a Secret equals another key, or a missing key")
	}

	client, err := turnstile.New(secret)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if !client.SecretEqual(same) || client.SecretEqual(other) || client.SecretEqual(missing) {
		t.Error("SecretEqual does not compare the client's own key")
	}
	var nilClient *turnstile.Client
	if nilClient.SecretEqual(missing) {
		t.Error("a nil client holds no key, so it is not equal to another")
	}
}
