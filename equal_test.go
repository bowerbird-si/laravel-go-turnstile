package turnstile_test

import (
	"testing"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

// TestSecretEqual checks the comparison an application uses to refuse a site
// key that equals the secret key: it says yes only for the same, present key,
// also through a client, and never when a key is missing on either side.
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
	if secret.Equal(other) || secret.Equal(missing) || missing.Equal(secret) || missing.Equal(missing) {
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
	if nilClient.SecretEqual(missing) || nilClient.SecretEqual(same) {
		t.Error("a nil client holds no key, so it is not equal to another")
	}
}

// TestAClientWithoutAKeyEqualsNothing checks the zero client, which holds no
// key: it is not equal to a missing key either.
func TestAClientWithoutAKeyEqualsNothing(t *testing.T) {
	t.Parallel()

	var missing turnstile.Secret
	zero := &turnstile.Client{}
	if zero.SecretEqual(missing) || zero.SecretEqual(turnstile.NewSecret("0x4AAAAAAA-a-secret-key")) {
		t.Error("a client without a key holds no key, so it is equal to nothing")
	}
}
