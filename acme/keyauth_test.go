package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
)

func TestKeyAuthorizationAndDNS01RecordValue(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	const token = "some-challenge-token"

	keyAuth, err := KeyAuthorization(token, &key.PublicKey)
	if err != nil {
		t.Fatalf("KeyAuthorization: %v", err)
	}

	if !strings.HasPrefix(keyAuth, token+".") {
		t.Fatalf("key authorization %q does not start with token+\".\"", keyAuth)
	}
	thumbprint := strings.TrimPrefix(keyAuth, token+".")
	if len(thumbprint) != 43 { // unpadded base64url(SHA-256(...)) is always 43 chars
		t.Errorf("thumbprint %q has length %d, want 43", thumbprint, len(thumbprint))
	}

	// Deterministic: recomputing from the same inputs yields the same value.
	again, err := KeyAuthorization(token, &key.PublicKey)
	if err != nil {
		t.Fatalf("KeyAuthorization (again): %v", err)
	}
	if again != keyAuth {
		t.Errorf("KeyAuthorization is not deterministic: %q != %q", again, keyAuth)
	}

	// A different account key must yield a different thumbprint.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	otherKeyAuth, err := KeyAuthorization(token, &otherKey.PublicKey)
	if err != nil {
		t.Fatalf("KeyAuthorization (other key): %v", err)
	}
	if otherKeyAuth == keyAuth {
		t.Errorf("different account keys produced the same key authorization")
	}

	value := DNS01RecordValue(keyAuth)
	if len(value) != 43 { // unpadded base64url(SHA-256(...)) is always 43 chars
		t.Errorf("DNS01RecordValue %q has length %d, want 43", value, len(value))
	}
	if DNS01RecordValue(keyAuth) != value {
		t.Errorf("DNS01RecordValue is not deterministic")
	}
	if DNS01RecordValue(otherKeyAuth) == value {
		t.Errorf("different key authorizations produced the same DNS-01 record value")
	}
}

func TestKeyAuthorizationRejectsNonP256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}

	if _, err := KeyAuthorization("token", &key.PublicKey); err == nil {
		t.Error("expected an error for a non-P-256 account key, got nil")
	}
}
