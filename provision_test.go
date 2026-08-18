package main

import (
	"crypto/ecdsa"
	"testing"

	"homelink-utilities/config"
)

func noPrivateKey(string) (*ecdsa.PrivateKey, bool) { return nil, false }

func TestCreateOrRetrievePrivateKey_GeneratesAndPersists(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key == nil {
		t.Fatal("expected a private key, got nil")
	}
	if _, ok := s.files["leaf.pem"]; !ok {
		t.Error("expected private key to be persisted to leaf.pem")
	}
}

func TestCreateOrRetrievePrivateKey_RetrievesExisting(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	original, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	retrieved, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error retrieving key: %v", err)
	}

	if !original.Equal(retrieved) {
		t.Error("expected retrieved key to match originally generated key")
	}
}

func TestCreateOrRetrievePrivateKey_ExistsErrorIsReturned(t *testing.T) {
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	_, err := createOrRetrievePrivateKey("leaf", identity, erroringStorage{})
	if err == nil {
		t.Fatal("expected error to be returned, not fatal, got nil")
	}
}

func TestCreateOrRetrieveCertificate_GeneratesAndPersists(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	cert, err := createOrRetrieveCertificate("leaf", identity, s, func(string) (*ecdsa.PrivateKey, bool) {
		return key, true
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cert == nil {
		t.Fatal("expected a certificate, got nil")
	}
	if _, ok := s.files["leaf.crt"]; !ok {
		t.Error("expected certificate to be persisted to leaf.crt")
	}
}

func TestCreateOrRetrieveCertificate_MissingPrivateKey(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	_, err := createOrRetrieveCertificate("leaf", identity, s, noPrivateKey)
	if err == nil {
		t.Fatal("expected error when private key is missing, got nil")
	}
}
