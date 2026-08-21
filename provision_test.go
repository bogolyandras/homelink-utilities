package main

import (
	"crypto/ecdsa"
	"testing"

	"homelink-utilities/config"
	"homelink-utilities/crypto"
)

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

	identities := NewIdentityStore()
	identities.SetPrivateKey("leaf", key)

	cert, err := createOrRetrieveCertificate("leaf", identity, s, identities)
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

	_, err := createOrRetrieveCertificate("leaf", identity, s, NewIdentityStore())
	if err == nil {
		t.Fatal("expected error when private key is missing, got nil")
	}
}

func TestCreateOrRetrieveCertificate_SignedByAnotherIdentity(t *testing.T) {
	s := newMemoryStorage()

	rootIdentity := config.IdentitiesConfig{OutputDir: "root"}
	leafIdentity := config.IdentitiesConfig{OutputDir: "leaf", SignedBy: "root"}

	identities := NewIdentityStore()

	rootKey, err := createOrRetrievePrivateKey("root", rootIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating root key: %v", err)
	}
	identities.SetPrivateKey("root", rootKey)

	rootCert, err := createOrRetrieveCertificate("root", rootIdentity, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating root certificate: %v", err)
	}
	identities.SetCertificate("root", rootCert)

	leafKey, err := createOrRetrievePrivateKey("leaf", leafIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating leaf key: %v", err)
	}
	identities.SetPrivateKey("leaf", leafKey)

	leafCert, err := createOrRetrieveCertificate("leaf", leafIdentity, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating leaf certificate: %v", err)
	}

	if err := leafCert.CheckSignatureFrom(rootCert); err != nil {
		t.Errorf("expected leaf certificate to be signed by root certificate: %v", err)
	}
}

func TestCreateOrRetrieveCertificate_SignedByMissingSignerKey(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf", SignedBy: "root"}

	identities := NewIdentityStore()
	identities.SetPrivateKey("leaf", mustGeneratePrivateKey(t))

	_, err := createOrRetrieveCertificate("leaf", identity, s, identities)
	if err == nil {
		t.Fatal("expected error when signer private key is missing, got nil")
	}
}

func TestCreateOrRetrieveCertificate_SignedByMissingSignerCertificate(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf", SignedBy: "root"}

	identities := NewIdentityStore()
	identities.SetPrivateKey("leaf", mustGeneratePrivateKey(t))
	identities.SetPrivateKey("root", mustGeneratePrivateKey(t))

	_, err := createOrRetrieveCertificate("leaf", identity, s, identities)
	if err == nil {
		t.Fatal("expected error when signer certificate is missing, got nil")
	}
}

func mustGeneratePrivateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := crypto.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("unexpected error generating private key: %v", err)
	}
	return key
}
