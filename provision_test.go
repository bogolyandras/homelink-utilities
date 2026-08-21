package main

import (
	"bytes"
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
	identities.SetMetadata("leaf", identity)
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

	// leaf has no signer, so it is a self-signed root: there's no chain to
	// speak of, so neither chain.crt nor fullchain.crt should be written.
	if _, ok := s.files["leaf.chain.crt"]; ok {
		t.Error("expected leaf.chain.crt not to be written for a root identity")
	}
	if _, ok := s.files["leaf.fullchain.crt"]; ok {
		t.Error("expected leaf.fullchain.crt not to be written for a root identity")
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
	identities.SetMetadata("root", rootIdentity)
	identities.SetMetadata("leaf", leafIdentity)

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

	// root directly signs leaf, so per the certbot convention root is
	// excluded from both files: chain.crt is empty, fullchain.crt is just leaf.
	if chain, ok := s.files["leaf.chain.crt"]; !ok {
		t.Error("expected leaf.chain.crt to be written")
	} else if len(chain) != 0 {
		t.Errorf("expected leaf.chain.crt to be empty when signed directly by root, got %d bytes", len(chain))
	}
	if full, ok := s.files["leaf.fullchain.crt"]; !ok {
		t.Error("expected leaf.fullchain.crt to be written")
	} else if string(full) != string(s.files["leaf.crt"]) {
		t.Error("expected leaf.fullchain.crt to equal leaf.crt when signed directly by root")
	}

	// root itself is a self-signed identity: no chain/fullchain for it.
	if _, ok := s.files["root.chain.crt"]; ok {
		t.Error("expected root.chain.crt not to be written for the root identity")
	}
	if _, ok := s.files["root.fullchain.crt"]; ok {
		t.Error("expected root.fullchain.crt not to be written for the root identity")
	}
}

func TestCreateOrRetrieveCertificate_ChainExcludesRootFullChainIncludesIntermediate(t *testing.T) {
	s := newMemoryStorage()

	rootIdentity := config.IdentitiesConfig{OutputDir: "root"}
	intermediateIdentity := config.IdentitiesConfig{OutputDir: "intermediate", SignedBy: "root"}
	leafIdentity := config.IdentitiesConfig{OutputDir: "leaf", SignedBy: "intermediate"}

	identities := NewIdentityStore()
	identities.SetMetadata("root", rootIdentity)
	identities.SetMetadata("intermediate", intermediateIdentity)
	identities.SetMetadata("leaf", leafIdentity)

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

	intermediateKey, err := createOrRetrievePrivateKey("intermediate", intermediateIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating intermediate key: %v", err)
	}
	identities.SetPrivateKey("intermediate", intermediateKey)
	intermediateCert, err := createOrRetrieveCertificate("intermediate", intermediateIdentity, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating intermediate certificate: %v", err)
	}
	identities.SetCertificate("intermediate", intermediateCert)

	leafKey, err := createOrRetrievePrivateKey("leaf", leafIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating leaf key: %v", err)
	}
	identities.SetPrivateKey("leaf", leafKey)
	leafCert, err := createOrRetrieveCertificate("leaf", leafIdentity, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating leaf certificate: %v", err)
	}

	intermediatePEM := s.files["intermediate.crt"]
	leafPEM := s.files["leaf.crt"]
	rootPEM := s.files["root.crt"]

	chain := s.files["leaf.chain.crt"]
	if string(chain) != string(intermediatePEM) {
		t.Errorf("expected leaf.chain.crt to contain only the intermediate certificate")
	}
	if bytesContain(chain, rootPEM) {
		t.Error("expected leaf.chain.crt to exclude the root certificate")
	}

	fullChain := s.files["leaf.fullchain.crt"]
	wantFullChain := string(leafPEM) + string(intermediatePEM)
	if string(fullChain) != wantFullChain {
		t.Errorf("expected leaf.fullchain.crt to be leaf+intermediate, got mismatch")
	}
	if bytesContain(fullChain, rootPEM) {
		t.Error("expected leaf.fullchain.crt to exclude the root certificate")
	}

	if err := leafCert.CheckSignatureFrom(intermediateCert); err != nil {
		t.Errorf("expected leaf certificate to be signed by intermediate certificate: %v", err)
	}

	// root is a self-signed identity: no chain/fullchain for it. intermediate
	// is signed by root, so it still gets both files, even though its own
	// chain.crt ends up empty (root is directly its signer, and is excluded).
	if _, ok := s.files["root.chain.crt"]; ok {
		t.Error("expected root.chain.crt not to be written for the root identity")
	}
	if _, ok := s.files["root.fullchain.crt"]; ok {
		t.Error("expected root.fullchain.crt not to be written for the root identity")
	}
	if intermediateChain, ok := s.files["intermediate.chain.crt"]; !ok {
		t.Error("expected intermediate.chain.crt to be written")
	} else if len(intermediateChain) != 0 {
		t.Errorf("expected intermediate.chain.crt to be empty, got %d bytes", len(intermediateChain))
	}
	if intermediateFullChain, ok := s.files["intermediate.fullchain.crt"]; !ok {
		t.Error("expected intermediate.fullchain.crt to be written")
	} else if string(intermediateFullChain) != string(intermediatePEM) {
		t.Error("expected intermediate.fullchain.crt to equal intermediate.crt")
	}
}

func bytesContain(haystack, needle []byte) bool {
	return len(needle) > 0 && bytes.Contains(haystack, needle)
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
