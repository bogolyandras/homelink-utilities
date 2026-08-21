package main

import (
	"crypto/ecdsa"
	"crypto/x509"
)

// IdentityStore is an in-memory cache of the private keys and certificates
// produced while provisioning identities, keyed by identity name. It is
// populated as identities are processed in topological (signed_by) order,
// so that when an identity is signed_by another identity, that signer's
// key and certificate are already available to sign with.
type IdentityStore struct {
	privateKeys  map[string]*ecdsa.PrivateKey
	certificates map[string]*x509.Certificate
}

// NewIdentityStore creates an empty IdentityStore.
func NewIdentityStore() *IdentityStore {
	return &IdentityStore{
		privateKeys:  make(map[string]*ecdsa.PrivateKey),
		certificates: make(map[string]*x509.Certificate),
	}
}

// SetPrivateKey records the private key generated or retrieved for identityKey.
func (s *IdentityStore) SetPrivateKey(identityKey string, key *ecdsa.PrivateKey) {
	s.privateKeys[identityKey] = key
}

// GetPrivateKey returns the private key previously stored for identityKey.
func (s *IdentityStore) GetPrivateKey(identityKey string) (*ecdsa.PrivateKey, bool) {
	key, ok := s.privateKeys[identityKey]
	return key, ok
}

// SetCertificate records the certificate generated or retrieved for identityKey.
func (s *IdentityStore) SetCertificate(identityKey string, cert *x509.Certificate) {
	s.certificates[identityKey] = cert
}

// GetCertificate returns the certificate previously stored for identityKey.
func (s *IdentityStore) GetCertificate(identityKey string) (*x509.Certificate, bool) {
	cert, ok := s.certificates[identityKey]
	return cert, ok
}
