package main

import (
	"crypto/ecdsa"
	"crypto/x509"

	"homelink-utilities/config"
)

// IdentityStore is an in-memory cache of the config metadata, private keys,
// and certificates for identities as they're provisioned, keyed by identity
// name. It is populated as identities are processed in topological
// (signed_by) order, so that when an identity is signed_by another
// identity, that signer's metadata, key, and certificate are already
// available.
type IdentityStore struct {
	metadata     map[string]config.IdentitiesConfig
	privateKeys  map[string]*ecdsa.PrivateKey
	certificates map[string]*x509.Certificate
}

// NewIdentityStore creates an empty IdentityStore.
func NewIdentityStore() *IdentityStore {
	return &IdentityStore{
		metadata:     make(map[string]config.IdentitiesConfig),
		privateKeys:  make(map[string]*ecdsa.PrivateKey),
		certificates: make(map[string]*x509.Certificate),
	}
}

// SetMetadata records the config declared for identityKey (its common name,
// signed_by, etc.), so that later identities in the chain can look up their
// ancestors' relationships without needing the whole config map passed around.
func (s *IdentityStore) SetMetadata(identityKey string, identity config.IdentitiesConfig) {
	s.metadata[identityKey] = identity
}

// GetMetadata returns the config previously stored for identityKey.
func (s *IdentityStore) GetMetadata(identityKey string) (config.IdentitiesConfig, bool) {
	identity, ok := s.metadata[identityKey]
	return identity, ok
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
