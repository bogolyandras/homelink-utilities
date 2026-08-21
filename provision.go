package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"

	"homelink-utilities/config"
	"homelink-utilities/crypto"
	"homelink-utilities/storage"
)

func createOrRetrievePrivateKey(identityKey string, identity config.IdentitiesConfig, store storage.Storage) (*ecdsa.PrivateKey, error) {

	fmt.Printf("Starting with identity: Name=%s CN=%s SANs=%v\n",
		identityKey, identity.CommonName, identity.SubjectAlternativeNames)

	pemFile := identity.OutputDir + ".pem"

	exists, err := store.Exists(pemFile)
	if err != nil {
		return nil, err
	}

	if exists {
		fmt.Printf("Identity %s already exists, retrieving\n", identityKey)

		file, err := store.ReadFile(pemFile)
		if err != nil {
			return nil, err
		}

		key, err := crypto.ParseExistingPrivateKey(file)
		if err != nil {
			return nil, err
		}

		return key, nil
	}

	key, err := crypto.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	keyToBytes, err := crypto.ConvertPrivateKeyToBytes(key)
	if err != nil {
		return nil, err
	}
	err = store.WriteFile(pemFile, keyToBytes)
	if err != nil {
		return nil, err
	}

	return key, nil
}

func createOrRetrieveCertificate(
	identityKey string, identity config.IdentitiesConfig, defaultSubject config.SubjectConfig,
	store storage.Storage, identities *IdentityStore) (*x509.Certificate, error) {

	certFile := identity.OutputDir + ".crt"
	chainFile := identity.OutputDir + ".chain.crt"
	fullChainFile := identity.OutputDir + ".fullchain.crt"

	var certificate *x509.Certificate

	exists, err := store.Exists(certFile)
	if err != nil {
		return nil, err
	}

	if exists {
		file, err := store.ReadFile(certFile)
		if err != nil {
			return nil, err
		}

		certificate, err = crypto.ParseCertificate(file)
		if err != nil {
			return nil, err
		}
	} else {
		key, ok := identities.GetPrivateKey(identityKey)
		if !ok {
			return nil, errors.New("private key not found")
		}

		var signerCert *x509.Certificate
		signerKey := key

		if identity.SignedBy != "" {
			signerKey, ok = identities.GetPrivateKey(identity.SignedBy)
			if !ok {
				return nil, fmt.Errorf("identity %q is signed by %q, but no private key was found for it", identityKey, identity.SignedBy)
			}

			signerCert, ok = identities.GetCertificate(identity.SignedBy)
			if !ok {
				return nil, fmt.Errorf("identity %q is signed by %q, but no certificate was found for it", identityKey, identity.SignedBy)
			}
		}

		certificate, err = crypto.CreateSignedCertificate(key, signerCert, signerKey, identity, defaultSubject)
		if err != nil {
			return nil, err
		}

		certificatePEMBytes, err := crypto.ConvertCertificateToBytes(certificate)
		if err != nil {
			return nil, err
		}

		if err := store.WriteFile(certFile, certificatePEMBytes); err != nil {
			return nil, err
		}
	}

	// chain.crt/fullchain.crt are derived from certificate + the identity
	// graph, so they're (re)written every call, even when certificate was
	// just loaded from disk rather than freshly issued. A self-signed root
	// has no issuer, so there's no chain to speak of: skip both files
	// rather than writing an empty chain.crt and a fullchain.crt that would
	// just duplicate cert.crt.
	if identity.SignedBy == "" {
		return certificate, nil
	}

	chain, err := buildCertificateChain(identityKey, identity, identities)
	if err != nil {
		return nil, err
	}

	chainBytes, err := crypto.EncodeCertificateBundle(chain)
	if err != nil {
		return nil, err
	}
	if err := store.WriteFile(chainFile, chainBytes); err != nil {
		return nil, err
	}

	fullChainBytes, err := crypto.EncodeCertificateBundle(append([]*x509.Certificate{certificate}, chain...))
	if err != nil {
		return nil, err
	}
	if err := store.WriteFile(fullChainFile, fullChainBytes); err != nil {
		return nil, err
	}

	return certificate, nil
}

// buildCertificateChain returns the certificates of identityKey's ancestors
// (its signer, its signer's signer, and so on), ordered from the immediate
// signer up towards the root, following the certbot convention: the
// self-signed root itself is excluded, since it's expected to be trusted
// separately rather than shipped alongside the chain.
func buildCertificateChain(identityKey string, identity config.IdentitiesConfig, identities *IdentityStore) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate

	signerKey := identity.SignedBy
	for signerKey != "" {
		signer, ok := identities.GetMetadata(signerKey)
		if !ok {
			return nil, fmt.Errorf("identity %q not found while building certificate chain for %q", signerKey, identityKey)
		}

		if signer.SignedBy == "" {
			// signer is a self-signed root: excluded from the chain.
			break
		}

		signerCert, ok := identities.GetCertificate(signerKey)
		if !ok {
			return nil, fmt.Errorf("certificate for signer %q not found while building chain for %q", signerKey, identityKey)
		}

		chain = append(chain, signerCert)
		signerKey = signer.SignedBy
	}

	return chain, nil
}
