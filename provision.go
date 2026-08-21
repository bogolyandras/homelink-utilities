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
	identityKey string, identity config.IdentitiesConfig, store storage.Storage, identities *IdentityStore) (*x509.Certificate, error) {

	certFile := identity.OutputDir + ".crt"

	exists, err := store.Exists(certFile)
	if err != nil {
		return nil, err
	}
	if exists {
		file, err := store.ReadFile(certFile)
		if err != nil {
			return nil, err
		}

		certificate, err := crypto.ParseCertificate(file)
		if err != nil {
			return nil, err
		}

		return certificate, nil
	}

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

	certificate, err := crypto.CreateSignedCertificate(key, signerCert, signerKey)
	if err != nil {
		return nil, err
	}

	certificatePEMBytes, err := crypto.ConvertCertificateToBytes(certificate)
	if err != nil {
		return nil, err
	}

	err = store.WriteFile(certFile, certificatePEMBytes)
	if err != nil {
		return nil, err
	}

	return certificate, nil
}
