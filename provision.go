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

func createOrRetrievePrivateKey(identityKey string, identity config.IdentitiesConfig, systemStorage storage.Storage) (*ecdsa.PrivateKey, error) {

	fmt.Printf("Starting with identity: Name=%s CN=%s SANs=%v\n",
		identityKey, identity.CommonName, identity.SubjectAlternativeNames)

	pemFile := identity.OutputDir + ".pem"

	exists, err := systemStorage.Exists(pemFile)
	if err != nil {
		return nil, err
	}

	if exists {
		fmt.Printf("Identity %s already exists, retrieving\n", identityKey)

		file, err := systemStorage.ReadFile(pemFile)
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
	err = systemStorage.WriteFile(pemFile, keyToBytes)
	if err != nil {
		return nil, err
	}

	return key, nil
}

func createOrRetrieveCertificate(
	identityKey string, identity config.IdentitiesConfig, systemStorage storage.Storage, getPrivateKey func(identityKey string) (*ecdsa.PrivateKey, bool)) (*x509.Certificate, error) {

	certFile := identity.OutputDir + ".crt"

	exists, err := systemStorage.Exists(certFile)
	if err != nil {
		return nil, err
	}
	if exists {
		file, err := systemStorage.ReadFile(certFile)
		if err != nil {
			return nil, err
		}

		certificate, err := crypto.ParseCertificate(file)
		if err != nil {
			return nil, err
		}

		return certificate, nil
	}

	key, ok := getPrivateKey(identityKey)
	if !ok {
		return nil, errors.New("private key not found")
	}

	certificate, err := crypto.CreateSelfSignedCertificate(key)
	if err != nil {
		return nil, err
	}

	certificatePEMBytes, err := crypto.ConvertCertificateToBytes(certificate)
	if err != nil {
		return nil, err
	}

	err = systemStorage.WriteFile(certFile, certificatePEMBytes)
	if err != nil {
		return nil, err
	}

	return certificate, nil
}
