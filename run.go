package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"

	"homelink-utilities/storage"
)

func run() error {
	cfg, err := readConfig()
	if err != nil {
		return err
	}

	systemStorage, err := storage.NewFileSystemStorage(".")
	if err != nil {
		return err
	}

	fmt.Printf("Identities read:\n")
	for identityKey, identity := range cfg.Identities {
		fmt.Printf("Identity: Name=%s CN=%s SANs=%v\n",
			identityKey, identity.CommonName, identity.SubjectAlternativeNames)
	}

	orderedIdentities, err := orderIdentities(cfg)
	if err != nil {
		return err
	}

	privateKeyMap := make(map[string]*ecdsa.PrivateKey)
	certificateMap := make(map[string]*x509.Certificate)

	for _, identityKey := range orderedIdentities {
		identity := cfg.Identities[identityKey]

		key, err := createOrRetrievePrivateKey(identityKey, identity, systemStorage)
		if err != nil {
			return err
		}

		privateKeyMap[identityKey] = key

		certificate, err := createOrRetrieveCertificate(
			identityKey,
			identity,
			systemStorage,
			func(identityKey string) (*ecdsa.PrivateKey, bool) {
				key, ok := privateKeyMap[identityKey]
				return key, ok
			})

		if err != nil {
			return err
		}

		certificateMap[identityKey] = certificate
	}

	for subject, subjectConfig := range cfg.Subjects {
		fmt.Printf("Subject: %s Org=%s Country=%s\n",
			subject, subjectConfig.Organization, subjectConfig.Country)
	}

	return nil
}
