package main

import (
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

	identities := NewIdentityStore()
	defaultSubject := cfg.Subjects["default"]

	for _, identityKey := range orderedIdentities {
		identity := cfg.Identities[identityKey]
		identities.SetMetadata(identityKey, identity)

		key, err := createOrRetrievePrivateKey(identityKey, identity, systemStorage)
		if err != nil {
			return err
		}

		identities.SetPrivateKey(identityKey, key)

		certificate, err := createOrRetrieveCertificate(identityKey, identity, defaultSubject, systemStorage, identities)
		if err != nil {
			return err
		}

		identities.SetCertificate(identityKey, certificate)
	}

	for subject, subjectConfig := range cfg.Subjects {
		fmt.Printf("Subject: %s Org=%s Country=%s\n",
			subject, subjectConfig.Organization, subjectConfig.Country)
	}

	return nil
}
