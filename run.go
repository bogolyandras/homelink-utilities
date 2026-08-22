package main

import (
	"fmt"

	"homelink-utilities/config"
	"homelink-utilities/storage"
)

func run() error {
	cfg, err := config.ReadConfig()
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
	cas := newAcmeCAs(systemStorage, cfg.AcmeProviders)

	for _, identityKey := range orderedIdentities {
		identity := cfg.Identities[identityKey]
		identities.SetMetadata(identityKey, identity)

		key, err := createOrRetrievePrivateKey(identityKey, identity, systemStorage)
		if err != nil {
			return err
		}

		identities.SetPrivateKey(identityKey, key)

		subject := config.ResolveSubject(cfg, identity)
		certificate, err := createOrRetrieveCertificate(identityKey, identity, subject, systemStorage, identities)
		if err != nil {
			return err
		}

		identities.SetCertificate(identityKey, certificate)

		// Independent of the local-CA certificate above: an identity can
		// additionally request one or more publicly-trusted certificates
		// via ACME DNS-01 by setting dns_authenticator.
		if err := createOrRetrieveAcmeCertificate(cfg, identityKey, identity, systemStorage, identities, cas); err != nil {
			return err
		}
	}

	for subject, subjectConfig := range cfg.Subjects {
		fmt.Printf("Subject: %s Org=%s Country=%s\n",
			subject, subjectConfig.Organization, subjectConfig.Country)
	}

	return nil
}
